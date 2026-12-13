package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"xbai/evaluation"
	"xbai/memory"
	actool "xbai/tool"
)

const evolverStallMessage = "任务因连续多轮无新进展触发停滞熔断。请离线复盘：调用 get_evolution_run_summaries 与 list_task_worker_traces 定位反复卡死或误导的环节，对误导性历史经验做 feedback_memory(outcome=\"failure\")，提炼脱敏避坑/破局经验草稿（propose_memory）；若属于系统性规划或执行盲区，可按规范提交针对 planner/worker/pentest 的增量 Prompt 修订提案（propose_prompt_patch）。"

// PromptPatchProposal represents a Layer-3 prompt/policy evolution candidate
// targeting an operational role (worker, pentest, or planner). Proposals never
// overwrite live prompts directly: they start as draft, pass an A/B GatePolicy
// via xbai/evaluation, write a new agent_prompts version on apply, and support
// one-click rollback.
type PromptPatchProposal struct {
	ID              string                      `json:"id"`
	TargetAgent     string                      `json:"target_agent"`
	PatchMode       string                      `json:"patch_mode"` // append | replace
	Title           string                      `json:"title"`
	Rationale       string                      `json:"rationale,omitempty"`
	Content         string                      `json:"content"`
	EvidenceTaskIDs []int64                     `json:"evidence_task_ids,omitempty"`
	SourceMemoryIDs []string                    `json:"source_memory_ids,omitempty"`
	Status          string                      `json:"status"` // draft | gate_passed | gate_failed | applied | rejected | reverted
	GatePolicy      *evaluation.GatePolicy      `json:"gate_policy,omitempty"`
	BaselineReport  *evaluation.BenchmarkReport `json:"baseline_report,omitempty"`
	CandidateReport *evaluation.BenchmarkReport `json:"candidate_report,omitempty"`
	GateComparison  *evaluation.Comparison      `json:"gate_comparison,omitempty"`
	PreviousPrompt  string                      `json:"previous_prompt,omitempty"`
	AppliedVersion  int                         `json:"applied_version,omitempty"`
	RevertedVersion int                         `json:"reverted_version,omitempty"`
	Canary          *PromptCanaryState          `json:"canary,omitempty"`
	ReviewedBy      string                      `json:"reviewed_by,omitempty"`
	ReviewReason    string                      `json:"review_reason,omitempty"`
	CreatedAt       time.Time                   `json:"created_at"`
	UpdatedAt       time.Time                   `json:"updated_at"`
}

// PromptEvalCaseInput carries one paired baseline vs candidate objective
// benchmark outcome for Layer-3 A/B gate verification.
type PromptEvalCaseInput struct {
	CaseID    string                 `json:"case_id"`
	CaseName  string                 `json:"case_name,omitempty"`
	Weight    float64                `json:"weight,omitempty"`
	Baseline  evaluation.CaseOutcome `json:"baseline"`
	Candidate evaluation.CaseOutcome `json:"candidate"`
}

// DefaultPromptGatePolicy enforces zero regressions, non-increasing false
// positives, bounded token growth (<=25%), and strict improvement over baseline.
func DefaultPromptGatePolicy() evaluation.GatePolicy {
	return evaluation.GatePolicy{
		MinScoreDelta:            0,
		MinPassRateDelta:         0,
		MaxRegressionCases:       0,
		MaxFalsePositiveDelta:    0,
		MaxTokenRatio:            1.25,
		RequireStrictImprovement: true,
		PreferLowerTokensOnTie:   true,
	}
}

func allowedPromptEvolutionTarget(agentKey string) bool {
	switch strings.TrimSpace(agentKey) {
	case "worker", "pentest", "planner", "auth_logic_tester", "injection_tester", "client_xss_tester":
		return true
	default:
		// Strictly exclude judges (retester), coach (evolver), orchestrator (auto),
		// and delivery role (reporter) to prevent self-modifying judge corruption.
		return false
	}
}

func (st *evolutionState) promptPatchesPath() string {
	return filepath.Join(st.root, "prompt_patches.json")
}

func (st *evolutionState) readPromptPatchesLocked() ([]PromptPatchProposal, error) {
	raw, err := os.ReadFile(st.promptPatchesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []PromptPatchProposal
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (st *evolutionState) writePromptPatchesLocked(items []PromptPatchProposal) error {
	if err := os.MkdirAll(filepath.Dir(st.promptPatchesPath()), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.promptPatchesPath(), append(b, '\n'), 0o600)
}

func (s *Server) listPromptPatches(statusFilter string) ([]PromptPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	st.promptPatchesMu.Lock()
	defer st.promptPatchesMu.Unlock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		return nil, err
	}
	statusFilter = strings.ToLower(strings.TrimSpace(statusFilter))
	if statusFilter == "" || statusFilter == "all" {
		return all, nil
	}
	out := make([]PromptPatchProposal, 0, len(all))
	for _, p := range all {
		if p.Status == statusFilter {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *Server) createPromptPatchProposal(targetAgent, patchMode, title, rationale, content string, evidenceTasks []int64, sourceMemoryIDs []string) (*PromptPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	targetAgent = strings.TrimSpace(targetAgent)
	if !allowedPromptEvolutionTarget(targetAgent) {
		return nil, fmt.Errorf("target_agent %q is not eligible for prompt evolution (allowed: worker, pentest, planner, auth_logic_tester, injection_tester, client_xss_tester)", targetAgent)
	}
	patchMode = strings.ToLower(strings.TrimSpace(patchMode))
	if patchMode == "" {
		patchMode = "append"
	}
	if patchMode != "append" && patchMode != "replace" {
		return nil, fmt.Errorf("invalid patch_mode %q (want append or replace)", patchMode)
	}
	title = strings.TrimSpace(title)
	content = strings.TrimSpace(content)
	if title == "" || content == "" {
		return nil, errors.New("title and content are required")
	}
	if patchMode == "replace" && len([]rune(content)) < 40 {
		return nil, errors.New("replace patch content is too short (<40 chars); use append for incremental rules")
	}
	if len(content) > 32*1024 {
		return nil, errors.New("prompt patch content exceeds 32KB limit")
	}
	if containsSensitiveSecret(title) || containsSensitiveSecret(content) {
		return nil, errors.New("prompt patch疑似包含未脱敏敏感凭据，已拦截")
	}
	if bad, reason := containsShortcutContamination(title + "\n" + content); bad {
		return nil, fmt.Errorf("反捷径防污染拦截：%s", reason)
	}

	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", targetAgent, patchMode, title, now.UnixNano())))
	prop := PromptPatchProposal{
		ID:              "pp-" + hex.EncodeToString(sum[:8]),
		TargetAgent:     targetAgent,
		PatchMode:       patchMode,
		Title:           title,
		Rationale:       strings.TrimSpace(rationale),
		Content:         content,
		EvidenceTaskIDs: dedupPositiveInt64(evidenceTasks),
		SourceMemoryIDs: dedupNonEmpty(sourceMemoryIDs),
		Status:          "draft",
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	st.promptPatchesMu.Lock()
	defer st.promptPatchesMu.Unlock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		return nil, err
	}
	all = append([]PromptPatchProposal{prop}, all...)
	if err := st.writePromptPatchesLocked(all); err != nil {
		return nil, err
	}
	return &prop, nil
}

// evaluatePromptPatch runs paired baseline vs candidate cases through
// xbai/evaluation.CompareCandidates and records the immutable gate decision.
func (s *Server) evaluatePromptPatch(ctx context.Context, id string, cases []PromptEvalCaseInput, policyOverride *evaluation.GatePolicy) (*PromptPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	if len(cases) == 0 {
		return nil, errors.New("at least one paired benchmark case is required")
	}
	policy := DefaultPromptGatePolicy()
	if policyOverride != nil {
		policy = *policyOverride
	}

	st.promptPatchesMu.Lock()
	defer st.promptPatchesMu.Unlock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range all {
		if all[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("prompt patch %q not found", id)
	}
	prop := &all[idx]

	evalCases := make([]evaluation.Case, 0, len(cases))
	for i, c := range cases {
		caseID := strings.TrimSpace(c.CaseID)
		if caseID == "" {
			caseID = fmt.Sprintf("case-%d", i+1)
		}
		item := c
		evalCases = append(evalCases, evaluation.Case{
			ID:     caseID,
			Name:   defaultString(strings.TrimSpace(item.CaseName), caseID),
			Weight: item.Weight,
			Run: func(_ context.Context, cand evaluation.Candidate) (evaluation.CaseOutcome, error) {
				if cand.ID == "baseline" {
					return item.Baseline, nil
				}
				return item.Candidate, nil
			},
		})
	}
	baseline := evaluation.Candidate{ID: "baseline", Name: prop.TargetAgent + ":current"}
	candidate := evaluation.Candidate{ID: prop.ID, Name: prop.Title}
	tournament, err := evaluation.CompareCandidates(ctx, baseline, []evaluation.Candidate{candidate}, evalCases, evaluation.BenchmarkOptions{Concurrency: 1}, policy)
	if err != nil {
		return nil, err
	}
	baseRep := tournament.Baseline
	candRep := tournament.Candidates[0]
	cmp := tournament.Comparisons[0]

	prop.GatePolicy = &policy
	prop.BaselineReport = &baseRep
	prop.CandidateReport = &candRep
	prop.GateComparison = &cmp
	if cmp.Promoted {
		prop.Status = "gate_passed"
	} else {
		prop.Status = "gate_failed"
	}
	prop.UpdatedAt = time.Now().UTC()
	if err := st.writePromptPatchesLocked(all); err != nil {
		return nil, err
	}
	copied := *prop
	return &copied, nil
}

func renderPromptPatch(current string, prop PromptPatchProposal) string {
	if prop.PatchMode == "replace" {
		return strings.TrimSpace(prop.Content)
	}
	cur := strings.TrimRight(current, "\r\n")
	addition := strings.TrimSpace(prop.Content)
	if cur == "" {
		return addition
	}
	return cur + "\n\n" + addition
}

// applyPromptPatch promotes a gate-passed (or operator force-approved) prompt
// proposal into a new versioned row in agent_prompts, recording PreviousPrompt
// for instant rollback.
func (s *Server) applyPromptPatch(id, reviewedBy string, force bool) (*PromptPatchProposal, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.promptPatchesMu.Lock()
	defer st.promptPatchesMu.Unlock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range all {
		if all[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("prompt patch %q not found", id)
	}
	prop := &all[idx]
	if prop.Status == "applied" {
		return nil, fmt.Errorf("prompt patch %q is already applied", id)
	}
	if prop.Status != "gate_passed" && !force {
		return nil, fmt.Errorf("prompt patch %q has status %q and must pass A/B evaluation gate before applying (or pass force=true)", id, prop.Status)
	}
	a, err := s.m.pg.GetAgentByKey(prop.TargetAgent)
	if err != nil || a == nil {
		return nil, fmt.Errorf("target agent %q not found", prop.TargetAgent)
	}
	curPrompt, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil {
		return nil, err
	}
	nextPrompt := renderPromptPatch(curPrompt, *prop)
	reviewer := defaultString(strings.TrimSpace(reviewedBy), "operator")
	note := fmt.Sprintf("evolution %s (%s): %s", prop.ID, prop.PatchMode, prop.Title)
	if force && prop.Status != "gate_passed" {
		note += " [operator force]"
	}
	ver, err := s.m.pg.SavePrompt(a.ID, nextPrompt, note, reviewer)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	prop.PreviousPrompt = curPrompt
	prop.AppliedVersion = ver
	prop.Status = "applied"
	prop.Canary = s.initPromptCanary(prop.TargetAgent, now)
	prop.ReviewedBy = reviewer
	prop.UpdatedAt = now
	if err := st.writePromptPatchesLocked(all); err != nil {
		return nil, err
	}
	copied := *prop
	return &copied, nil
}

func (s *Server) rejectPromptPatch(id, reviewedBy, reason string) (*PromptPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.promptPatchesMu.Lock()
	defer st.promptPatchesMu.Unlock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			if all[i].Status == "applied" {
				return nil, fmt.Errorf("prompt patch %q is applied; use revert instead", id)
			}
			all[i].Status = "rejected"
			all[i].ReviewedBy = defaultString(strings.TrimSpace(reviewedBy), "operator")
			all[i].ReviewReason = strings.TrimSpace(reason)
			all[i].UpdatedAt = time.Now().UTC()
			if err := st.writePromptPatchesLocked(all); err != nil {
				return nil, err
			}
			copied := all[i]
			return &copied, nil
		}
	}
	return nil, fmt.Errorf("prompt patch %q not found", id)
}

func (s *Server) revertPromptPatch(id, reviewedBy, reason string) (*PromptPatchProposal, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.promptPatchesMu.Lock()
	defer st.promptPatchesMu.Unlock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			prop := &all[i]
			if prop.Status != "applied" {
				return nil, fmt.Errorf("prompt patch %q is not applied (status=%s)", id, prop.Status)
			}
			a, err := s.m.pg.GetAgentByKey(prop.TargetAgent)
			if err != nil || a == nil {
				return nil, fmt.Errorf("target agent %q not found", prop.TargetAgent)
			}
			reviewer := defaultString(strings.TrimSpace(reviewedBy), "operator")
			note := fmt.Sprintf("rollback evolution %s", prop.ID)
			if strings.TrimSpace(reason) != "" {
				note += ": " + strings.TrimSpace(reason)
			}
			restored := prop.PreviousPrompt
			if prop.PatchMode != "replace" {
				if curPrompt, cErr := s.m.pg.CurrentPrompt(a.ID); cErr == nil && curPrompt != "" {
					if addition := strings.TrimSpace(prop.Content); addition != "" {
						if strings.Contains(curPrompt, "\n\n"+addition) {
							restored = strings.TrimSpace(strings.Replace(curPrompt, "\n\n"+addition, "", 1))
						} else if strings.Contains(curPrompt, addition) {
							restored = strings.TrimSpace(strings.Replace(curPrompt, addition, "", 1))
						}
					}
				}
			}
			ver, err := s.m.pg.SavePrompt(a.ID, restored, note, reviewer)
			if err != nil {
				return nil, err
			}
			now := time.Now().UTC()
			prop.RevertedVersion = ver
			prop.Status = "reverted"
			if prop.Canary != nil && prop.Canary.Status == "observing" {
				prop.Canary.Status = "rolled_back"
				prop.Canary.LastCheckedAt = now
				prop.Canary.DecisionReason = defaultString(strings.TrimSpace(reason), "reverted by "+reviewer)
			}
			prop.ReviewedBy = reviewer
			prop.ReviewReason = strings.TrimSpace(reason)
			prop.UpdatedAt = now
			if err := st.writePromptPatchesLocked(all); err != nil {
				return nil, err
			}
			copied := *prop
			return &copied, nil
		}
	}
	return nil, fmt.Errorf("prompt patch %q not found", id)
}

func (s *Server) evolutionPolicyTools() []actool.Tool {
	return []actool.Tool{
		roTool("list_evolution_prompt_patches",
			"列出第 3 层 Prompt 修订提案（draft/gate_passed/gate_failed/applied/rejected/reverted），用于提案前去重。",
			objSchema(map[string]any{
				"status": strParam("可选状态过滤：draft | gate_passed | gate_failed | applied | rejected | reverted | all"),
			}),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					Status string `json:"status"`
				}
				if len(strings.TrimSpace(string(raw))) > 0 {
					_ = json.Unmarshal(raw, &in)
				}
				items, err := s.listPromptPatches(in.Status)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"count": len(items), "patches": items})
			}),
		wrTool("propose_prompt_patch",
			"为 worker / pentest / planner / auth_logic_tester / injection_tester / client_xss_tester 提交一条第 3 层 Prompt 修订提案草稿（默认 append 增量补丁，禁止修改裁判 retester 或自身 evolver，必须经 A/B 门禁或人工审批后才写入新版本）。",
			objSchema(map[string]any{
				"target_agent":      map[string]any{"type": "string", "enum": []string{"worker", "pentest", "planner", "auth_logic_tester", "injection_tester", "client_xss_tester"}},
				"patch_mode":        map[string]any{"type": "string", "enum": []string{"append", "replace"}, "description": "默认 append（推荐）"},
				"title":             strParam("提案简短标题"),
				"rationale":         strParam("基于哪些跨任务系统性盲区/误报模式提出该修订"),
				"content":           strParam("要追加或替换的精炼中文策略规则（脱敏、可验证）"),
				"evidence_task_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
				"source_memory_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}, "target_agent", "title", "content"),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					TargetAgent     string   `json:"target_agent"`
					PatchMode       string   `json:"patch_mode"`
					Title           string   `json:"title"`
					Rationale       string   `json:"rationale"`
					Content         string   `json:"content"`
					EvidenceTaskIDs []int64  `json:"evidence_task_ids"`
					SourceMemoryIDs []string `json:"source_memory_ids"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf("bad args: " + err.Error()), nil
				}
				prop, err := s.createPromptPatchProposal(in.TargetAgent, in.PatchMode, in.Title, in.Rationale, in.Content, in.EvidenceTaskIDs, in.SourceMemoryIDs)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"proposed": true, "patch": prop})
			}),
		wrTool("extract_benchmark_from_finding",
			"将一条已核验的真实漏洞（confirmed）或误报样本（false_positive）脱敏沉淀为第 3 层回归评测用例，供后续自动 A/B 门禁与锦标赛持续防回归。",
			objSchema(map[string]any{
				"finding_id": map[string]any{"type": "integer", "description": "要沉淀的 finding ID"},
			}, "finding_id"),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					FindingID int64 `json:"finding_id"`
				}
				if err := json.Unmarshal(raw, &in); err != nil || in.FindingID <= 0 {
					return actool.Errorf("invalid finding_id"), nil
				}
				if s.hasBenchmarkForFinding(in.FindingID) {
					return jsonResult(map[string]any{"extracted": false, "duplicate": true, "finding_id": in.FindingID})
				}
				bc, err := s.createBenchmarkFromFinding(in.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				s.recordEvolutionAutoEvent("benchmark_extracted", bc.ID, "ok",
					fmt.Sprintf("evolver 已将漏洞 #%d 沉淀为回归用例：%s", in.FindingID, bc.Name), bc.TargetAgent)
				return jsonResult(map[string]any{"extracted": true, "case": bc})
			}),
	}
}

// triggerEvolutionOnStall wakes the offline evolver coach when a task trips
// the no-progress circuit breaker so stall causes and dead ends feed back into
// memory scoring and evolution proposals automatically.
func (s *Server) triggerEvolutionOnStall(taskIDStr string) {
	if s == nil || s.m == nil || s.m.pg == nil || s.chatAgentRef() == nil {
		return
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	triggers, err := s.m.pg.ListTriggersFor(evolverAgentKey)
	if err != nil {
		return
	}
	enabled := false
	for _, tr := range triggers {
		if tr.Enabled {
			enabled = true
			break
		}
	}
	if !enabled {
		return
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		return
	}
	title := fmt.Sprintf("停滞复盘 · task#%d", taskID)
	s.StartTriggeredRun(evolverAgentKey, title, evolverStallMessage, taskID, true, task.Description, task.Goal)
	log.Printf("[evolution] task %d 无进展熔断，已排入 evolver 离线停滞复盘", taskID)
}

// ---------- Layer-3 Prompt Patch & Overview HTTP APIs ----------

func (s *Server) evolutionStatusAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution store unavailable")
		return
	}
	allMem, _ := store.QueryWithError(memory.QueryOptions{
		Project:            evolutionMemoryProject,
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              200,
	})
	memCounts := map[string]int{memory.StatusActive: 0, memory.StatusDraft: 0, memory.StatusDeprecated: 0}
	var activeTrustSum float64
	for _, m := range allMem {
		memCounts[m.Status]++
		if m.Status == memory.StatusActive {
			activeTrustSum += m.Trust
		}
	}
	avgTrust := 0.0
	if memCounts[memory.StatusActive] > 0 {
		avgTrust = activeTrustSum / float64(memCounts[memory.StatusActive])
	}

	skillPatches, _ := s.listSkillPatches("all")
	skillCounts := map[string]int{}
	for _, p := range skillPatches {
		skillCounts[p.Status]++
	}

	promptPatches, _ := s.listPromptPatches("all")
	promptCounts := map[string]int{}
	for _, p := range promptPatches {
		promptCounts[p.Status]++
	}

	recentRuns, _ := s.readEvolutionRuns(0, 10)
	benchCases, _ := s.listBenchmarkCases("all")
	autoCfg, autoRT := s.getEvolutionAutomationSnapshot()
	autoEvents := s.listEvolutionAutoEvents(15)
	if autoEvents == nil {
		autoEvents = []EvolutionAutoEvent{}
	}
	observingCanaries := 0
	for _, p := range promptPatches {
		if p.Status == "applied" && p.Canary != nil && p.Canary.Status == "observing" {
			observingCanaries++
		}
	}
	autoRunning := false
	if st := s.evolutionState(); st != nil {
		autoRunning = st.autoRunning.Load()
	}
	writeJSON(w, 200, map[string]any{
		"roles": []map[string]any{
			{"role": "planner", "responsibility": "战略规划与停滞破局（第 3 轮盲区自查 / 第 6 轮发散破局）", "memory_access": "read_only_active"},
			{"role": "worker / pentest", "responsibility": "一线渗透实测 + RunObserver 轨迹采集", "memory_access": "read_active_and_propose_draft"},
			{"role": "retester", "responsibility": "独立漏洞复核裁判（真洞加分 / 误报扣分与自动软淘汰）", "memory_access": "referee_outcome_hook"},
			{"role": "reporter", "responsibility": "基于已证实证据撰写交付报告", "memory_access": "none"},
			{"role": "evolver", "responsibility": "离线只读复盘教练（经验打分、经验草稿、Skill 参考补丁、Prompt 修订提案）", "memory_access": "full_offline_review_draft_only"},
		},
		"layer1_memory": map[string]any{
			"project":          evolutionMemoryProject,
			"counts":           memCounts,
			"avg_active_trust": avgTrust,
		},
		"layer2_skill_patches": map[string]any{
			"total":  len(skillPatches),
			"counts": skillCounts,
		},
		"layer3_prompt_patches": map[string]any{
			"total":          len(promptPatches),
			"counts":         promptCounts,
			"eligible_roles": []string{"worker", "pentest", "planner", "auth_logic_tester", "injection_tester", "client_xss_tester"},
		},
		"automation": map[string]any{
			"config":             autoCfg,
			"runtime":            autoRT,
			"running":            autoRunning,
			"observing_canaries": observingCanaries,
			"recent_events":      autoEvents,
		},
		"recent_runs_count": len(recentRuns),
		"benchmarks_count":  len(benchCases),
	})
}

func (s *Server) evolutionPromptPatchesListAPI(w http.ResponseWriter, r *http.Request) {
	items, err := s.listPromptPatches(r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []PromptPatchProposal{}
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "patches": items})
}

func (s *Server) evolutionPromptPatchCreateAPI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetAgent     string   `json:"target_agent"`
		PatchMode       string   `json:"patch_mode"`
		Title           string   `json:"title"`
		Rationale       string   `json:"rationale"`
		Content         string   `json:"content"`
		EvidenceTaskIDs []int64  `json:"evidence_task_ids"`
		SourceMemoryIDs []string `json:"source_memory_ids"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	prop, err := s.createPromptPatchProposal(body.TargetAgent, body.PatchMode, body.Title, body.Rationale, body.Content, body.EvidenceTaskIDs, body.SourceMemoryIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "patch": prop})
}

func (s *Server) evolutionPromptPatchEvaluateAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Cases  []PromptEvalCaseInput  `json:"cases"`
		Policy *evaluation.GatePolicy `json:"policy"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	prop, err := s.evaluatePromptPatch(r.Context(), id, body.Cases, body.Policy)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "patch": prop})
}

func (s *Server) evolutionPromptPatchApplyAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ReviewedBy string `json:"reviewed_by"`
		Force      bool   `json:"force"`
	}
	_ = decode(r, &body)
	prop, err := s.applyPromptPatch(id, body.ReviewedBy, body.Force)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		} else if strings.Contains(err.Error(), "must pass A/B evaluation gate") {
			status = 409
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "patch": prop})
}

func (s *Server) evolutionPromptPatchRejectAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ReviewedBy string `json:"reviewed_by"`
		Reason     string `json:"reason"`
	}
	_ = decode(r, &body)
	prop, err := s.rejectPromptPatch(id, body.ReviewedBy, body.Reason)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "patch": prop})
}

func (s *Server) evolutionPromptPatchRevertAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ReviewedBy string `json:"reviewed_by"`
		Reason     string `json:"reason"`
	}
	_ = decode(r, &body)
	prop, err := s.revertPromptPatch(id, body.ReviewedBy, body.Reason)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "patch": prop})
}

func dedupPositiveInt64(values []int64) []int64 {
	seen := map[int64]struct{}{}
	var out []int64
	for _, v := range values {
		if v > 0 {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}
