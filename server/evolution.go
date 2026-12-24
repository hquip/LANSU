package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/hook"
	"xbai/memory"
	"xbai/skill"
	actool "xbai/tool"
)

const (
	evolutionMemoryProject = "pentest"
	evolverAgentKey        = "evolver"

	evolutionGovernMinTrust           = 0.15
	evolutionGovernMinFeedbackSamples = 3
	evolutionGovernMaxFailureRate     = 0.70
)

const (
	evolverGoalMetMessage     = "任务目标已达成。请按复盘进化流程检查该任务的运行摘要（get_evolution_run_summaries）、漏洞核验状态（list_task_findings / get_finding_validation）与关键 trace：为已检索的历史经验/知识库条目打分（feedback_memory / kb_mark_used），将可跨目标复用的脱敏经验提炼为 draft（propose_memory），结构化核查方法可提交知识库草稿（propose_kb_entry）；如某类已验证手法已成型，可提出 Skill 参考补丁草稿（propose_skill_patch）。"
	evolverTaskTimeoutMessage = "任务达到时长上限结束。请按复盘进化流程检查该任务的运行摘要（get_evolution_run_summaries）、工具失败样本与关键 trace：识别高代价死胡同或误导性历史经验并打分（feedback_memory），将可跨目标复用的脱敏避坑/突破经验提炼为 draft（propose_memory / propose_kb_entry）。"
)

// EvolutionRunRecord persists one observed agent session summary alongside its
// LANSU task/intent attribution so downstream verifiers and the offline evolver
// can score consulted memory entries and inspect failure patterns.
type EvolutionRunRecord struct {
	RecordedAt      time.Time       `json:"recorded_at"`
	TaskID          int64           `json:"task_id,omitempty"`
	IntentID        int64           `json:"intent_id,omitempty"`
	AgentKey        string          `json:"agent_key"`
	Summary         hook.RunSummary `json:"summary"`
	IntentState     string          `json:"intent_state,omitempty"`
	FactsYielded    int             `json:"facts_yielded,omitempty"`
	FindingsYielded int             `json:"findings_yielded,omitempty"`
	AssetsYielded   int             `json:"assets_yielded,omitempty"`
	NoYield         bool            `json:"no_yield,omitempty"`
}

// SkillPatchProposal represents a gated draft reference note under
// <skill>/references/learned/<slug>.md awaiting operator approval or rollback.
type SkillPatchProposal struct {
	ID              string    `json:"id"`
	SkillName       string    `json:"skill_name"`
	RelPath         string    `json:"rel_path"`
	Title           string    `json:"title"`
	Rationale       string    `json:"rationale,omitempty"`
	Content         string    `json:"content"`
	SourceMemoryIDs []string  `json:"source_memory_ids,omitempty"`
	TaskID          int64     `json:"task_id,omitempty"`
	Status          string    `json:"status"` // draft | applied | rejected | reverted
	PreviousContent string    `json:"previous_content,omitempty"`
	HadPrevious     bool      `json:"had_previous,omitempty"`
	ReviewedBy      string    `json:"reviewed_by,omitempty"`
	ReviewReason    string    `json:"review_reason,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type evolutionState struct {
	root            string
	store           *memory.Store
	runsDir         string
	patchesPath     string
	runsMu          sync.Mutex
	patchesMu       sync.Mutex
	promptPatchesMu sync.Mutex
	benchmarksMu    sync.Mutex
	autoMu          sync.Mutex
	eventsMu        sync.Mutex
	harness2Mu         sync.Mutex
	harness2TeleMu     sync.Mutex
	harness2PendingApp map[string]int64
	harness2PendingTrg map[string]int64
	harness2TeleArmed  bool
	graderMu           sync.Mutex
	exoMu              sync.Mutex
	hyperMu            sync.Mutex
	macrosMu           sync.Mutex
	processMu          sync.Mutex
	calibMu            sync.Mutex
	replayMu           sync.Mutex
	domainCache        sync.Map // taskID(int64) -> cachedDomainFingerprint
	reactiveH2      sync.Map // taskID(int64) -> time.Time (last reactive stall refinement)
	autoRunning     atomic.Bool
}

func (s *Server) evolutionState() *evolutionState {
	if s == nil {
		return nil
	}
	s.evolutionOnce.Do(func() {
		base := strings.TrimSpace(s.dataDir)
		if base == "" && s.m != nil {
			base = strings.TrimSpace(s.m.dir)
		}
		if base == "" {
			return
		}
		root := filepath.Join(base, "evolution")
		s.evolution = &evolutionState{
			root:        root,
			store:       memory.New(filepath.Join(root, "memory")),
			runsDir:     filepath.Join(root, "runs"),
			patchesPath: filepath.Join(root, "skill_patches.json"),
		}
	})
	return s.evolution
}

func (s *Server) evolutionStore() *memory.Store {
	if st := s.evolutionState(); st != nil {
		return st.store
	}
	return nil
}

// augmentEvolution wires xbai/memory native tools and xbai/hook.RunObserver
// into live execution roles (worker, pentest) and the offline evolver coach.
func (s *Server) augmentEvolution(ctx context.Context, agentKey string) ([]actool.Tool, *hook.Hooks, string) {
	store := s.evolutionStore()
	if store == nil {
		return nil, nil, ""
	}
	if agent.MaterialAnalysis(ctx) || agent.TaskEvidenceReviewID(ctx) > 0 {
		return nil, nil, ""
	}
	info := agent.RunInfoFrom(ctx)
	h2Hooks, h2Guidance := s.buildHarness2Middleware(agentKey, s.taskDomainFingerprint(info.TaskID))
	switch agentKey {
	case "planner":
		observer := hook.NewRunObserver(hook.ObserverOptions{
			OnComplete: func(_ context.Context, summary hook.RunSummary) {
				s.recordEvolutionRun(info, agentKey, summary)
			},
		})
		tools := memory.NativeTools(store, memory.NativeToolOptions{
			Project:            evolutionMemoryProject,
			CoerceBoundProject: true,
			QueryStatuses:      []string{memory.StatusActive, memory.StatusDraft},
			DefaultSource:      "planner",
			OnQueryIDs:         observer.RecordMemoryIDs,
		})
		hyperPriors := s.buildHyperagentPlannerPriors(info.TaskID)
		guidance := "\n\n【历史经验参考】规划攻击面或遇到停滞预警（盲区自查 / 发散破局）时，可先调 query_memory 检索同类技术栈或阻断现象的历史验证打法，但不得写入或修改经验库。"
		return tools, hook.Compose(observer.Hooks(), h2Hooks), guidance + h2Guidance + hyperPriors
	case "worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester":
		observer := hook.NewRunObserver(hook.ObserverOptions{
			OnComplete: func(_ context.Context, summary hook.RunSummary) {
				s.recordEvolutionRun(info, agentKey, summary)
			},
		})
		source := agentKey
		if info.TaskID > 0 {
			source = fmt.Sprintf("%s:task-%d", agentKey, info.TaskID)
		}
		tools := memory.NativeTools(store, memory.NativeToolOptions{
			Project:            evolutionMemoryProject,
			CoerceBoundProject: true,
			AllowPropose:       true,
			QueryStatuses:      []string{memory.StatusActive, memory.StatusDraft},
			DefaultSource:      source,
			OnQueryIDs:         observer.RecordMemoryIDs,
			SanitizeEntry: func(e *memory.Entry) error {
				if e == nil {
					return nil
				}
				if containsSensitiveSecret(e.Title) || containsSensitiveSecret(e.Content) {
					return errors.New("记忆草稿疑似包含未脱敏凭据或密钥，已拦截；请脱敏后重试")
				}
				if bad, reason := containsShortcutContamination(e.Title + "\n" + e.Content); bad {
					return fmt.Errorf("反捷径防污染拦截：%s", reason)
				}
				e.Title = sanitizePortableLesson(e.Title)
				e.Content = sanitizePortableLesson(e.Content)
				// Cap model-asserted initial trust and zero out success counter so
				// unverified LLM drafts cannot self-promote without real feedback.
				if e.Trust > 0.65 {
					e.Trust = 0.65
				}
				e.Success = 0
				if src := strings.TrimSpace(e.Source); src == "" || strings.ContainsAny(src, " \t\r\n") || len(src) > 48 {
					e.Source = source
				}
				return nil
			},
		})
		exoHooks, exoGuidance := s.buildExoRuntimeHooks(info, agentKey)
		tools = append(tools, s.runMacroPlaybookTool())
		macroGuidance := s.buildMacroGuidance(s.taskDomainFingerprint(info.TaskID))
		guidance := "\n\n【跨任务经验记忆】分析目标组件/鉴权/接口前，可先调 query_memory 检索同类技术栈或漏洞类型的历史验证经验；若本次实测确认了可跨目标复用的绕过手法或高代价死胡同，可调 propose_memory 提交脱敏草稿（严禁写入目标密码/Cookie/Token/私网地址，勿将未证实猜测写进经验）。"
		return tools, hook.Compose(observer.Hooks(), h2Hooks, exoHooks), guidance + h2Guidance + exoGuidance + macroGuidance
	case "retester", "js_analyst", "component_analyst":
		return nil, h2Hooks, h2Guidance
	case evolverAgentKey:
		tools := memory.NativeTools(store, memory.NativeToolOptions{
			Project:            evolutionMemoryProject,
			CoerceBoundProject: true,
			AllowPropose:       true,
			AllowFeedback:      true,
			QueryStatuses:      []string{memory.StatusActive, memory.StatusDraft, memory.StatusDeprecated},
			DefaultSource:      evolverAgentKey,
			SanitizeEntry: func(e *memory.Entry) error {
				if e == nil {
					return nil
				}
				if containsSensitiveSecret(e.Title) || containsSensitiveSecret(e.Content) {
					return errors.New("记忆草稿疑似包含未脱敏凭据或密钥，已拦截；请脱敏后重试")
				}
				if bad, reason := containsShortcutContamination(e.Title + "\n" + e.Content); bad {
					return fmt.Errorf("反捷径防污染拦截：%s", reason)
				}
				e.Title = sanitizePortableLesson(e.Title)
				e.Content = sanitizePortableLesson(e.Content)
				if e.Trust > 0.70 {
					e.Trust = 0.70
				}
				e.Success = 0
				return nil
			},
		})
		tools = append(tools, s.metaHyperTools()...)
		return tools, nil, ""
	default:
		return nil, nil, ""
	}
}

func (s *Server) recordEvolutionRun(info agent.RunInfo, agentKey string, summary hook.RunSummary) {
	st := s.evolutionState()
	if st == nil {
		return
	}
	rec := EvolutionRunRecord{
		RecordedAt: time.Now().UTC(),
		TaskID:     info.TaskID,
		IntentID:   info.IntentID,
		AgentKey:   agentKey,
		Summary:    summary,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	st.runsMu.Lock()
	if err := os.MkdirAll(st.runsDir, 0o700); err != nil {
		st.runsMu.Unlock()
		log.Printf("[evolution] create runs dir failed: %v", err)
		return
	}
	filename := "session.jsonl"
	if info.TaskID > 0 {
		filename = fmt.Sprintf("task-%d.jsonl", info.TaskID)
	}
	f, err := os.OpenFile(filepath.Join(st.runsDir, filename), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		st.runsMu.Unlock()
		log.Printf("[evolution] open run log failed: %v", err)
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
	st.runsMu.Unlock()

	s.observePromptCanaryRun(rec)
	s.observeHarness2CanaryRun(rec)
}

func writeEvolutionRunFileLocked(path string, rows []EvolutionRunRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var buf strings.Builder
	for _, r := range rows {
		if b, err := json.Marshal(r); err == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	return atomicWriteFile(path, []byte(buf.String()), 0o600)
}

// handleWorkerIntentSettled stamps actual post-run business yield (facts, findings,
// assets, terminal state) onto the corresponding EvolutionRunRecord, feeds zero-yield
// starvation observations to active canaries, and triggers a cooldown-guarded reactive
// Harness² refinement when a live task stalls across >=3 consecutive runs.
func (s *Server) handleWorkerIntentSettled(taskIDStr string, intentID int64, finalState string, wrote agent.WriteCounts) {
	if s == nil || intentID <= 0 {
		return
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || taskID <= 0 {
		return
	}

	if wrote.Findings > 0 || finalState == "done" {
		go func(tid int64) {
			fctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.maybeEnqueueBreakthroughFollowupsForTask(fctx, tid)
		}(taskID)
	}

	// Tiered expert escalation ("高级模型出方案 · 低模型实现") + same-route 2nd
	// rejection auto-council ("同一条路线第二次被打回"): run independently of
	// evolutionState so they work even if offline prompt evolution is disabled.
	if wrote.Findings == 0 && (finalState == "exhausted" || finalState == "blocked") {
		s.maybeEscalateIntentToExpertAsync(taskID, intentID, finalState)
		if s.m != nil {
			if tk := s.m.ResolveTask(taskIDStr); tk != nil && tk.Store != nil {
				if refs, rerr := tk.Store.ListReflections(true, 10); rerr == nil {
					for _, ref := range refs {
						if ref.HitCount >= 2 {
							s.maybeAutoCouncilAsync(taskID, "route_rejected_twice",
								fmt.Sprintf("同一路线（%s）第 %d 次被打回/失败：%s",
									preview(firstNonEmpty(ref.Target, ref.Category), 80),
									ref.HitCount,
									preview(ref.RootCause, 160)))
							break
						}
					}
				}
			}
		}
	}

	st := s.evolutionState()
	if st == nil {
		return
	}
	totalWrote := wrote.Facts + wrote.Findings + wrote.Assets + wrote.Intelligence + wrote.Loot
	noYield := totalWrote == 0 && (finalState == "exhausted" || finalState == "blocked" || finalState == "failed")

	var (
		matchedAgent       string
		matchedRecordedAt  time.Time
		newlyNoYield       bool
		consultedMemoryIDs []string
		toolFailures       int
		matchedRec         *EvolutionRunRecord
	)
	path := filepath.Join(st.runsDir, fmt.Sprintf("task-%d.jsonl", taskID))
	st.runsMu.Lock()
	rows, rErr := readEvolutionRunFile(path)
	if rErr == nil && len(rows) > 0 {
		for i := len(rows) - 1; i >= 0; i-- {
			if rows[i].IntentID == intentID {
				newlyNoYield = noYield && !rows[i].NoYield
				rows[i].IntentState = finalState
				rows[i].FactsYielded = wrote.Facts
				rows[i].FindingsYielded = wrote.Findings
				rows[i].AssetsYielded = wrote.Assets
				rows[i].NoYield = noYield
				matchedAgent = rows[i].AgentKey
				matchedRecordedAt = rows[i].RecordedAt
				consultedMemoryIDs = append([]string(nil), rows[i].Summary.ConsultedMemoryIDs...)
				toolFailures = rows[i].Summary.TotalToolFailures
				cp := rows[i]
				matchedRec = &cp
				_ = writeEvolutionRunFileLocked(path, rows)
				break
			}
		}
	}
	st.runsMu.Unlock()

	var processAttributedMemories int
	if matchedRec != nil {
		var acts []db.Activity
		if s.m != nil {
			if tk := s.m.ResolveTask(taskIDStr); tk != nil && tk.Store != nil {
				if page, _, aErr := tk.Store.ActivityPageForTerminalIntent(intentID, 0, 64); aErr == nil {
					acts = page
				}
			}
		}
		procRep := s.scoreAndAttributeRunProcess(*matchedRec, acts)
		processAttributedMemories = len(procRep.AttributedMemories)
		if matchedRec.NoYield {
			s.harvestCounterfactualFromStalledRun(*matchedRec)
		}
	}

	// Closed-loop L1 memory reinforcement fallback: when process-reward scoring
	// did not already credit consulted memories, credit +success on clean
	// high-yield settlement so useful drafts accumulate verification samples
	// without double-counting.
	if processAttributedMemories == 0 && finalState == "done" && (wrote.Findings > 0 || wrote.Facts >= 2) && toolFailures <= 1 && len(consultedMemoryIDs) > 0 {
		if store := s.evolutionStore(); store != nil {
			if stats, fbErr := store.FeedbackWithOptions(memory.FeedbackOptions{
				IDs:        consultedMemoryIDs,
				Project:    evolutionMemoryProject,
				Outcome:    "success",
				TrustDelta: 0.05,
			}); fbErr == nil && stats.Updated > 0 {
				log.Printf("[evolution] task %d intent #%d 产有效成果(%s)，自动回馈 %d 条参考记忆 (+success)",
					taskID, intentID, wrote, stats.Updated)
			}
		}
	}

	if newlyNoYield && matchedAgent != "" {
		s.observeZeroYieldSettlement(matchedAgent, matchedRecordedAt)
	}

	// Reactive stall-triggered Harness² refinement (45-minute per-task cooldown).
	if !noYield {
		return
	}
	if rtCfg, rerr := s.loadAgentRuntime(); rerr == nil && rtCfg.LeanMode {
		return
	}
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.Enabled || !cfg.AutoHarness2Enabled || s.m == nil || s.m.pg == nil {
		return
	}
	recentRuns, err := s.readEvolutionRuns(taskID, 8)
	if err != nil || len(recentRuns) < 3 {
		return
	}
	stalled := 0
	roleCounts := map[string]int{}
	for _, r := range recentRuns {
		if r.NoYield || r.Summary.TotalToolFailures > 0 {
			stalled++
			if allowedPromptEvolutionTarget(r.AgentKey) {
				roleCounts[r.AgentKey]++
			}
		}
	}
	if stalled < 3 {
		return
	}
	now := time.Now().UTC()
	const reactiveCooldown = 45 * time.Minute
	if prev, ok := st.reactiveH2.Load(taskID); ok {
		if lastAt, ok2 := prev.(time.Time); ok2 && now.Sub(lastAt) < reactiveCooldown {
			return
		}
	}
	st.reactiveH2.Store(taskID, now)

	targetRole := defaultString(matchedAgent, "worker")
	bestCnt := 0
	for role, cnt := range roleCounts {
		if cnt > bestCnt {
			targetRole, bestCnt = role, cnt
		}
	}
	if !allowedPromptEvolutionTarget(targetRole) {
		targetRole = "worker"
	}

	go func(tid int64, role string) {
		bgCtx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		h2Rec, h2Err := s.runHarness2Refinement(bgCtx, Harness2RefineRequest{
			TaskID:      tid,
			TargetAgent: role,
			Mode:        "parallel",
			BudgetK:     1,
			AutoApply:   true,
		})
		if h2Err != nil {
			log.Printf("[harness2-reactive] task=%d role=%s skipped: %v", tid, role, h2Err)
			return
		}
		if h2Rec != nil {
			s.recordEvolutionAutoEvent("harness2_reactive_refined", h2Rec.CycleID, "ok",
				fmt.Sprintf("任务 #%d 连续停滞触发实时 Harness² 自愈（%s）：上线 %d 条护栏/指引", tid, role, len(h2Rec.AppliedPlugins)),
				h2Rec.Decision.ContrastSummary)
		}
	}(taskID, targetRole)
}

func (s *Server) readEvolutionRuns(taskID int64, limit int) ([]EvolutionRunRecord, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}
	st.runsMu.Lock()
	defer st.runsMu.Unlock()

	var files []string
	if taskID > 0 {
		files = []string{filepath.Join(st.runsDir, fmt.Sprintf("task-%d.jsonl", taskID))}
	} else {
		entries, err := os.ReadDir(st.runsDir)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".jsonl") {
				files = append(files, filepath.Join(st.runsDir, entry.Name()))
			}
		}
	}
	var out []EvolutionRunRecord
	for _, path := range files {
		rows, err := readEvolutionRunFile(path)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].RecordedAt.After(out[j].RecordedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func readEvolutionRunFile(path string) ([]EvolutionRunRecord, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 32*1024), 512*1024)
	var rows []EvolutionRunRecord
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec EvolutionRunRecord
		if json.Unmarshal([]byte(line), &rec) == nil {
			rows = append(rows, rec)
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return rows, nil
}

func (s *Server) consultedMemoryIDsForTask(taskID int64) []string {
	if taskID <= 0 {
		return nil
	}
	runs, err := s.readEvolutionRuns(taskID, 200)
	if err != nil || len(runs) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var ids []string
	for _, run := range runs {
		for _, id := range run.Summary.ConsultedMemoryIDs {
			if id = strings.TrimSpace(id); id != "" {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// onFindingVerificationOutcome connects LANSU's objective verification verdicts
// (confirmed true findings vs false positives) back into xbai/memory scoring
// and soft-deprecation governance.
func (s *Server) onFindingVerificationOutcome(_ context.Context, findingID int64, verdict, actor string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	var outcome, tag string
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "confirmed":
		outcome = "success"
		tag = "verified-finding"
	case "false_positive":
		outcome = "failure"
		tag = "false-positive"
	default:
		return
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil || finding == nil {
		return
	}
	// Anchor Vault (2610.11464): ONLY human-reviewed ground-truth verdicts are
	// harvested into the isolated Golden Anchor Vault (never AI retester verdicts).
	if strings.EqualFold(strings.TrimSpace(actor), "human") {
		_, _ = s.harvestHumanAnchorFromFinding(context.Background(), findingID, verdict, "auto-human-verdict")
	}
	// Online Reflexion: immediately publish false-positive rejection lessons onto
	// the live task blackboard so sibling workers avoid repeating the same mistake.
	if outcome == "failure" {
		s.recordFindingRejectionReflection(finding, verdict, actor)
	}
	// Automatic KB v2 closed-loop attribution: when a verified confirmed finding
	// is produced by a task that searched KB entries, increment uses on those
	// consulted entries and mark the task's retrieval logs as helpful.
	if outcome == "success" && finding.TaskID != nil && *finding.TaskID > 0 {
		kb := s.m.pg.KB()
		if kbIDs, kerr := kb.ConsultedEntryIDsForTask(*finding.TaskID, 8); kerr == nil && len(kbIDs) > 0 {
			marked := 0
			for _, kbID := range kbIDs {
				if kb.MarkUsed(kbID) == nil {
					marked++
				}
			}
			_, _ = kb.MarkTaskRetrievalsHelpful(*finding.TaskID, true)
			if marked > 0 {
				log.Printf("[evolution] kb feedback finding=%d task=%d marked_used=%d", findingID, *finding.TaskID, marked)
			}
		}
	}
	store := s.evolutionStore()
	if store == nil {
		return
	}
	// Self-Evolution 2.0: auto-extract sanitized regression benchmark from
	// verified true findings and false positives, and feed verdict into active
	// prompt canary guardrails regardless of whether memory was consulted.
	s.maybeAutoExtractBenchmarkFromFinding(findingID)
	s.recordFindingCalibration(finding, verdict, actor)
	s.harvestCounterfactualFromFinding(finding, verdict)
	if finding.TaskID != nil && *finding.TaskID > 0 {
		s.observePromptCanaryFinding(*finding.TaskID, verdict)
	}
	if finding.TaskID == nil || *finding.TaskID <= 0 {
		return
	}
	ids := s.consultedMemoryIDsForTask(*finding.TaskID)
	if len(ids) == 0 {
		return
	}
	tags := []string{tag}
	if vc := memory.NormalizeCategory(finding.VulnClass); vc != "" && vc != "misc" {
		tags = append(tags, vc)
	}
	stats, err := store.FeedbackWithOptions(memory.FeedbackOptions{
		IDs:     ids,
		Project: evolutionMemoryProject,
		Outcome: outcome,
		Tags:    tags,
	})
	if err != nil {
		log.Printf("[evolution] feedback for finding=%d task=%d failed: %v", findingID, *finding.TaskID, err)
		return
	}
	gov, govErr := store.GovernWithOptions(memory.GovernanceOptions{
		Project:            evolutionMemoryProject,
		MinTrust:           evolutionGovernMinTrust,
		MinFeedbackSamples: evolutionGovernMinFeedbackSamples,
		MaxFailureRate:     evolutionGovernMaxFailureRate,
		SoftDeprecate:      true,
	})
	if govErr != nil {
		log.Printf("[evolution] govern after finding=%d failed: %v", findingID, govErr)
		return
	}
	if stats.Updated > 0 || gov.Deprecated > 0 {
		log.Printf("[evolution] referee finding=%d task=%d verdict=%s actor=%s scored=%d deprecated=%d",
			findingID, *finding.TaskID, verdict, actor, stats.Updated, gov.Deprecated)
	}
}

// ---------- Skill Patch Proposals (Layer 2: gated learned references) ----------

func sanitizeLearnedFilename(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, ".md")
	raw = strings.TrimSuffix(raw, ".MD")
	if strings.ContainsAny(raw, `/\`) || strings.Contains(raw, "..") {
		return "", errors.New("filename must be a flat slug without path separators")
	}
	slug := memory.NormalizeCategory(raw)
	if slug == "" || slug == "misc" {
		return "", errors.New("filename must contain ASCII letters or digits (e.g. spring-gateway-bypass.md)")
	}
	return slug + ".md", nil
}

func (s *Server) listSkillPatches(statusFilter string) ([]SkillPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	st.patchesMu.Lock()
	defer st.patchesMu.Unlock()
	all, err := st.readPatchesLocked()
	if err != nil {
		return nil, err
	}
	statusFilter = strings.ToLower(strings.TrimSpace(statusFilter))
	if statusFilter == "" || statusFilter == "all" {
		return all, nil
	}
	out := make([]SkillPatchProposal, 0, len(all))
	for _, p := range all {
		if p.Status == statusFilter {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *Server) createSkillPatchProposal(skillName, filename, title, rationale, content string, sourceMemoryIDs []string, taskID int64) (*SkillPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	skillName = strings.TrimSpace(skillName)
	if !validSkillName(skillName) {
		return nil, fmt.Errorf("invalid skill_name %q", skillName)
	}
	if strings.TrimSpace(s.skillDir) == "" {
		return nil, errors.New("skill directory unavailable")
	}
	skillRoot := filepath.Join(s.skillDir, skillName)
	info, err := os.Stat(skillRoot)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("target skill %q does not exist", skillName)
	}
	safeFile, err := sanitizeLearnedFilename(filename)
	if err != nil {
		return nil, err
	}
	title = strings.TrimSpace(title)
	content = strings.TrimSpace(content)
	if title == "" || content == "" {
		return nil, errors.New("title and content are required")
	}
	if len(content) > 64*1024 {
		return nil, errors.New("skill patch content exceeds 64KB limit")
	}
	relPath := "references/learned/" + safeFile
	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", skillName, relPath, title, now.UnixNano())))
	prop := SkillPatchProposal{
		ID:              "sp-" + hex.EncodeToString(sum[:8]),
		SkillName:       skillName,
		RelPath:         relPath,
		Title:           title,
		Rationale:       strings.TrimSpace(rationale),
		Content:         content,
		SourceMemoryIDs: dedupNonEmpty(sourceMemoryIDs),
		TaskID:          taskID,
		Status:          "draft",
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	st.patchesMu.Lock()
	defer st.patchesMu.Unlock()
	all, err := st.readPatchesLocked()
	if err != nil {
		return nil, err
	}
	all = append([]SkillPatchProposal{prop}, all...)
	if err := st.writePatchesLocked(all); err != nil {
		return nil, err
	}
	return &prop, nil
}

func (s *Server) applySkillPatch(id, reviewedBy string) (*SkillPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	if strings.TrimSpace(s.skillDir) == "" {
		return nil, errors.New("skill directory unavailable")
	}
	st.patchesMu.Lock()
	defer st.patchesMu.Unlock()
	all, err := st.readPatchesLocked()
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
		return nil, fmt.Errorf("skill patch %q not found", id)
	}
	prop := &all[idx]
	if prop.Status != "draft" && prop.Status != "reverted" {
		return nil, fmt.Errorf("skill patch %q is in status %q and cannot be applied", id, prop.Status)
	}
	fullPath, err := s.resolveLearnedPatchFile(prop.SkillName, prop.RelPath)
	if err != nil {
		return nil, err
	}
	if prev, readErr := os.ReadFile(fullPath); readErr == nil {
		prop.PreviousContent = string(prev)
		prop.HadPrevious = true
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(fullPath, []byte(prop.Content+"\n"), 0o644); err != nil {
		return nil, err
	}
	// Verify skill registry still loads cleanly after writing the learned note.
	if _, loadErr := skill.Load(s.skillDir); loadErr != nil {
		if prop.HadPrevious {
			_ = atomicWriteFile(fullPath, []byte(prop.PreviousContent), 0o644)
		} else {
			_ = os.Remove(fullPath)
		}
		return nil, fmt.Errorf("skill reload verification failed (rolled back): %w", loadErr)
	}
	prop.Status = "applied"
	prop.ReviewedBy = defaultString(strings.TrimSpace(reviewedBy), "operator")
	prop.UpdatedAt = time.Now().UTC()
	if err := st.writePatchesLocked(all); err != nil {
		return nil, err
	}
	copied := *prop
	return &copied, nil
}

func (s *Server) rejectSkillPatch(id, reviewedBy, reason string) (*SkillPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.patchesMu.Lock()
	defer st.patchesMu.Unlock()
	all, err := st.readPatchesLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			if all[i].Status == "applied" {
				return nil, fmt.Errorf("skill patch %q is already applied; use revert instead", id)
			}
			all[i].Status = "rejected"
			all[i].ReviewedBy = defaultString(strings.TrimSpace(reviewedBy), "operator")
			all[i].ReviewReason = strings.TrimSpace(reason)
			all[i].UpdatedAt = time.Now().UTC()
			if err := st.writePatchesLocked(all); err != nil {
				return nil, err
			}
			copied := all[i]
			return &copied, nil
		}
	}
	return nil, fmt.Errorf("skill patch %q not found", id)
}

func (s *Server) revertSkillPatch(id, reviewedBy, reason string) (*SkillPatchProposal, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.patchesMu.Lock()
	defer st.patchesMu.Unlock()
	all, err := st.readPatchesLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			prop := &all[i]
			if prop.Status != "applied" {
				return nil, fmt.Errorf("skill patch %q is not applied (status=%s)", id, prop.Status)
			}
			fullPath, err := s.resolveLearnedPatchFile(prop.SkillName, prop.RelPath)
			if err != nil {
				return nil, err
			}
			if prop.HadPrevious {
				if err := atomicWriteFile(fullPath, []byte(prop.PreviousContent), 0o644); err != nil {
					return nil, err
				}
			} else {
				if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, err
				}
			}
			prop.Status = "reverted"
			prop.ReviewedBy = defaultString(strings.TrimSpace(reviewedBy), "operator")
			prop.ReviewReason = strings.TrimSpace(reason)
			prop.UpdatedAt = time.Now().UTC()
			if err := st.writePatchesLocked(all); err != nil {
				return nil, err
			}
			copied := *prop
			return &copied, nil
		}
	}
	return nil, fmt.Errorf("skill patch %q not found", id)
}

func (s *Server) resolveLearnedPatchFile(skillName, relPath string) (string, error) {
	if !validSkillName(skillName) {
		return "", fmt.Errorf("invalid skill name %q", skillName)
	}
	cleanRel := filepath.ToSlash(filepath.Clean(relPath))
	if !strings.HasPrefix(cleanRel, "references/learned/") || !strings.HasSuffix(cleanRel, ".md") {
		return "", fmt.Errorf("skill patch path must stay under references/learned/*.md: %q", relPath)
	}
	base := strings.TrimPrefix(cleanRel, "references/learned/")
	if strings.Contains(base, "/") || base == ".md" {
		return "", fmt.Errorf("invalid learned patch filename: %q", relPath)
	}
	skillRoot, err := filepath.Abs(filepath.Join(s.skillDir, skillName))
	if err != nil {
		return "", err
	}
	fullPath, err := filepath.Abs(filepath.Join(skillRoot, filepath.FromSlash(cleanRel)))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(skillRoot, fullPath)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("skill patch escapes skill directory")
	}
	return fullPath, nil
}

func (st *evolutionState) readPatchesLocked() ([]SkillPatchProposal, error) {
	raw, err := os.ReadFile(st.patchesPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []SkillPatchProposal
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (st *evolutionState) writePatchesLocked(items []SkillPatchProposal) error {
	if err := os.MkdirAll(filepath.Dir(st.patchesPath), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.patchesPath, append(b, '\n'), 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// ---------- Evolver Host Tools & One-Time Seeding ----------

func (s *Server) evolutionTools() []actool.Tool {
	base := []actool.Tool{
		roTool("get_evolution_run_summaries",
			"读取渗透执行阶段的运行摘要（含模型步数、工具失败样本与本次检索过的历史经验 consulted_memory_ids），用于离线复盘归因。",
			objSchema(map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "任务 ID（可选，留空返回最近全部记录）"},
				"limit":   map[string]any{"type": "integer", "description": "返回条数上限（默认 30，最大 200）"},
			}),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					TaskID int64 `json:"task_id"`
					Limit  int   `json:"limit"`
				}
				if len(strings.TrimSpace(string(raw))) > 0 {
					if err := json.Unmarshal(raw, &in); err != nil {
						return actool.Errorf("bad args: " + err.Error()), nil
					}
				}
				rows, err := s.readEvolutionRuns(in.TaskID, in.Limit)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var consultedKB []int64
				if s.m != nil && s.m.pg != nil && in.TaskID > 0 {
					if ids, kerr := s.m.pg.KB().ConsultedEntryIDsForTask(in.TaskID, 20); kerr == nil {
						consultedKB = ids
					}
				}
				return jsonResult(map[string]any{
					"task_id":          in.TaskID,
					"count":            len(rows),
					"consulted_memory": s.consultedMemoryIDsForTask(in.TaskID),
					"consulted_kb_ids": consultedKB,
					"runs":             rows,
				})
			}),
		roTool("list_evolution_skill_patches",
			"列出已提交的 Skill 参考补丁提案（draft/applied/rejected/reverted），用于提案前去重。",
			objSchema(map[string]any{
				"status": strParam("可选过滤状态：draft | applied | rejected | reverted | all"),
			}),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					Status string `json:"status"`
				}
				if len(strings.TrimSpace(string(raw))) > 0 {
					_ = json.Unmarshal(raw, &in)
				}
				items, err := s.listSkillPatches(in.Status)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"count": len(items), "patches": items})
			}),
		wrTool("propose_skill_patch",
			"为已有 Skill 提交一条脱敏参考补丁草稿（仅允许写入目标技能下的 references/learned/<slug>.md，不修改核心 SKILL.md，需人工审批后生效）。",
			objSchema(map[string]any{
				"skill_name":        strParam("目标已有 Skill 目录名，例如 api-recon / sql-injection / ssrf-observation"),
				"filename":          strParam("ASCII 文件名，例如 spring-gateway-bypass.md（自动存放于 references/learned/ 下）"),
				"title":             strParam("补丁简短标题"),
				"rationale":         strParam("为什么值得沉淀到该 Skill（基于哪些已验证发现或高频失败模式）"),
				"content":           strParam("完整 Markdown 参考内容（建议按四段式组织：1.前置指纹/触发特征 → 2.底层机理/缺陷根因 → 3.基础验证构造与对照 → 4.常见拦截点与等价变形；必须脱敏，不含真实凭据/Cookie/私网地址，不堆砌纯 payload 字典或已排除的武器化利用原语）"),
				"source_memory_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "关联的经验 ID 列表"},
				"task_id":           map[string]any{"type": "integer", "description": "来源任务 ID（可选）"},
			}, "skill_name", "filename", "title", "content"),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					SkillName       string   `json:"skill_name"`
					Filename        string   `json:"filename"`
					Title           string   `json:"title"`
					Rationale       string   `json:"rationale"`
					Content         string   `json:"content"`
					SourceMemoryIDs []string `json:"source_memory_ids"`
					TaskID          int64    `json:"task_id"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf("bad args: " + err.Error()), nil
				}
				prop, err := s.createSkillPatchProposal(in.SkillName, in.Filename, in.Title, in.Rationale, in.Content, in.SourceMemoryIDs, in.TaskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"proposed": true, "patch": prop})
			}),
		wrTool("propose_kb_entry",
			"向 Phase 2 知识库（kb_entries）提交一条脱敏的结构化方法/核查条目草稿（系统强制写为 status=draft，待人工在知识库页审核采纳后才进入默认检索；同标题按归一化键自动去重，不覆盖人工整理正文）。",
			objSchema(map[string]any{
				"title":        strParam("条目标题（简明、可跨目标复用，如「Spring Boot Actuator 敏感端点核查与误报边界」）"),
				"description":  strParam("一句话核心摘要（命中症状、适用前提与预期判断）"),
				"detail":          strParam("详细 Markdown 核查步骤、判定依据与误报边界（建议按四段式组织：前置指纹/触发特征 → 底层机理/缺陷根因 → 基础验证构造与对照 → 常见拦截点与等价变形；必须完全脱敏，严禁出现真实目标 IP/域名/账号/Token）"),
				"precondition":    strParam("可选（四段式①）：前置指纹/触发特征（组件/版本/配置前提与可观察特征）"),
				"mechanism":       strParam("可选（四段式②）：底层机理/缺陷根因（解析差异、信任边界失效或数据流落点）"),
				"baseline":        strParam("可选（四段式③）：基础验证构造与对照（最小可证伪构造、正常/负对照与终态判据）"),
				"bypass_variants": strParam("可选（四段式④）：常见拦截点与等价变形（WAF/网关校验点与授权范围内等价检测变形，不含武器化利用链）"),
				"commands":     map[string]any{"type": "array", "items": strParam("脱敏示例命令（用占位符 <TARGET>）"), "description": "可选：脱敏参考命令列表"},
				"tags":         map[string]any{"type": "array", "items": strParam("标签"), "description": "可选：英文/中文检索标签"},
				"layer":        strParam("知识分层：general | object | infra | weakness | evidence（默认 weakness）"),
				"products":     map[string]any{"type": "array", "items": strParam("组件/产品名"), "description": "可选：涉及产品名，如 [\"spring\",\"nacos\"]"},
				"vuln_classes": map[string]any{"type": "array", "items": strParam("漏洞类"), "description": "可选：漏洞类型，如 [\"idor\",\"business_logic\"]"},
				"cve_ids":      map[string]any{"type": "array", "items": strParam("CVE 编号"), "description": "可选：关联 CVE 列表"},
				"confidence":   strParam("置信度：observed（默认，基于实测确认）| inferred"),
				"task_id":      map[string]any{"type": "integer", "description": "来源任务 ID（可选）"},
				"finding_id":   map[string]any{"type": "integer", "description": "来源漏洞 ID（可选）"},
			}, "title", "description"),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in evolverKBProposalInput
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf("bad args: " + err.Error()), nil
				}
				entry, created, err := s.proposeKBEntryFromEvolver(in)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"proposed": true,
					"created":  created,
					"status":   entry.Status,
					"entry": map[string]any{
						"id":          entry.ID,
						"title":       entry.Title,
						"layer":       entry.Layer,
						"status":      entry.Status,
						"origin":      entry.Origin,
						"tags":        entry.Tags,
						"products":    entry.Products,
						"vuln_classes": entry.VulnClasses,
					},
				})
			}),
	}
	out := append(base, s.evolutionPolicyTools()...)
	out = append(out, s.harness2Tools()...)
	return append(out, s.proposeMacroPlaybookTool())
}

func (s *Server) seedEvolutionTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	bindings := json.RawMessage(`["evolver"]`)
	for _, t := range s.evolutionTools() {
		schema, _ := json.Marshal(t.Spec().Parameters)
		if err := s.m.pg.SeedTool(t.Spec().Name, t.Spec().Description, schema, bindings); err != nil {
			log.Printf("[evolution] seed tool %s failed: %v", t.Spec().Name, err)
		}
	}
}

// seedEvolverAgent seeds the fixed background "复盘进化" (evolver) coach agent
// and its goal-met/task-timeout trigger once on startup (gated by flag so user
// edits, prompt updates, or disabling the trigger survive restarts).
func (s *Server) seedEvolverAgent() {
	const flag = "evolver_agent_seed_v1"
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if s.m.pg.GetBool(flag, false) {
		s.seedEvolverAutoToolsV2()
		s.seedEvolverHarness2ToolsV3()
		s.seedEvolverKBToolsV4()
		s.seedEvolverFourPartV5()
		return
	}
	defer func() {
		_ = s.m.pg.SetBool(flag, true)
		s.seedEvolverAutoToolsV2()
		s.seedEvolverHarness2ToolsV3()
		s.seedEvolverKBToolsV4()
		s.seedEvolverFourPartV5()
	}()

	if exist, _ := s.m.pg.GetAgentByKey(evolverAgentKey); exist != nil {
		return // key already occupied by a user-defined agent
	}
	a, err := s.m.pg.CreateAgent(evolverAgentKey, "复盘进化",
		"离线渗透复盘进化教练：在任务达标或超时后分析轨迹与核验结果，给历史经验打分并提炼脱敏经验草稿与 Skill 参考补丁。")
	if err != nil {
		log.Printf("[evolution] create evolver agent failed: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.EvolverDefaultPrompt); err != nil {
		log.Printf("[evolution] seed evolver prompt failed: %v", err)
	}
	if err := s.m.pg.SetAgentTriggerBehavior(evolverAgentKey, "serial", "all", 1); err != nil {
		log.Printf("[evolution] set evolver trigger behavior failed: %v", err)
	}
	if err := s.m.pg.AddAgentToToolBinding(evolverAgentKey, []string{
		"list_task_findings",
		"get_task_node_detail",
		"get_task_worker_trace",
		"list_task_worker_traces",
		"search_task_worker_traces",
		"get_task_graph",
		"get_finding_validation",
		"get_evolution_run_summaries",
		"list_evolution_skill_patches",
		"propose_skill_patch",
		"list_evolution_prompt_patches",
		"propose_prompt_patch",
		"extract_benchmark_from_finding",
	}); err != nil {
		log.Printf("[evolution] bind evolver tools failed: %v", err)
	}
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:           evolverAgentKey,
		Enabled:            true,
		OnGoalMet:          true,
		OnTaskTimeout:      true,
		GoalMessage:        evolverGoalMetMessage,
		TaskTimeoutMessage: evolverTaskTimeoutMessage,
	}); err != nil {
		log.Printf("[evolution] create evolver trigger failed: %v", err)
	}
	log.Printf("[evolution] 已预置「复盘进化」agent + 任务完成/超时离线复盘触发器")
}

func (s *Server) seedEvolverAutoToolsV2() {
	const flag = "evolver_auto_tools_v2"
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if s.m.pg.GetBool(flag, false) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding(evolverAgentKey, []string{"extract_benchmark_from_finding"}); err != nil {
		log.Printf("[evolution] bind v2 evolver tools failed: %v", err)
		return
	}
	_ = s.m.pg.SetBool(flag, true)
}

func (s *Server) seedEvolverHarness2ToolsV3() {
	const flag = "evolver_harness2_tools_v3"
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if s.m.pg.GetBool(flag, false) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding(evolverAgentKey, []string{
		"harness2_list_plugins",
		"harness2_propose_plugin",
		"harness2_library_query",
	}); err != nil {
		log.Printf("[evolution] bind v3 harness2 evolver tools failed: %v", err)
		return
	}
	_ = s.m.pg.SetBool(flag, true)
}

func (s *Server) seedEvolverKBToolsV4() {
	const flag = "evolver_kb_tools_v4"
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if s.m.pg.GetBool(flag, false) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding(evolverAgentKey, []string{
		"propose_kb_entry",
		"kb_search",
		"kb_get",
		"kb_mark_used",
	}); err != nil {
		log.Printf("[evolution] bind v4 kb evolver tools failed: %v", err)
		return
	}
	if row, err := s.m.pg.GetAgentByKey(evolverAgentKey); err == nil && row != nil {
		if cur, cerr := s.m.pg.CurrentPrompt(row.ID); cerr == nil && (cur == "" || cur == agent.EvolverLegacyPrompt) {
			if _, uerr := s.m.pg.ResetPromptToDefault(row.ID, agent.EvolverDefaultPrompt); uerr != nil {
				log.Printf("[evolution] upgrade evolver prompt to v4 failed: %v", uerr)
			}
		}
	}
	_ = s.m.pg.SetBool(flag, true)
}

type evolverFourPartUpgrader interface {
	GetBool(key string, fallback bool) bool
	SetBool(key string, val bool) error
	EnsureToolParameter(key, name string, definition json.RawMessage) error
	GetAgentByKey(key string) (*db.Agent, error)
	CurrentPrompt(agentID int64) (string, error)
	ResetPromptToDefault(agentID int64, body string) (int, error)
}

func proposeKBEntryFourPartParamDefs() []struct {
	name string
	def  map[string]any
} {
	return []struct {
		name string
		def  map[string]any
	}{
		{name: "precondition", def: strParam("可选（四段式①）：前置指纹/触发特征（组件/版本/配置前提与可观察特征）")},
		{name: "mechanism", def: strParam("可选（四段式②）：底层机理/缺陷根因（解析差异、信任边界失效或数据流落点）")},
		{name: "baseline", def: strParam("可选（四段式③）：基础验证构造与对照（最小可证伪构造、正常/负对照与终态判据）")},
		{name: "bypass_variants", def: strParam("可选（四段式④）：常见拦截点与等价变形（WAF/网关校验点与授权范围内等价检测变形，不含武器化利用链）")},
	}
}

func (s *Server) seedEvolverFourPartV5() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	runEvolverFourPartV5(s.m.pg)
}

// runEvolverFourPartV5 upgrades existing DBs in place: adds the four optional
// structured parameters to propose_kb_entry without overwriting user edits, and
// advances the evolver default prompt only if it still matches an unmodified
// stock prompt.
func runEvolverFourPartV5(u evolverFourPartUpgrader) {
	const flag = "evolver_four_part_v5"
	if u == nil || u.GetBool(flag, false) {
		return
	}
	for _, p := range proposeKBEntryFourPartParamDefs() {
		raw, err := json.Marshal(p.def)
		if err != nil {
			log.Printf("[evolution] marshal v5 param %s failed: %v", p.name, err)
			return
		}
		if err := u.EnsureToolParameter("propose_kb_entry", p.name, raw); err != nil {
			log.Printf("[evolution] ensure v5 propose_kb_entry param %s failed: %v", p.name, err)
			return
		}
	}
	if row, err := u.GetAgentByKey(evolverAgentKey); err == nil && row != nil {
		if cur, cerr := u.CurrentPrompt(row.ID); cerr == nil &&
			(cur == "" || cur == agent.EvolverLegacyPrompt || cur == agent.EvolverKBV4Prompt) {
			if _, uerr := u.ResetPromptToDefault(row.ID, agent.EvolverDefaultPrompt); uerr != nil {
				log.Printf("[evolution] upgrade evolver prompt to v5 failed: %v", uerr)
				return
			}
		}
	}
	_ = u.SetBool(flag, true)
}

type evolverKBProposalInput struct {
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Detail         string   `json:"detail"`
	Precondition   string   `json:"precondition,omitempty"`
	Mechanism      string   `json:"mechanism,omitempty"`
	Baseline       string   `json:"baseline,omitempty"`
	BypassVariants string   `json:"bypass_variants,omitempty"`
	Commands       []string `json:"commands"`
	Tags           []string `json:"tags"`
	Layer          string   `json:"layer"`
	Products       []string `json:"products"`
	VulnClasses    []string `json:"vuln_classes"`
	CVEIDs         []string `json:"cve_ids"`
	Confidence     string   `json:"confidence"`
	TaskID         int64    `json:"task_id"`
	FindingID      int64    `json:"finding_id"`
}

func sanitizeAndBuildKBProposal(in evolverKBProposalInput) (db.KBEntryInput, error) {
	title := strings.TrimSpace(in.Title)
	desc := strings.TrimSpace(in.Description)
	detail := strings.TrimSpace(in.Detail)
	precondition := strings.TrimSpace(in.Precondition)
	mechanism := strings.TrimSpace(in.Mechanism)
	baseline := strings.TrimSpace(in.Baseline)
	bypassVariants := strings.TrimSpace(in.BypassVariants)
	if title == "" {
		return db.KBEntryInput{}, errors.New("title 不能为空")
	}
	if desc == "" && detail == "" && precondition == "" && mechanism == "" && baseline == "" && bypassVariants == "" {
		return db.KBEntryInput{}, errors.New("description 或 detail 至少填写一项")
	}
	checkTexts := []string{title, desc, detail, precondition, mechanism, baseline, bypassVariants}
	checkTexts = append(checkTexts, in.Commands...)
	for _, txt := range checkTexts {
		if containsSensitiveSecret(txt) {
			return db.KBEntryInput{}, errors.New("知识库草稿疑似包含未脱敏凭据或密钥，已拦截；请脱敏后重试")
		}
		if bad, reason := containsShortcutContamination(txt); bad {
			return db.KBEntryInput{}, fmt.Errorf("反捷径防污染拦截：%s", reason)
		}
	}
	title = sanitizePortableLesson(title)
	desc = sanitizePortableLesson(desc)
	detail = sanitizePortableLesson(detail)
	appendFourPart := func(heading, raw string) {
		val := strings.TrimSpace(sanitizePortableLesson(raw))
		if val == "" || strings.Contains(detail, val) {
			return
		}
		if detail != "" {
			detail += "\n\n"
		}
		detail += heading + val
	}
	appendFourPart("前置指纹/触发特征：", precondition)
	appendFourPart("底层机理/缺陷根因：", mechanism)
	appendFourPart("基础验证构造与对照：", baseline)
	appendFourPart("常见拦截点与等价变形：", bypassVariants)
	cmds := make([]string, 0, len(in.Commands))
	for _, c := range in.Commands {
		if sc := strings.TrimSpace(sanitizePortableLesson(c)); sc != "" {
			cmds = append(cmds, sc)
		}
	}
	layer := strings.ToLower(strings.TrimSpace(in.Layer))
	if layer == "" {
		layer = db.KBLayerWeakness
	}
	if !db.ValidKBLayer(layer) {
		return db.KBEntryInput{}, fmt.Errorf("不支持的知识分层 %q（可选 general/object/infra/weakness/evidence）", in.Layer)
	}
	conf := strings.ToLower(strings.TrimSpace(in.Confidence))
	if conf == "" {
		conf = db.KBConfidenceObserved
	}
	if !db.ValidKBConfidence(conf) {
		conf = db.KBConfidenceObserved
	}
	var taskIDPtr, findingIDPtr *int64
	if in.TaskID > 0 {
		v := in.TaskID
		taskIDPtr = &v
	}
	if in.FindingID > 0 {
		v := in.FindingID
		findingIDPtr = &v
	}
	return db.KBEntryInput{
		Title:       title,
		Description: desc,
		Detail:      detail,
		Commands:    cmds,
		Tags:        in.Tags,
		Layer:       layer,
		Origin:      db.KBOriginLearned,
		Status:      db.KBStatusDraft, // 强制草稿态：须人工在知识库页审核采纳
		Confidence:  conf,
		Source:      "evolver:offline-reflection",
		TaskID:      taskIDPtr,
		FindingID:   findingIDPtr,
		CreatedBy:   evolverAgentKey,
		Products:    in.Products,
		VulnClasses: in.VulnClasses,
		CVEIDs:      in.CVEIDs,
	}, nil
}

func (s *Server) proposeKBEntryFromEvolver(in evolverKBProposalInput) (*db.KBEntry, bool, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, false, errors.New("知识库存储未就绪")
	}
	entryIn, err := sanitizeAndBuildKBProposal(in)
	if err != nil {
		return nil, false, err
	}
	// Always force draft status regardless of learnedStatus setting so evolver
	// proposals go through explicit operator review on /system/knowledge.
	entryIn.Status = db.KBStatusDraft
	return s.m.pg.KB().UpsertLearned(entryIn)
}

// ---------- HTTP API Endpoints (/api/evolution/...) ----------

func (s *Server) evolutionMemoryListAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution memory store unavailable")
		return
	}
	q := r.URL.Query()
	project := defaultString(strings.TrimSpace(q.Get("project")), evolutionMemoryProject)
	statusParam := strings.ToLower(strings.TrimSpace(q.Get("status")))
	opts := memory.QueryOptions{
		Project:       project,
		Category:      strings.TrimSpace(q.Get("category")),
		Keyword:       strings.TrimSpace(q.Get("keyword")),
		Limit:         atoiDefault(q.Get("limit"), 50),
		StrictProject: project != "",
	}
	if rawTags := strings.TrimSpace(q.Get("tags")); rawTags != "" {
		for _, tag := range strings.Split(rawTags, ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				opts.Tags = append(opts.Tags, tag)
			}
		}
	}
	switch statusParam {
	case "", "all":
		opts.IncludeAllStatuses = true
	default:
		for _, part := range strings.Split(statusParam, ",") {
			if part = strings.TrimSpace(part); part != "" {
				opts.Statuses = append(opts.Statuses, part)
			}
		}
	}
	rows, err := store.QueryWithError(opts)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if rows == nil {
		rows = []memory.Entry{}
	}
	writeJSON(w, 200, map[string]any{"project": project, "count": len(rows), "entries": rows})
}

func (s *Server) evolutionMemoryCreateAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution memory store unavailable")
		return
	}
	var body struct {
		Project  string   `json:"project"`
		Category string   `json:"category"`
		Status   string   `json:"status"`
		Title    string   `json:"title"`
		Content  string   `json:"content"`
		Tags     []string `json:"tags"`
		Source   string   `json:"source"`
		Trust    float64  `json:"trust"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	status := memory.StatusDraft
	if strings.TrimSpace(body.Status) != "" {
		parsed, err := memory.ParseStatus(body.Status)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		status = parsed
	}
	entry := memory.Entry{
		Project:  defaultString(strings.TrimSpace(body.Project), evolutionMemoryProject),
		Category: defaultString(strings.TrimSpace(body.Category), "security"),
		Status:   status,
		Title:    body.Title,
		Content:  body.Content,
		Tags:     body.Tags,
		Source:   defaultString(strings.TrimSpace(body.Source), "operator"),
		Trust:    body.Trust,
	}
	if strings.TrimSpace(entry.Title) == "" && strings.TrimSpace(entry.Content) == "" {
		writeErr(w, 400, "title or content is required")
		return
	}
	if err := store.Append(entry); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Reload latest entry ID via deterministic lookup.
	rows, _ := store.QueryWithError(memory.QueryOptions{
		Project:            entry.Project,
		Category:           entry.Category,
		Keyword:            defaultString(strings.TrimSpace(entry.Title), strings.TrimSpace(entry.Content)),
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              5,
	})
	var created any = entry
	for _, row := range rows {
		if strings.TrimSpace(row.Title) == strings.TrimSpace(entry.Title) && strings.TrimSpace(row.Content) == strings.TrimSpace(entry.Content) {
			created = row
			break
		}
	}
	writeJSON(w, 201, map[string]any{"ok": true, "entry": created})
}

func (s *Server) evolutionMemoryPromoteAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution memory store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "memory id required")
		return
	}
	var body struct {
		Project    string `json:"project"`
		ReviewedBy string `json:"reviewed_by"`
	}
	_ = decode(r, &body)
	project := defaultString(strings.TrimSpace(body.Project), evolutionMemoryProject)
	stats, err := store.Promote([]string{id}, project, defaultString(strings.TrimSpace(body.ReviewedBy), "operator"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if stats.Updated == 0 {
		writeErr(w, 404, "memory entry not found")
		return
	}
	entry, _, _ := store.Get(id, project)
	writeJSON(w, 200, map[string]any{"ok": true, "stats": stats, "entry": entry})
}

func (s *Server) evolutionMemoryDeprecateAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution memory store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "memory id required")
		return
	}
	var body struct {
		Project string `json:"project"`
		Reason  string `json:"reason"`
	}
	_ = decode(r, &body)
	project := defaultString(strings.TrimSpace(body.Project), evolutionMemoryProject)
	stats, err := store.Deprecate([]string{id}, project, defaultString(strings.TrimSpace(body.Reason), "operator_rollback"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if stats.Updated == 0 {
		writeErr(w, 404, "memory entry not found")
		return
	}
	entry, _, _ := store.Get(id, project)
	writeJSON(w, 200, map[string]any{"ok": true, "stats": stats, "entry": entry})
}

func (s *Server) evolutionMemoryFeedbackAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution memory store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "memory id required")
		return
	}
	var body struct {
		Project    string   `json:"project"`
		Outcome    string   `json:"outcome"`
		TrustDelta float64  `json:"trust_delta"`
		Tags       []string `json:"tags"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	project := defaultString(strings.TrimSpace(body.Project), evolutionMemoryProject)
	stats, err := store.FeedbackWithOptions(memory.FeedbackOptions{
		IDs:        []string{id},
		Project:    project,
		Outcome:    body.Outcome,
		TrustDelta: body.TrustDelta,
		Tags:       body.Tags,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if stats.Updated == 0 {
		writeErr(w, 404, "memory entry not found")
		return
	}
	entry, _, _ := store.Get(id, project)
	writeJSON(w, 200, map[string]any{"ok": true, "stats": stats, "entry": entry})
}

func (s *Server) evolutionMemoryGovernAPI(w http.ResponseWriter, r *http.Request) {
	store := s.evolutionStore()
	if store == nil {
		writeErr(w, 503, "evolution memory store unavailable")
		return
	}
	var body struct {
		Project            string  `json:"project"`
		MinTrust           float64 `json:"min_trust"`
		MaxPerCategory     int     `json:"max_per_category"`
		MaxAgeDays         int     `json:"max_age_days"`
		MinFeedbackSamples int     `json:"min_feedback_samples"`
		MaxFailureRate     float64 `json:"max_failure_rate"`
		HardDelete         bool    `json:"hard_delete"`
		DryRun             bool    `json:"dry_run"`
	}
	_ = decode(r, &body)
	minTrust := body.MinTrust
	if minTrust <= 0 {
		minTrust = evolutionGovernMinTrust
	}
	minSamples := body.MinFeedbackSamples
	if minSamples <= 0 {
		minSamples = evolutionGovernMinFeedbackSamples
	}
	maxFail := body.MaxFailureRate
	if maxFail <= 0 {
		maxFail = evolutionGovernMaxFailureRate
	}
	stats, err := store.GovernWithOptions(memory.GovernanceOptions{
		Project:            defaultString(strings.TrimSpace(body.Project), evolutionMemoryProject),
		MinTrust:           minTrust,
		MaxPerCategory:     body.MaxPerCategory,
		MaxAgeDays:         body.MaxAgeDays,
		MinFeedbackSamples: minSamples,
		MaxFailureRate:     maxFail,
		SoftDeprecate:      !body.HardDelete,
		DryRun:             body.DryRun,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "stats": stats})
}

func (s *Server) evolutionRunsAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var taskID int64
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			writeErr(w, 400, "invalid task_id")
			return
		}
		taskID = parsed
	}
	limit := atoiDefault(q.Get("limit"), 30)
	rows, err := s.readEvolutionRuns(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rows == nil {
		rows = []EvolutionRunRecord{}
	}
	writeJSON(w, 200, map[string]any{
		"task_id":          taskID,
		"count":            len(rows),
		"consulted_memory": s.consultedMemoryIDsForTask(taskID),
		"runs":             rows,
	})
}

func (s *Server) evolutionSkillPatchesListAPI(w http.ResponseWriter, r *http.Request) {
	items, err := s.listSkillPatches(r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []SkillPatchProposal{}
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "patches": items})
}

func (s *Server) evolutionSkillPatchApplyAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ReviewedBy string `json:"reviewed_by"`
	}
	_ = decode(r, &body)
	prop, err := s.applySkillPatch(id, body.ReviewedBy)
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

func (s *Server) evolutionSkillPatchRejectAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ReviewedBy string `json:"reviewed_by"`
		Reason     string `json:"reason"`
	}
	_ = decode(r, &body)
	prop, err := s.rejectSkillPatch(id, body.ReviewedBy, body.Reason)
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

func (s *Server) evolutionSkillPatchRevertAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ReviewedBy string `json:"reviewed_by"`
		Reason     string `json:"reason"`
	}
	_ = decode(r, &body)
	prop, err := s.revertSkillPatch(id, body.ReviewedBy, body.Reason)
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

func (s *Server) evolutionTaskReflectAPI(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if a, err := s.m.pg.GetAgentByKey(evolverAgentKey); err != nil || a == nil {
		writeErr(w, 404, "evolver agent not configured")
		return
	}
	title := fmt.Sprintf("复盘进化 · task#%d", taskID)
	conv, err := s.m.pg.CreateConversation(evolverAgentKey, title, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	msg := fmt.Sprintf("手动触发任务 #%d 复盘。\n%s", taskID, evolverGoalMetMessage)
	queued := false
	if s.chatAgentRef() != nil {
		s.StartTriggeredRunWithConversation(evolverAgentKey, title, msg, taskID, false, task.Description, task.Goal, conv.ID)
		queued = true
	}
	writeJSON(w, 202, map[string]any{
		"ok":              true,
		"task_id":         taskID,
		"conversation_id": conv.ID,
		"queued":          queued,
	})
}

func defaultString(val, fallback string) string {
	if val != "" {
		return val
	}
	return fallback
}

func dedupNonEmpty(values []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}
