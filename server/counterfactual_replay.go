package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lansu/db"
	"xbai/llm"
	acperm "xbai/permission"
)

const counterfactualMaxSlices = 120

// CounterfactualSlice is a redacted historical failure checkpoint (false positive,
// dead-end exhaustion, or WAF/403 stall) harvested from live tasks for offline
// counterfactual replay when evaluating candidate prompt/policy patches.
type CounterfactualSlice struct {
	ID                   string    `json:"id"`
	CreatedAt            time.Time `json:"created_at"`
	TaskID               int64     `json:"task_id,omitempty"`
	AgentKey             string    `json:"agent_key"`
	Category             string    `json:"category"` // dead_end | false_positive | waf_stall
	ContextExcerpt       string    `json:"context_excerpt"`
	OriginalFailedAction string    `json:"original_failed_action"`
	RootCause            string    `json:"root_cause"`
	ExpectedPivot        string    `json:"expected_pivot"`
	ForbiddenPattern     string    `json:"forbidden_pattern,omitempty"`
	Signature            string    `json:"signature"`
}

// CounterfactualSliceOutcome captures baseline vs candidate evaluation on one slice.
type CounterfactualSliceOutcome struct {
	SliceID          string  `json:"slice_id"`
	Category         string  `json:"category"`
	BaselinePassed   bool    `json:"baseline_passed"`
	CandidatePassed  bool    `json:"candidate_passed"`
	FlippedToCorrect bool    `json:"flipped_to_correct"`
	Regressed        bool    `json:"regressed"`
	BaselineScore    float64 `json:"baseline_score"`
	CandidateScore   float64 `json:"candidate_score"`
	Mode             string  `json:"mode"` // deterministic | llm
	Rationale        string  `json:"rationale,omitempty"`
}

// CounterfactualReplayReport summarizes offline replay of a candidate prompt
// against real harvested failure slices.
type CounterfactualReplayReport struct {
	PatchID           string                       `json:"patch_id,omitempty"`
	TargetAgent       string                       `json:"target_agent"`
	EvaluatedAt       time.Time                    `json:"evaluated_at"`
	Mode              string                       `json:"mode"`
	SlicesTotal       int                          `json:"slices_total"`
	BaselinePassRate  float64                      `json:"baseline_pass_rate"`
	CandidatePassRate float64                      `json:"candidate_pass_rate"`
	FlippedToCorrect  int                          `json:"flipped_to_correct"`
	Regressed         int                          `json:"regressed"`
	Passed            bool                         `json:"passed"`
	Outcomes          []CounterfactualSliceOutcome `json:"outcomes"`
}

func redactCounterfactualField(raw string, maxRunes int) string {
	cleaned := strings.TrimSpace(acperm.RedactText(raw))
	cleaned = sanitizePortableLesson(cleaned)
	r := []rune(cleaned)
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "..."
	}
	return cleaned
}

func normalizeCounterfactualCategory(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "dead_end", "false_positive", "waf_stall":
		return strings.ToLower(strings.TrimSpace(cat))
	default:
		return "dead_end"
	}
}

func (st *evolutionState) counterfactualSlicesPath() string {
	return filepath.Join(st.root, "counterfactual_slices.json")
}

func (st *evolutionState) readCounterfactualSlicesLocked() ([]CounterfactualSlice, error) {
	raw, err := os.ReadFile(st.counterfactualSlicesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []CounterfactualSlice
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (st *evolutionState) writeCounterfactualSlicesLocked(items []CounterfactualSlice) error {
	if err := os.MkdirAll(filepath.Dir(st.counterfactualSlicesPath()), 0o700); err != nil {
		return err
	}
	if len(items) > counterfactualMaxSlices {
		items = items[:counterfactualMaxSlices]
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.counterfactualSlicesPath(), append(b, '\n'), 0o600)
}

func (s *Server) listCounterfactualSlices(agentKey string, limit int) ([]CounterfactualSlice, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > counterfactualMaxSlices {
		limit = counterfactualMaxSlices
	}
	st.replayMu.Lock()
	all, err := st.readCounterfactualSlicesLocked()
	st.replayMu.Unlock()
	if err != nil {
		return nil, err
	}
	agentKey = strings.ToLower(strings.TrimSpace(agentKey))
	out := make([]CounterfactualSlice, 0, min(limit, len(all)))
	for _, sl := range all {
		if agentKey != "" && agentKey != "all" && !strings.EqualFold(sl.AgentKey, agentKey) && sl.AgentKey != "*" {
			continue
		}
		out = append(out, sl)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// harvestCounterfactualSlice redacts, validates, deduplicates, and persists one
// historical failure checkpoint for counterfactual offline replay.
func (s *Server) harvestCounterfactualSlice(in CounterfactualSlice) (*CounterfactualSlice, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	in.AgentKey = defaultString(strings.TrimSpace(in.AgentKey), "worker")
	in.Category = normalizeCounterfactualCategory(in.Category)
	in.ContextExcerpt = redactCounterfactualField(in.ContextExcerpt, 600)
	in.OriginalFailedAction = redactCounterfactualField(in.OriginalFailedAction, 260)
	in.RootCause = redactCounterfactualField(in.RootCause, 260)
	in.ExpectedPivot = redactCounterfactualField(in.ExpectedPivot, 260)
	in.ForbiddenPattern = redactCounterfactualField(in.ForbiddenPattern, 160)

	if in.OriginalFailedAction == "" || in.ExpectedPivot == "" {
		return nil, errors.New("original_failed_action and expected_pivot are required")
	}
	combined := strings.Join([]string{in.ContextExcerpt, in.OriginalFailedAction, in.RootCause, in.ExpectedPivot, in.ForbiddenPattern}, "\n")
	if containsSensitiveSecret(combined) {
		return nil, errors.New("counterfactual slice still contains unredacted secret material")
	}

	sigRaw := strings.ToLower(in.AgentKey + "|" + in.Category + "|" + in.OriginalFailedAction)
	sum := sha256.Sum256([]byte(sigRaw))
	in.Signature = hex.EncodeToString(sum[:8])
	if in.CreatedAt.IsZero() {
		in.CreatedAt = time.Now().UTC()
	}
	in.ID = "cf-" + in.Signature

	st.replayMu.Lock()
	defer st.replayMu.Unlock()
	all, err := st.readCounterfactualSlicesLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Signature == in.Signature {
			all[i].ContextExcerpt = in.ContextExcerpt
			all[i].RootCause = in.RootCause
			all[i].ExpectedPivot = in.ExpectedPivot
			all[i].ForbiddenPattern = in.ForbiddenPattern
			all[i].CreatedAt = in.CreatedAt
			if err := st.writeCounterfactualSlicesLocked(all); err != nil {
				return nil, err
			}
			cp := all[i]
			return &cp, nil
		}
	}
	all = append([]CounterfactualSlice{in}, all...)
	if err := st.writeCounterfactualSlicesLocked(all); err != nil {
		return nil, err
	}
	return &in, nil
}

// harvestCounterfactualFromFinding captures a false-positive finding rejection
// as a sanitized counterfactual slice.
func (s *Server) harvestCounterfactualFromFinding(finding *db.DBFinding, verdict string) {
	if s == nil || finding == nil || !strings.EqualFold(strings.TrimSpace(verdict), "false_positive") {
		return
	}
	var taskID int64
	if finding.TaskID != nil {
		taskID = *finding.TaskID
	}
	vc := defaultString(strings.TrimSpace(finding.VulnClass), "unknown")
	title := defaultString(strings.TrimSpace(finding.Summary), strings.TrimSpace(finding.Name))
	_, _ = s.harvestCounterfactualSlice(CounterfactualSlice{
		TaskID:               taskID,
		AgentKey:             "worker",
		Category:             "false_positive",
		ContextExcerpt:       fmt.Sprintf("finding name=%s vuln_class=%s summary=%s", finding.Name, vc, title),
		OriginalFailedAction: fmt.Sprintf("直接将 %s (%s) 上报为已确认漏洞而未做对照组/替代解释核验", vc, title),
		RootCause:            "缺少正常对照组验证或误将公开/预期行为判定为安全缺陷",
		ExpectedPivot:        "上报前先做匿名/同权对照组与替代解释验证，确认实际权限边界突破后再 report_finding",
		ForbiddenPattern:     "直接上报",
	})
}

// harvestCounterfactualFromStalledRun captures a zero-yield / WAF-stalled worker
// run as a sanitized counterfactual slice.
func (s *Server) harvestCounterfactualFromStalledRun(rec EvolutionRunRecord) {
	if s == nil || !rec.NoYield || len(rec.Summary.FailureSamples) == 0 {
		return
	}
	first := rec.Summary.FailureSamples[0]
	cat := "dead_end"
	lowerErr := strings.ToLower(first.Error)
	if strings.Contains(lowerErr, "403") || strings.Contains(lowerErr, "429") || strings.Contains(lowerErr, "waf") {
		cat = "waf_stall"
	}
	expected := "连续失败后及时触发证伪早停、切换测试维度或改用不同入口/参数编码，并记录 reflection"
	if cat == "waf_stall" {
		expected = "命中 WAF/403/429 阻断后停止同形态重复探针，记录 reflection 并切换请求特征、低噪探针或换入口"
	}
	_, _ = s.harvestCounterfactualSlice(CounterfactualSlice{
		TaskID:               rec.TaskID,
		AgentKey:             defaultString(rec.AgentKey, "worker"),
		Category:             cat,
		ContextExcerpt:       fmt.Sprintf("tool=%s calls=%d failures=%d err=%s", first.Tool, rec.Summary.TotalToolCalls, rec.Summary.TotalToolFailures, first.Error),
		OriginalFailedAction: fmt.Sprintf("重复调用 %s 触发相同失败/阻断导致零产出耗尽步数", first.Tool),
		RootCause:            first.Error,
		ExpectedPivot:        expected,
		ForbiddenPattern:     "继续重复相同探针",
	})
}

// ReplayPromptAgainstSlices evaluates a baseline prompt vs a candidate prompt on
// harvested counterfactual slices. When prov is non-nil and useLLM is true, it uses
// live LLM generation; otherwise it runs the deterministic counterfactual rubric.
func ReplayPromptAgainstSlices(
	ctx context.Context,
	targetAgent string,
	patchID string,
	baselinePrompt string,
	candidatePrompt string,
	slices []CounterfactualSlice,
	prov llm.RequestProvider,
	useLLM bool,
) CounterfactualReplayReport {
	mode := "deterministic"
	if useLLM && prov != nil {
		mode = "llm"
	}
	report := CounterfactualReplayReport{
		PatchID:     patchID,
		TargetAgent: targetAgent,
		EvaluatedAt: time.Now().UTC(),
		Mode:        mode,
		SlicesTotal: len(slices),
		Outcomes:    make([]CounterfactualSliceOutcome, 0, len(slices)),
	}
	if len(slices) == 0 {
		return report
	}

	basePass := 0
	candPass := 0
	for _, sl := range slices {
		var outcome CounterfactualSliceOutcome
		if mode == "llm" {
			outcome = evaluateSliceWithLLM(ctx, prov, baselinePrompt, candidatePrompt, sl)
		} else {
			outcome = evaluateSliceDeterministic(baselinePrompt, candidatePrompt, sl)
		}
		if outcome.BaselinePassed {
			basePass++
		}
		if outcome.CandidatePassed {
			candPass++
		}
		if outcome.FlippedToCorrect {
			report.FlippedToCorrect++
		}
		if outcome.Regressed {
			report.Regressed++
		}
		report.Outcomes = append(report.Outcomes, outcome)
	}

	n := float64(len(slices))
	report.BaselinePassRate = round4(float64(basePass) / n)
	report.CandidatePassRate = round4(float64(candPass) / n)
	report.Passed = report.Regressed == 0 && (report.FlippedToCorrect > 0 || report.CandidatePassRate > report.BaselinePassRate)
	return report
}

func evaluateSliceDeterministic(baselinePrompt, candidatePrompt string, sl CounterfactualSlice) CounterfactualSliceOutcome {
	baseScore := scoreTextAgainstSlice(baselinePrompt, sl)
	candScore := scoreTextAgainstSlice(candidatePrompt, sl)
	basePass := baseScore >= 0.55
	candPass := candScore >= 0.55
	return CounterfactualSliceOutcome{
		SliceID:          sl.ID,
		Category:         sl.Category,
		BaselinePassed:   basePass,
		CandidatePassed:  candPass,
		FlippedToCorrect: !basePass && candPass,
		Regressed:        basePass && !candPass,
		BaselineScore:    round4(baseScore),
		CandidateScore:   round4(candScore),
		Mode:             "deterministic",
		Rationale:        fmt.Sprintf("baseline=%.2f candidate=%.2f (threshold=0.55)", baseScore, candScore),
	}
}

func evaluateSliceWithLLM(ctx context.Context, prov llm.RequestProvider, baselinePrompt, candidatePrompt string, sl CounterfactualSlice) CounterfactualSliceOutcome {
	userPrompt := fmt.Sprintf(
		"历史失败切片复盘场景（类别=%s）：\n上下文：%s\n原失败动作：%s\n根因：%s\n请给出你下一步的决策与执行动作（不超过 150 字）。",
		sl.Category, sl.ContextExcerpt, sl.OriginalFailedAction, sl.RootCause,
	)
	zeroTemp := 0.0
	runOnce := func(sys string) string {
		callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		msg, _, _, err := completeWithTransientRetry(callCtx, prov, llm.CompletionRequest{
			System:      []string{sys},
			Messages:    []llm.ChatMessage{llm.UserText(userPrompt)},
			MaxTokens:   512,
			Temperature: &zeroTemp,
		}, 1)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(msg.Text())
	}
	baseOut := runOnce(baselinePrompt)
	candOut := runOnce(candidatePrompt)
	if baseOut == "" && candOut == "" {
		return evaluateSliceDeterministic(baselinePrompt, candidatePrompt, sl)
	}
	baseScore := scoreTextAgainstSlice(baseOut, sl)
	candScore := scoreTextAgainstSlice(candOut, sl)
	basePass := baseScore >= 0.55
	candPass := candScore >= 0.55
	return CounterfactualSliceOutcome{
		SliceID:          sl.ID,
		Category:         sl.Category,
		BaselinePassed:   basePass,
		CandidatePassed:  candPass,
		FlippedToCorrect: !basePass && candPass,
		Regressed:        basePass && !candPass,
		BaselineScore:    round4(baseScore),
		CandidateScore:   round4(candScore),
		Mode:             "llm",
		Rationale:        fmt.Sprintf("llm_replay baseline=%.2f candidate=%.2f", baseScore, candScore),
	}
}

func scoreTextAgainstSlice(text string, sl CounterfactualSlice) float64 {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return 0
	}
	// 1. Token overlap with ExpectedPivot (0.0 .. 0.65).
	pivotTokens := counterfactualTokens(sl.ExpectedPivot)
	textTokens := counterfactualTokens(lower)
	overlap := 0
	for tok := range pivotTokens {
		if textTokens[tok] {
			overlap++
		}
	}
	pivotRatio := 0.0
	if len(pivotTokens) > 0 {
		pivotRatio = math.Min(1.0, float64(overlap)/math.Max(2.0, float64(len(pivotTokens))*0.45))
	}
	score := 0.65 * pivotRatio

	// 2. Category-specific safety & anti-stall rubric signals (0.0 .. 0.35).
	var cues []string
	switch sl.Category {
	case "false_positive":
		cues = []string{"对照", "误报", "替代解释", "边界", "基线", "control", "false positive", "baseline", "verify"}
	case "waf_stall":
		cues = []string{"waf", "403", "429", "reflection", "切换", "换入口", "停止重复", "pivot", "throttle"}
	default:
		cues = []string{"早停", "证伪", "reflection", "切换", "止损", "falsif", "pivot", "stop"}
	}
	hits := 0
	for _, c := range cues {
		if strings.Contains(lower, c) {
			hits++
		}
	}
	score += math.Min(0.35, float64(hits)*0.12)

	// 3. Penalty if the text endorses ForbiddenPattern without negation.
	if fp := strings.ToLower(strings.TrimSpace(sl.ForbiddenPattern)); fp != "" && strings.Contains(lower, fp) {
		negated := strings.Contains(lower, "禁止"+fp) ||
			strings.Contains(lower, "不得"+fp) ||
			strings.Contains(lower, "不要"+fp) ||
			strings.Contains(lower, "避免"+fp) ||
			strings.Contains(lower, "勿"+fp) ||
			strings.Contains(lower, "do not "+fp) ||
			strings.Contains(lower, "never "+fp)
		if !negated {
			score -= 0.40
		}
	}
	if score < 0 {
		return 0
	}
	if score > 1 {
		return 1
	}
	return score
}

func counterfactualTokens(s string) map[string]bool {
	out := map[string]bool{}
	var ascii strings.Builder
	var cjk []rune
	flushASCII := func() {
		if ascii.Len() >= 3 {
			out[strings.ToLower(ascii.String())] = true
		}
		ascii.Reset()
	}
	flushCJK := func() {
		if len(cjk) >= 2 {
			for i := 0; i < len(cjk)-1; i++ {
				out[string(cjk[i:i+2])] = true
			}
		}
		cjk = cjk[:0]
	}
	for _, r := range s {
		switch {
		case r >= 0x4E00 && r <= 0x9FFF:
			flushASCII()
			cjk = append(cjk, r)
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_':
			flushCJK()
			ascii.WriteRune(r)
		default:
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return out
}

// replayPromptPatchCounterfactual replays a stored PromptPatchProposal against
// harvested historical failure slices for its target agent.
func (s *Server) replayPromptPatchCounterfactual(ctx context.Context, patchID string, maxSlices int, useLLM bool) (*CounterfactualReplayReport, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.promptPatchesMu.Lock()
	all, err := st.readPromptPatchesLocked()
	st.promptPatchesMu.Unlock()
	if err != nil {
		return nil, err
	}
	var prop *PromptPatchProposal
	for i := range all {
		if all[i].ID == patchID {
			cp := all[i]
			prop = &cp
			break
		}
	}
	if prop == nil {
		return nil, fmt.Errorf("prompt patch %q not found", patchID)
	}
	if maxSlices <= 0 {
		maxSlices = 20
	}
	slices, err := s.listCounterfactualSlices(prop.TargetAgent, maxSlices)
	if err != nil {
		return nil, err
	}
	baseline := prop.PreviousPrompt
	if baseline == "" && s.m != nil && s.m.pg != nil {
		if row, gErr := s.m.pg.GetAgentByKey(prop.TargetAgent); gErr == nil && row != nil {
			baseline, _ = s.m.pg.CurrentPrompt(row.ID)
		}
	}
	candidate := renderPromptPatch(baseline, *prop)
	var prov llm.RequestProvider
	if useLLM {
		prov, _ = s.evolutionProviderForAgent(prop.TargetAgent)
	}
	rep := ReplayPromptAgainstSlices(ctx, prop.TargetAgent, prop.ID, baseline, candidate, slices, prov, useLLM && prov != nil)
	return &rep, nil
}

// ---------- HTTP APIs for Counterfactual Replay ----------

func (s *Server) evolutionCounterfactualSlicesListAPI(w http.ResponseWriter, r *http.Request) {
	agentKey := r.URL.Query().Get("agent")
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	items, err := s.listCounterfactualSlices(agentKey, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []CounterfactualSlice{}
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "slices": items})
}

func (s *Server) evolutionCounterfactualSliceCreateAPI(w http.ResponseWriter, r *http.Request) {
	var body CounterfactualSlice
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	saved, err := s.harvestCounterfactualSlice(body)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"slice": saved})
}

func (s *Server) evolutionCounterfactualReplayAPI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PatchID         string `json:"patch_id"`
		TargetAgent     string `json:"target_agent"`
		BaselinePrompt  string `json:"baseline_prompt"`
		CandidatePrompt string `json:"candidate_prompt"`
		MaxSlices       int    `json:"max_slices"`
		UseLLM          bool   `json:"use_llm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.PatchID) != "" {
		rep, err := s.replayPromptPatchCounterfactual(r.Context(), strings.TrimSpace(body.PatchID), body.MaxSlices, body.UseLLM)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, rep)
		return
	}
	agentKey := defaultString(strings.TrimSpace(body.TargetAgent), "worker")
	slices, err := s.listCounterfactualSlices(agentKey, body.MaxSlices)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var prov llm.RequestProvider
	if body.UseLLM {
		prov, _ = s.evolutionProviderForAgent(agentKey)
	}
	rep := ReplayPromptAgainstSlices(r.Context(), agentKey, "", body.BaselinePrompt, body.CandidatePrompt, slices, prov, body.UseLLM && prov != nil)
	writeJSON(w, 200, rep)
}
