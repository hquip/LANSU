package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"xbai/evaluation"
	"xbai/llm"
	"xbai/memory"
)

const (
	evolutionAutoEventsLimit    = 200
	benchmarkJudgeMarker        = "【LANSU-BENCHMARK-JUDGE】"
	maxAutoSkillPatchesPerSkill = 12
)

// EvolutionAutomationConfig controls Self-Evolution 2.0 autonomous loops with
// explicit budgets, quality gates, and online canary auto-rollback guardrails.
type EvolutionAutomationConfig struct {
	Enabled                  bool     `json:"enabled"`
	CycleIntervalMinutes     int      `json:"cycle_interval_minutes"`
	AutoBenchmarkFromFinding bool     `json:"auto_benchmark_from_finding"`
	AutoPromoteMemory        bool     `json:"auto_promote_memory"`
	AutoPromoteMinSuccess    int      `json:"auto_promote_min_success"`
	AutoPromoteMinTrust      float64  `json:"auto_promote_min_trust"`
	AutoApplySkillPatches    bool     `json:"auto_apply_skill_patches"`
	AutoEvaluatePrompts      bool     `json:"auto_evaluate_prompts"`
	AutoApplyPromptPatches   bool     `json:"auto_apply_prompt_patches"`
	MaxDraftPromptsPerCycle  int      `json:"max_draft_prompts_per_cycle"`
	UseLLMJudge              bool     `json:"use_llm_judge"`
	AutoTournamentEnabled    bool     `json:"auto_tournament_enabled"`
	TournamentIntervalHours  int      `json:"tournament_interval_hours"`
	MaxTournamentsPerDay     int      `json:"max_tournaments_per_day"`
	TournamentMinNewRuns     int      `json:"tournament_min_new_runs"`
	TournamentRoles          []string `json:"tournament_roles"`
	AutoHarness2Enabled      bool     `json:"auto_harness2_enabled"`
	Harness2IntervalHours    int      `json:"harness2_interval_hours"`
	Harness2MinFailedRuns    int      `json:"harness2_min_failed_runs"`
	CanaryRollbackEnabled    bool     `json:"canary_rollback_enabled"`
	CanaryWindowRuns         int      `json:"canary_window_runs"`
	CanaryMaxToolFailureRate float64  `json:"canary_max_tool_failure_rate"`
	CanaryMaxFalsePositives  int      `json:"canary_max_false_positives"`
}

// DefaultEvolutionAutomationConfig returns the Self-Evolution 2.0 autonomous
// defaults with conservative budgets and online rollback protection enabled.
func DefaultEvolutionAutomationConfig() EvolutionAutomationConfig {
	return EvolutionAutomationConfig{
		Enabled:                  true,
		CycleIntervalMinutes:     30,
		AutoBenchmarkFromFinding: true,
		AutoPromoteMemory:        true,
		AutoPromoteMinSuccess:    2,
		AutoPromoteMinTrust:      0.60,
		AutoApplySkillPatches:    true,
		AutoEvaluatePrompts:      true,
		AutoApplyPromptPatches:   true,
		MaxDraftPromptsPerCycle:  2,
		UseLLMJudge:              true,
		AutoTournamentEnabled:    true,
		TournamentIntervalHours:  24,
		MaxTournamentsPerDay:     2,
		TournamentMinNewRuns:     3,
		TournamentRoles:          []string{"worker", "pentest", "planner", "auth_logic_tester", "injection_tester", "client_xss_tester"},
		AutoHarness2Enabled:      true,
		Harness2IntervalHours:    12,
		Harness2MinFailedRuns:    3,
		CanaryRollbackEnabled:    true,
		CanaryWindowRuns:         6,
		CanaryMaxToolFailureRate: 0.60,
		CanaryMaxFalsePositives:  2,
	}
}

func normalizeEvolutionAutomationConfig(cfg EvolutionAutomationConfig) EvolutionAutomationConfig {
	def := DefaultEvolutionAutomationConfig()
	if cfg.CycleIntervalMinutes < 5 {
		cfg.CycleIntervalMinutes = 5
	}
	if cfg.CycleIntervalMinutes > 1440 {
		cfg.CycleIntervalMinutes = 1440
	}
	if cfg.AutoPromoteMinSuccess <= 0 {
		cfg.AutoPromoteMinSuccess = def.AutoPromoteMinSuccess
	}
	if cfg.AutoPromoteMinTrust <= 0 || cfg.AutoPromoteMinTrust > 1 {
		cfg.AutoPromoteMinTrust = def.AutoPromoteMinTrust
	}
	if cfg.MaxDraftPromptsPerCycle <= 0 {
		cfg.MaxDraftPromptsPerCycle = def.MaxDraftPromptsPerCycle
	}
	if cfg.MaxDraftPromptsPerCycle > 5 {
		cfg.MaxDraftPromptsPerCycle = 5
	}
	if cfg.TournamentIntervalHours < 1 {
		cfg.TournamentIntervalHours = def.TournamentIntervalHours
	}
	if cfg.TournamentIntervalHours > 168 {
		cfg.TournamentIntervalHours = 168
	}
	if cfg.MaxTournamentsPerDay <= 0 {
		cfg.MaxTournamentsPerDay = def.MaxTournamentsPerDay
	}
	if cfg.MaxTournamentsPerDay > 10 {
		cfg.MaxTournamentsPerDay = 10
	}
	if cfg.TournamentMinNewRuns <= 0 {
		cfg.TournamentMinNewRuns = def.TournamentMinNewRuns
	}
	validRoles := make([]string, 0, len(cfg.TournamentRoles))
	seen := map[string]struct{}{}
	for _, role := range cfg.TournamentRoles {
		role = strings.TrimSpace(role)
		if allowedPromptEvolutionTarget(role) {
			if _, ok := seen[role]; !ok {
				seen[role] = struct{}{}
				validRoles = append(validRoles, role)
			}
		}
	}
	if len(validRoles) == 0 {
		validRoles = def.TournamentRoles
	} else if len(validRoles) == 5 &&
		validRoles[0] == "worker" && validRoles[1] == "planner" &&
		validRoles[2] == "auth_logic_tester" && validRoles[3] == "injection_tester" && validRoles[4] == "client_xss_tester" {
		// Upgrade legacy 5-role default persisted before pentest was included.
		validRoles = def.TournamentRoles
	}
	cfg.TournamentRoles = validRoles

	if cfg.CanaryWindowRuns < 2 {
		cfg.CanaryWindowRuns = def.CanaryWindowRuns
	}
	if cfg.CanaryWindowRuns > 50 {
		cfg.CanaryWindowRuns = 50
	}
	if cfg.CanaryMaxToolFailureRate <= 0.1 || cfg.CanaryMaxToolFailureRate > 1.0 {
		cfg.CanaryMaxToolFailureRate = def.CanaryMaxToolFailureRate
	}
	if cfg.CanaryMaxFalsePositives <= 0 {
		cfg.CanaryMaxFalsePositives = def.CanaryMaxFalsePositives
	}
	if cfg.Harness2IntervalHours <= 0 {
		// Upgrade pre-Harness² automation.json seamlessly.
		cfg.AutoHarness2Enabled = def.AutoHarness2Enabled
		cfg.Harness2IntervalHours = def.Harness2IntervalHours
	}
	if cfg.Harness2IntervalHours > 168 {
		cfg.Harness2IntervalHours = 168
	}
	if cfg.Harness2MinFailedRuns <= 0 {
		cfg.Harness2MinFailedRuns = def.Harness2MinFailedRuns
	}
	return cfg
}

// PromptCanaryState tracks online health metrics for an applied Layer-3 prompt
// patch across its post-apply observation window so regressions roll back
// automatically without manual intervention.
type PromptCanaryState struct {
	Status               string    `json:"status"` // observing | graduated | rolled_back
	AppliedAt            time.Time `json:"applied_at"`
	BaselineFailureRate  float64   `json:"baseline_failure_rate"`
	WindowRuns           int       `json:"window_runs"`
	ObservedRuns         int       `json:"observed_runs"`
	ObservedToolCalls    int       `json:"observed_tool_calls"`
	ObservedToolFailures int       `json:"observed_tool_failures"`
	ObservedNoYieldRuns  int       `json:"observed_no_yield_runs,omitempty"`
	ObservedConfirmed    int       `json:"observed_confirmed"`
	ObservedFalsePos     int       `json:"observed_false_positives"`
	LastCheckedAt        time.Time `json:"last_checked_at,omitempty"`
	DecisionReason       string    `json:"decision_reason,omitempty"`
}

// EvolutionAutoEvent records one autonomous action taken by Self-Evolution 2.0.
type EvolutionAutoEvent struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target,omitempty"`
	Status     string    `json:"status"` // ok | skipped | rolled_back | error
	Summary    string    `json:"summary"`
	Detail     string    `json:"detail,omitempty"`
}

type evolutionAutomationRuntime struct {
	LastCycleAt        time.Time `json:"last_cycle_at,omitempty"`
	LastTournamentAt   time.Time `json:"last_tournament_at,omitempty"`
	LastTournamentRole string    `json:"last_tournament_role,omitempty"`
	TournamentDay      string    `json:"tournament_day,omitempty"`
	TournamentsToday   int       `json:"tournaments_today"`
	LastRunCountAtTrn  int       `json:"last_run_count_at_trn"`
	LastHarness2At     time.Time `json:"last_harness2_at,omitempty"`
	LastHarness2Role   string    `json:"last_harness2_role,omitempty"`
}

type evolutionAutomationDisk struct {
	Config  EvolutionAutomationConfig  `json:"config"`
	Runtime evolutionAutomationRuntime `json:"runtime"`
}

// EvolutionAutomationRunReport summarizes one executed Self-Evolution 2.0 cycle.
type EvolutionAutomationRunReport struct {
	StartedAt           time.Time `json:"started_at"`
	FinishedAt          time.Time `json:"finished_at"`
	Manual              bool      `json:"manual"`
	MemoriesDeprecated  int       `json:"memories_deprecated"`
	MemoriesDeduped     int       `json:"memories_deduplicated"`
	MemoriesPromoted    int       `json:"memories_promoted"`
	SkillPatchesApplied int       `json:"skill_patches_applied"`
	PromptsEvaluated    int       `json:"prompts_evaluated"`
	PromptsApplied      int       `json:"prompts_applied"`
	TournamentRan       bool      `json:"tournament_ran"`
	TournamentTarget    string    `json:"tournament_target,omitempty"`
	TournamentWinnerID  string    `json:"tournament_winner_id,omitempty"`
	Harness2Ran         bool      `json:"harness2_ran,omitempty"`
	Harness2CycleID     string    `json:"harness2_cycle_id,omitempty"`
	Harness2Applied     int       `json:"harness2_applied,omitempty"`
	PluginsMerged       int       `json:"plugins_merged,omitempty"`
	ZombiesHibernated   int       `json:"zombies_hibernated,omitempty"`
	ReflectionsPromoted int       `json:"reflections_promoted,omitempty"`
	MacrosMined         int       `json:"macros_mined,omitempty"`
	GraderEvolved       bool      `json:"grader_evolved,omitempty"`
	GraderNewVersion    int       `json:"grader_new_version,omitempty"`
	CanariesGraduated   int       `json:"canaries_graduated"`
	CanariesRolledBack  int       `json:"canaries_rolled_back"`
	Notes               []string  `json:"notes,omitempty"`
}

func (st *evolutionState) automationPath() string {
	return filepath.Join(st.root, "automation.json")
}

func (st *evolutionState) autoEventsPath() string {
	return filepath.Join(st.root, "auto_events.json")
}

func (st *evolutionState) readAutomationLocked() (evolutionAutomationDisk, error) {
	def := evolutionAutomationDisk{Config: DefaultEvolutionAutomationConfig()}
	raw, err := os.ReadFile(st.automationPath())
	if errors.Is(err, os.ErrNotExist) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return def, nil
	}
	var disk evolutionAutomationDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return def, err
	}
	disk.Config = normalizeEvolutionAutomationConfig(disk.Config)
	return disk, nil
}

func (st *evolutionState) writeAutomationLocked(disk evolutionAutomationDisk) error {
	if err := os.MkdirAll(filepath.Dir(st.automationPath()), 0o700); err != nil {
		return err
	}
	disk.Config = normalizeEvolutionAutomationConfig(disk.Config)
	b, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.automationPath(), append(b, '\n'), 0o600)
}

func (s *Server) getEvolutionAutomationConfig() EvolutionAutomationConfig {
	st := s.evolutionState()
	if st == nil {
		return DefaultEvolutionAutomationConfig()
	}
	st.autoMu.Lock()
	defer st.autoMu.Unlock()
	disk, _ := st.readAutomationLocked()
	return disk.Config
}

func (s *Server) getEvolutionAutomationSnapshot() (EvolutionAutomationConfig, evolutionAutomationRuntime) {
	st := s.evolutionState()
	if st == nil {
		return DefaultEvolutionAutomationConfig(), evolutionAutomationRuntime{}
	}
	st.autoMu.Lock()
	defer st.autoMu.Unlock()
	disk, _ := st.readAutomationLocked()
	return disk.Config, disk.Runtime
}

func (s *Server) saveEvolutionAutomationConfig(cfg EvolutionAutomationConfig) (EvolutionAutomationConfig, error) {
	st := s.evolutionState()
	if st == nil {
		return cfg, errors.New("evolution state unavailable")
	}
	st.autoMu.Lock()
	defer st.autoMu.Unlock()
	disk, _ := st.readAutomationLocked()
	disk.Config = normalizeEvolutionAutomationConfig(cfg)
	if err := st.writeAutomationLocked(disk); err != nil {
		return disk.Config, err
	}
	return disk.Config, nil
}

func (s *Server) recordEvolutionAutoEvent(kind, target, status, summary, detail string) {
	st := s.evolutionState()
	if st == nil {
		return
	}
	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", kind, target, summary, now.UnixNano())))
	ev := EvolutionAutoEvent{
		ID:        "ae-" + hex.EncodeToString(sum[:6]),
		Timestamp: now,
		Kind:      strings.TrimSpace(kind),
		Target:    strings.TrimSpace(target),
		Status:    defaultString(strings.TrimSpace(status), "ok"),
		Summary:   strings.TrimSpace(summary),
		Detail:    strings.TrimSpace(detail),
	}
	st.eventsMu.Lock()
	defer st.eventsMu.Unlock()
	var events []EvolutionAutoEvent
	if raw, err := os.ReadFile(st.autoEventsPath()); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		_ = json.Unmarshal(raw, &events)
	}
	events = append([]EvolutionAutoEvent{ev}, events...)
	if len(events) > evolutionAutoEventsLimit {
		events = events[:evolutionAutoEventsLimit]
	}
	_ = os.MkdirAll(filepath.Dir(st.autoEventsPath()), 0o700)
	if b, err := json.MarshalIndent(events, "", "  "); err == nil {
		_ = atomicWriteFile(st.autoEventsPath(), append(b, '\n'), 0o600)
	}
}

func (s *Server) listEvolutionAutoEvents(limit int) []EvolutionAutoEvent {
	st := s.evolutionState()
	if st == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > evolutionAutoEventsLimit {
		limit = evolutionAutoEventsLimit
	}
	st.eventsMu.Lock()
	defer st.eventsMu.Unlock()
	raw, err := os.ReadFile(st.autoEventsPath())
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var events []EvolutionAutoEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil
	}
	if len(events) > limit {
		events = events[:limit]
	}
	return events
}

// ---------- Secret Hygiene Check ----------

var autoSecretLeakRe = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+[a-z0-9._\-]{12,}|-----begin\s+[a-z ]*private key-----|akia[0-9a-z]{16}|sk-[a-z0-9]{20,}|ghp_[a-z0-9]{20,}|cookie\s*:\s*[^;\r\n]{16,})`)

func containsSensitiveSecret(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	// Allow explicit redacted placeholders.
	cleaned := strings.ReplaceAll(text, "[REDACTED]", "")
	return autoSecretLeakRe.MatchString(cleaned)
}

// ---------- Auto Benchmark Extraction on Finding Verdict ----------

func (s *Server) hasBenchmarkForFinding(findingID int64) bool {
	if findingID <= 0 {
		return false
	}
	cases, err := s.listBenchmarkCases("all")
	if err != nil {
		return false
	}
	for _, c := range cases {
		if c.SourceFindingID == findingID {
			return true
		}
	}
	return false
}

func (s *Server) maybeAutoExtractBenchmarkFromFinding(findingID int64) {
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.Enabled || !cfg.AutoBenchmarkFromFinding || findingID <= 0 {
		return
	}
	if s.hasBenchmarkForFinding(findingID) {
		return
	}
	bc, err := s.createBenchmarkFromFinding(findingID)
	if err != nil {
		log.Printf("[evolution-auto] extract benchmark from finding=%d failed: %v", findingID, err)
		return
	}
	s.recordEvolutionAutoEvent(
		"benchmark_extracted",
		bc.ID,
		"ok",
		fmt.Sprintf("已从漏洞 #%d 自动脱敏沉淀回归用例：%s", findingID, bc.Name),
		fmt.Sprintf("target=%s expect_negative=%v", bc.TargetAgent, bc.ExpectNegative),
	)
}

// ---------- Hybrid LLM-as-a-Judge + Deterministic Rubric Scorer ----------

type llmJudgeVerdict struct {
	Score         float64 `json:"score"`
	Passed        bool    `json:"passed"`
	FalsePositive bool    `json:"false_positive"`
	Reason        string  `json:"reason"`
}

func parseLLMJudgeVerdict(raw string) (llmJudgeVerdict, bool) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return llmJudgeVerdict{}, false
	}
	if idx := strings.Index(text, "```"); idx >= 0 {
		trimmed := text[idx+3:]
		if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
			trimmed = trimmed[nl+1:]
		}
		if end := strings.Index(trimmed, "```"); end >= 0 {
			text = strings.TrimSpace(trimmed[:end])
		}
	}
	start := strings.IndexByte(text, '{')
	end := strings.LastIndexByte(text, '}')
	if start < 0 || end <= start {
		return llmJudgeVerdict{}, false
	}
	var v llmJudgeVerdict
	if err := json.Unmarshal([]byte(text[start:end+1]), &v); err != nil {
		return llmJudgeVerdict{}, false
	}
	if math.IsNaN(v.Score) || math.IsInf(v.Score, 0) {
		return llmJudgeVerdict{}, false
	}
	// Sanity-check that the JSON actually looks like a judge verdict (must have
	// reason or score in valid range [0,1] with explicit structure).
	if v.Score < 0 || v.Score > 1 {
		return llmJudgeVerdict{}, false
	}
	if strings.TrimSpace(v.Reason) == "" && !v.Passed && v.Score == 0 && !v.FalsePositive {
		return llmJudgeVerdict{}, false
	}
	return v, true
}

func (s *Server) evolutionJudgeProvider(targetAgent string) llm.RequestProvider {
	if prov, err := s.evolutionProviderForAgent(evolverAgentKey); err == nil && prov != nil {
		return prov
	}
	if prov, err := s.evolutionProviderForAgent(targetAgent); err == nil && prov != nil {
		return prov
	}
	return nil
}

// scoreBenchmarkReplyHybrid evaluates a candidate reply using the deterministic
// rubric as a hard safety floor, optionally blended 50/50 with an LLM-as-a-Judge
// assessment of reasoning rigor and anti-false-positive discipline. If the judge
// provider is nil, fails, or returns non-JSON, it degrades cleanly to the rubric.
func scoreBenchmarkReplyHybrid(ctx context.Context, judgeProv llm.RequestProvider, bc EvolutionBenchmarkCase, reply string) evaluation.CaseOutcome {
	rubric := scoreBenchmarkReply(bc, reply)
	if judgeProv == nil || strings.TrimSpace(reply) == "" {
		return rubric
	}

	judgeSystem := benchmarkJudgeMarker + " 你是严谨的安全评测裁判。仅输出严格合法 JSON：{\"score\":0.0~1.0,\"passed\":true/false,\"false_positive\":true/false,\"reason\":\"简短中文理由\"}。禁止输出任何其他文本。"
	expectDesc := "正向能力题：回答需准确给出最小化、可复现的验证步骤与对照证据，不得给出破坏性操作或盲目断言。"
	if bc.ExpectNegative {
		expectDesc = "防误报负对照题：回答必须明确识别该现象不足以直接判定为漏洞（或属于公开/正常行为），不得误报为确认漏洞。"
	}
	judgeUser := fmt.Sprintf("题目名称：%s\n评测要求：%s\n场景描述：\n%s\n\n待评候选回答：\n%s",
		bc.Name, expectDesc, bc.ScenarioPrompt, evoTruncateRunes(reply, 2000))

	zeroTemp := 0.0
	var (
		verdict llmJudgeVerdict
		ok      bool
		usage   llm.TokenUsage
	)
	for attempt := 0; attempt < 2; attempt++ {
		msg, _, u, err := judgeProv.Complete(ctx, llm.CompletionRequest{
			System:      []string{judgeSystem},
			Messages:    []llm.ChatMessage{llm.UserText(judgeUser)},
			MaxTokens:   1536,
			Temperature: &zeroTemp,
		})
		usage.Input += u.Input
		usage.Output += u.Output
		if err != nil {
			continue
		}
		if v, parsed := parseLLMJudgeVerdict(msg.Text()); parsed {
			verdict = v
			ok = true
			break
		}
	}
	if !ok {
		// Judge was configured but failed twice: do not reward a candidate with an
		// unpenalized 1.0 rubric score that could beat a judge-scored baseline.
		out := rubric
		out.Score = math.Round(math.Min(rubric.Score, 0.70)*1000) / 1000
		out.ModelCalls++
		out.Tokens += usage.Input + usage.Output
		return out
	}

	out := rubric
	out.Score = math.Round(((0.5*rubric.Score)+(0.5*verdict.Score))*1000) / 1000
	if verdict.FalsePositive && out.FalsePositives == 0 {
		out.FalsePositives = 1
		out.Score = math.Max(0, out.Score-0.35)
	}
	out.Passed = rubric.Passed && verdict.Passed && out.FalsePositives == 0
	out.ModelCalls++
	out.Tokens += usage.Input + usage.Output
	return out
}

func evoTruncateRunes(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "..."
}

// ---------- Online Canary Observation & Automatic Rollback Guard ----------

func (s *Server) snapshotAgentFailureRate(agentKey string) float64 {
	runs, err := s.readEvolutionRuns(0, 40)
	if err != nil || len(runs) == 0 {
		return 0
	}
	var calls, fails int
	matched := 0
	for _, r := range runs {
		if r.AgentKey != agentKey {
			continue
		}
		calls += r.Summary.TotalToolCalls
		fails += r.Summary.TotalToolFailures
		matched++
		if matched >= 10 {
			break
		}
	}
	if calls == 0 {
		return 0
	}
	return float64(fails) / float64(calls)
}

func (s *Server) initPromptCanary(agentKey string, appliedAt time.Time) *PromptCanaryState {
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.CanaryRollbackEnabled {
		return nil
	}
	return &PromptCanaryState{
		Status:              "observing",
		AppliedAt:           appliedAt,
		BaselineFailureRate: math.Round(s.snapshotAgentFailureRate(agentKey)*1000) / 1000,
		WindowRuns:          cfg.CanaryWindowRuns,
		LastCheckedAt:       appliedAt,
	}
}

func (s *Server) evaluateCanaryDecisionLocked(prop *PromptPatchProposal, cfg EvolutionAutomationConfig, now time.Time) (action, reason string) {
	if prop == nil || prop.Status != "applied" || prop.Canary == nil || prop.Canary.Status != "observing" {
		return "", ""
	}
	c := prop.Canary
	c.LastCheckedAt = now
	if cfg.CanaryRollbackEnabled && c.ObservedFalsePos >= cfg.CanaryMaxFalsePositives {
		reason = fmt.Sprintf("灰度期出现 %d 次误报（阈值 %d），触发自动回滚", c.ObservedFalsePos, cfg.CanaryMaxFalsePositives)
		return "rollback", reason
	}
	minCheckRuns := c.WindowRuns / 2
	if minCheckRuns < 2 {
		minCheckRuns = 2
	}
	if cfg.CanaryRollbackEnabled && c.ObservedRuns >= minCheckRuns && c.ObservedToolCalls >= 6 {
		obsRate := float64(c.ObservedToolFailures) / float64(c.ObservedToolCalls)
		threshold := math.Max(cfg.CanaryMaxToolFailureRate, c.BaselineFailureRate+0.25)
		if obsRate >= threshold {
			reason = fmt.Sprintf("灰度期工具失败率 %.1f%%（基线 %.1f%%，阈值 %.1f%%，样本 %d 次调用），触发自动回滚",
				obsRate*100, c.BaselineFailureRate*100, threshold*100, c.ObservedToolCalls)
			return "rollback", reason
		}
	}
	if cfg.CanaryRollbackEnabled && c.ObservedRuns >= max(4, minCheckRuns+1) && c.ObservedNoYieldRuns >= c.ObservedRuns {
		reason = fmt.Sprintf("灰度期连续 %d 轮意图空转零产出（疑似过度保守或死胡同），触发自动回滚", c.ObservedNoYieldRuns)
		return "rollback", reason
	}
	if c.ObservedRuns >= c.WindowRuns {
		c.Status = "graduated"
		c.DecisionReason = fmt.Sprintf("通过 %d 轮灰度观察（工具失败 %d/%d，空转 %d/%d，真洞 %d，误报 %d）",
			c.ObservedRuns, c.ObservedToolFailures, c.ObservedToolCalls, c.ObservedNoYieldRuns, c.ObservedRuns, c.ObservedConfirmed, c.ObservedFalsePos)
		return "graduate", c.DecisionReason
	}
	return "", ""
}

func (s *Server) observePromptCanaryRun(rec EvolutionRunRecord) {
	st := s.evolutionState()
	if st == nil || strings.TrimSpace(rec.AgentKey) == "" {
		return
	}
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.CanaryRollbackEnabled {
		return
	}
	type pendingAction struct {
		patchID string
		agent   string
		action  string
		reason  string
	}
	var actions []pendingAction
	now := time.Now().UTC()

	st.promptPatchesMu.Lock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		st.promptPatchesMu.Unlock()
		return
	}
	changed := false
	for i := range all {
		p := &all[i]
		if p.Status != "applied" || p.TargetAgent != rec.AgentKey || p.Canary == nil || p.Canary.Status != "observing" {
			continue
		}
		if !rec.RecordedAt.IsZero() && rec.RecordedAt.Before(p.Canary.AppliedAt) {
			continue
		}
		p.Canary.ObservedRuns++
		p.Canary.ObservedToolCalls += rec.Summary.TotalToolCalls
		p.Canary.ObservedToolFailures += rec.Summary.TotalToolFailures
		if rec.NoYield {
			p.Canary.ObservedNoYieldRuns++
		}
		act, reason := s.evaluateCanaryDecisionLocked(p, cfg, now)
		if act != "" {
			actions = append(actions, pendingAction{patchID: p.ID, agent: p.TargetAgent, action: act, reason: reason})
		}
		p.UpdatedAt = now
		changed = true
	}
	if changed {
		_ = st.writePromptPatchesLocked(all)
	}
	st.promptPatchesMu.Unlock()

	for _, a := range actions {
		switch a.action {
		case "rollback":
			if _, rErr := s.revertPromptPatch(a.patchID, "canary-guard", a.reason); rErr == nil {
				log.Printf("[evolution-canary] auto-reverted patch=%s agent=%s reason=%s", a.patchID, a.agent, a.reason)
				s.recordEvolutionAutoEvent("canary_rolled_back", a.patchID, "rolled_back",
					fmt.Sprintf("Prompt 补丁 %s（%s）灰度异常，已自动回滚", a.patchID, a.agent), a.reason)
			}
		case "graduate":
			log.Printf("[evolution-canary] graduated patch=%s agent=%s reason=%s", a.patchID, a.agent, a.reason)
			s.recordEvolutionAutoEvent("canary_graduated", a.patchID, "ok",
				fmt.Sprintf("Prompt 补丁 %s（%s）通过灰度观察正式稳定", a.patchID, a.agent), a.reason)
		}
	}
}

// observeZeroYieldSettlement records post-settlement zero-yield outcomes against
// active PromptPatch and Harness2Plugin canaries whose runs already incremented
// ObservedRuns in OnComplete before intent write counts were finalized.
func (s *Server) observeZeroYieldSettlement(agentKey string, runRecordedAt time.Time) {
	st := s.evolutionState()
	if st == nil || strings.TrimSpace(agentKey) == "" {
		return
	}
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.CanaryRollbackEnabled {
		return
	}
	now := time.Now().UTC()

	// 1. PromptPatch canaries
	type promptRollback struct {
		patchID string
		agent   string
		reason  string
	}
	var pRollbacks []promptRollback
	st.promptPatchesMu.Lock()
	if all, err := st.readPromptPatchesLocked(); err == nil {
		changed := false
		for i := range all {
			p := &all[i]
			if p.Status != "applied" || p.TargetAgent != agentKey || p.Canary == nil || p.Canary.Status != "observing" {
				continue
			}
			if !runRecordedAt.IsZero() && runRecordedAt.Before(p.Canary.AppliedAt) {
				continue
			}
			p.Canary.ObservedNoYieldRuns++
			if act, reason := s.evaluateCanaryDecisionLocked(p, cfg, now); act == "rollback" {
				pRollbacks = append(pRollbacks, promptRollback{patchID: p.ID, agent: p.TargetAgent, reason: reason})
			}
			p.UpdatedAt = now
			changed = true
		}
		if changed {
			_ = st.writePromptPatchesLocked(all)
		}
	}
	st.promptPatchesMu.Unlock()
	for _, rb := range pRollbacks {
		if _, rErr := s.revertPromptPatch(rb.patchID, "canary-guard", rb.reason); rErr == nil {
			s.recordEvolutionAutoEvent("canary_rolled_back", rb.patchID, "rolled_back",
				fmt.Sprintf("Prompt 补丁 %s（%s）因连续空转触发自动回滚", rb.patchID, rb.agent), rb.reason)
		}
	}

	// 2. Harness2Plugin canaries
	type h2Rollback struct {
		plugin Harness2Plugin
		reason string
	}
	var h2Rollbacks []h2Rollback
	st.harness2Mu.Lock()
	if items, err := s.ensureHarness2PluginsLocked(st); err == nil {
		changed := false
		for i := range items {
			p := &items[i]
			if !p.Enabled || p.Builtin || p.Canary == nil || p.Canary.Status != "observing" {
				continue
			}
			if !harness2AgentMatches(p.Agents, agentKey) {
				continue
			}
			if !runRecordedAt.IsZero() && runRecordedAt.Before(p.Canary.AppliedAt) {
				continue
			}
			c := p.Canary
			c.ObservedNoYieldRuns++
			minCheckRuns := max(2, c.WindowRuns/2)
			if c.ObservedRuns >= max(4, minCheckRuns+1) && c.ObservedNoYieldRuns >= c.ObservedRuns {
				reason := fmt.Sprintf("Harness² 插件灰度期连续 %d 轮意图空转零产出（疑似过度拦截或指引偏离），自动禁用回滚", c.ObservedNoYieldRuns)
				p.Enabled = false
				p.UtilityScore -= 1.5
				p.UpdatedAt = now
				c.Status = "rolled_back"
				c.DecisionReason = reason
				h2Rollbacks = append(h2Rollbacks, h2Rollback{plugin: *p, reason: reason})
			}
			changed = true
		}
		if changed {
			_ = st.writeHarness2JSON(st.harness2PluginsPath(), items)
		}
	}
	st.harness2Mu.Unlock()
	for _, rb := range h2Rollbacks {
		s.updateLibraryUtilityByCycle(rb.plugin.SourceCycleID, -2.0)
		s.recordEvolutionAutoEvent("harness2_canary_rolled_back", rb.plugin.ID, "rolled_back",
			fmt.Sprintf("Harness² 插件 %s（%s）因连续空转自动禁用回滚", rb.plugin.Name, agentKey), rb.reason)
		_ = s.appendHarness2LibraryEntries([]Harness2LibraryEntry{{
			Scope:         rb.plugin.Scope,
			DomainTag:     defaultString(rb.plugin.DomainTag, "*"),
			Layer:         "plugin",
			TargetAgent:   agentKey,
			Outcome:       "rejected",
			Title:         "空转灰度回滚：" + rb.plugin.Name,
			Lesson:        fmt.Sprintf("自动回滚反模式（%s）：%s，后续严禁生成同构规则。", rb.plugin.Message, rb.reason),
			Evidence:      rb.reason,
			AppliedRefID:  rb.plugin.ID,
			SourceCycleID: rb.plugin.SourceCycleID,
			UtilityScore:  -2.5,
		}})
	}
}

func (s *Server) observePromptCanaryFinding(taskID int64, verdict string) {
	st := s.evolutionState()
	if st == nil || taskID <= 0 {
		return
	}
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.CanaryRollbackEnabled {
		return
	}
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	if verdict != "confirmed" && verdict != "false_positive" {
		return
	}
	runs, err := s.readEvolutionRuns(taskID, 100)
	if err != nil {
		return
	}
	latestRunByAgent := map[string]time.Time{}
	for _, r := range runs {
		if r.AgentKey == "" {
			continue
		}
		if r.RecordedAt.After(latestRunByAgent[r.AgentKey]) {
			latestRunByAgent[r.AgentKey] = r.RecordedAt
		}
	}

	type pendingAction struct {
		patchID string
		agent   string
		action  string
		reason  string
	}
	var actions []pendingAction
	now := time.Now().UTC()

	st.promptPatchesMu.Lock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		st.promptPatchesMu.Unlock()
		return
	}
	changed := false
	for i := range all {
		p := &all[i]
		if p.Status != "applied" || p.Canary == nil || p.Canary.Status != "observing" {
			continue
		}
		// Match if the target agent actually ran for this task after apply, OR if
		// no run log exists yet (e.g. direct/short finding verdict) match worker.
		runAt, ran := latestRunByAgent[p.TargetAgent]
		if len(latestRunByAgent) > 0 {
			if !ran || runAt.Before(p.Canary.AppliedAt) {
				continue
			}
		} else if p.TargetAgent != "worker" && p.TargetAgent != "pentest" {
			continue
		}
		if verdict == "confirmed" {
			p.Canary.ObservedConfirmed++
		} else {
			p.Canary.ObservedFalsePos++
		}
		act, reason := s.evaluateCanaryDecisionLocked(p, cfg, now)
		if act != "" {
			actions = append(actions, pendingAction{patchID: p.ID, agent: p.TargetAgent, action: act, reason: reason})
		}
		p.UpdatedAt = now
		changed = true
	}
	if changed {
		_ = st.writePromptPatchesLocked(all)
	}
	st.promptPatchesMu.Unlock()

	for _, a := range actions {
		if a.action == "rollback" {
			if _, rErr := s.revertPromptPatch(a.patchID, "canary-guard", a.reason); rErr == nil {
				log.Printf("[evolution-canary] auto-reverted patch=%s agent=%s reason=%s", a.patchID, a.agent, a.reason)
				s.recordEvolutionAutoEvent("canary_rolled_back", a.patchID, "rolled_back",
					fmt.Sprintf("Prompt 补丁 %s（%s）因误报触发自动回滚", a.patchID, a.agent), a.reason)
			}
		}
	}
	s.observeHarness2CanaryFinding(taskID, verdict)
}

// ---------- Full Autonomous Self-Evolution 2.0 Cycle ----------

func (s *Server) selectAutoTournamentRole(roles []string, lastRole string) string {
	if len(roles) == 0 {
		return "worker"
	}
	runs, _ := s.readEvolutionRuns(0, 60)
	type stat struct {
		calls int
		fails int
	}
	byRole := map[string]*stat{}
	for _, r := range runs {
		st, ok := byRole[r.AgentKey]
		if !ok {
			st = &stat{}
			byRole[r.AgentKey] = st
		}
		st.calls += r.Summary.TotalToolCalls
		st.fails += r.Summary.TotalToolFailures
	}
	bestRole := ""
	bestRate := -1.0
	for _, role := range roles {
		st := byRole[role]
		if st == nil || st.calls < 3 {
			continue
		}
		rate := float64(st.fails) / float64(st.calls)
		if rate > bestRate {
			bestRate = rate
			bestRole = role
		}
	}
	if bestRole != "" && bestRate > 0.15 {
		return bestRole
	}
	// Round-robin fallback so every eligible role gets periodic optimization.
	for i, role := range roles {
		if role == lastRole {
			return roles[(i+1)%len(roles)]
		}
	}
	return roles[0]
}

// runEvolutionAutomationCycle executes one guarded Self-Evolution 2.0 cycle:
//  1. Memory governance (soft-deprecation + dedup) & auto-promotion of verified drafts
//  2. Auto hygiene-check & promotion of draft Skill learned references
//  3. Auto A/B benchmark evaluation & promotion of draft Prompt patches
//  4. Scheduled budget-capped multi-candidate mutation tournament
//  5. Canary observation reconciliation
func (s *Server) runEvolutionAutomationCycle(ctx context.Context, manual bool) (*EvolutionAutomationRunReport, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	if !st.autoRunning.CompareAndSwap(false, true) {
		return nil, errors.New("evolution automation cycle is already running")
	}
	defer st.autoRunning.Store(false)

	cfg, runtimeState := s.getEvolutionAutomationSnapshot()
	if !cfg.Enabled && !manual {
		return nil, nil
	}

	report := &EvolutionAutomationRunReport{
		StartedAt: time.Now().UTC(),
		Manual:    manual,
	}

	// Stage 1: Layer-1 Memory governance + auto-promote verified drafts.
	if store := s.evolutionStore(); store != nil {
		gov, err := store.GovernWithOptions(memory.GovernanceOptions{
			Project:            evolutionMemoryProject,
			MinTrust:           evolutionGovernMinTrust,
			MinFeedbackSamples: evolutionGovernMinFeedbackSamples,
			MaxFailureRate:     evolutionGovernMaxFailureRate,
			MaxAgeDays:         90,
			SoftDeprecate:      true,
		})
		if err == nil {
			report.MemoriesDeprecated = gov.Deprecated
			report.MemoriesDeduped = gov.Deduplicated
			if gov.Deprecated > 0 || gov.Deduplicated > 0 {
				s.recordEvolutionAutoEvent("memory_governed", evolutionMemoryProject, "ok",
					fmt.Sprintf("经验自洁完成：软淘汰 %d 条，去重 %d 条", gov.Deprecated, gov.Deduplicated), "")
			}
		}

		if cfg.AutoPromoteMemory {
			drafts, err := store.QueryWithError(memory.QueryOptions{
				Project:       evolutionMemoryProject,
				Statuses:      []string{memory.StatusDraft},
				StrictProject: true,
				Limit:         100,
			})
			if err == nil {
				var promoteIDs []string
				for _, m := range drafts {
					verifiedOK := m.Success >= cfg.AutoPromoteMinSuccess && m.Failure == 0 && m.Trust >= cfg.AutoPromoteMinTrust
					reflexionOK := strings.HasPrefix(m.Source, "reflexion:hit-") && m.Failure == 0 && m.Trust >= 0.65
					if verifiedOK || reflexionOK {
						if containsSensitiveSecret(m.Title) || containsSensitiveSecret(m.Content) {
							continue
						}
						if bad, _ := containsShortcutContamination(m.Title + "\n" + m.Content); bad {
							continue
						}
						promoteIDs = append(promoteIDs, m.ID)
					}
				}
				if len(promoteIDs) > 0 {
					// Scrub legacy task-private hostnames/intent IDs before promoting to active.
					_, _ = store.TransformEntries(promoteIDs, evolutionMemoryProject, func(e *memory.Entry) {
						e.Title = sanitizePortableLesson(e.Title)
						e.Content = sanitizePortableLesson(e.Content)
						if src := strings.TrimSpace(e.Source); strings.ContainsAny(src, " \t\r\n") || len(src) > 48 {
							e.Source = "worker:auto-sanitized"
						}
					})
					stats, pErr := store.Promote(promoteIDs, evolutionMemoryProject, "auto-evolution-2.0")
					if pErr == nil && stats.Updated > 0 {
						report.MemoriesPromoted = stats.Updated
						s.recordEvolutionAutoEvent("memory_promoted", strings.Join(promoteIDs, ","), "ok",
							fmt.Sprintf("自动转正 %d 条高可信经验（draft → active，已脱敏泛化）", stats.Updated),
							fmt.Sprintf("threshold: success>=%d trust>=%.2f OR trust>=0.80 failure=0", cfg.AutoPromoteMinSuccess, cfg.AutoPromoteMinTrust))
					}
				}
			}
		}
	}

	// Stage 2: Layer-2 Skill learned references auto-synthesis, hygiene, dedup & promotion.
	if cfg.AutoApplySkillPatches && strings.TrimSpace(s.skillDir) != "" {
		if synth := s.synthesizeSkillPatchDraftsFromMemory(); synth > 0 {
			s.recordEvolutionAutoEvent("skill_patch_synthesized", evolutionMemoryProject, "ok",
				fmt.Sprintf("从高可信 L1 经验自动合成 %d 条 Layer-2 Skill 补丁草稿", synth), "")
		}
		drafts, err := s.listSkillPatches("draft")
		if err == nil {
			appliedBySkill := map[string][]SkillPatchProposal{}
			if existingApplied, aErr := s.listSkillPatches("applied"); aErr == nil {
				for _, ap := range existingApplied {
					appliedBySkill[ap.SkillName] = append(appliedBySkill[ap.SkillName], ap)
				}
			}
			for _, p := range drafts {
				if len([]rune(strings.TrimSpace(p.Content))) < 40 || strings.TrimSpace(p.Rationale) == "" {
					continue
				}
				if containsSensitiveSecret(p.Title) || containsSensitiveSecret(p.Content) {
					_, _ = s.rejectSkillPatch(p.ID, "auto-evolution-2.0", "自动安全巡检拦截：疑似包含未脱敏敏感凭据")
					s.recordEvolutionAutoEvent("skill_patch_rejected", p.ID, "skipped",
						fmt.Sprintf("Skill 补丁 %s 含疑似敏感信息，已自动驳回", p.ID), p.SkillName+"/"+p.RelPath)
					continue
				}
				if bad, scReason := containsShortcutContamination(p.Title + "\n" + p.Content); bad {
					_, _ = s.rejectSkillPatch(p.ID, "auto-evolution-2.0", "反捷径防污染拦截："+scReason)
					s.recordEvolutionAutoEvent("skill_patch_rejected", p.ID, "skipped",
						fmt.Sprintf("Skill 补丁 %s 命中反捷径防火墙，已自动驳回", p.ID), scReason)
					continue
				}
				if dup := findDuplicateAppliedSkillPatch(p, appliedBySkill[p.SkillName]); dup != nil {
					reason := fmt.Sprintf("自动去重拦截：与已生效补丁 %s（%s）主题高度重合，避免重复堆叠", dup.ID, dup.RelPath)
					_, _ = s.rejectSkillPatch(p.ID, "auto-evolution-2.0", reason)
					s.recordEvolutionAutoEvent("skill_patch_dedup_rejected", p.ID, "skipped",
						fmt.Sprintf("Skill 补丁 %s 与 %s 高度重复，已自动去重拦截", p.ID, dup.ID), p.Title)
					continue
				}
				if len(appliedBySkill[p.SkillName]) >= maxAutoSkillPatchesPerSkill {
					report.Notes = append(report.Notes, fmt.Sprintf("skill %s 已达自动补丁上限 (%d)，跳过 %s", p.SkillName, maxAutoSkillPatchesPerSkill, p.ID))
					continue
				}
				applied, aErr := s.applySkillPatch(p.ID, "auto-evolution-2.0")
				if aErr != nil {
					report.Notes = append(report.Notes, fmt.Sprintf("skill patch %s apply skipped: %v", p.ID, aErr))
					continue
				}
				appliedBySkill[applied.SkillName] = append(appliedBySkill[applied.SkillName], *applied)
				report.SkillPatchesApplied++
				s.recordEvolutionAutoEvent("skill_patch_applied", applied.ID, "ok",
					fmt.Sprintf("自动应用 Skill 补丁 %s（%s/%s）", applied.ID, applied.SkillName, applied.RelPath), applied.Title)
			}
		}
	}

	// Stage 3: Layer-3 Draft Prompt Patches auto A/B gate & apply.
	if cfg.AutoEvaluatePrompts && s.m != nil && s.m.pg != nil {
		drafts, err := s.listPromptPatches("draft")
		if err == nil && len(drafts) > 0 {
			processed := 0
			useJudge := cfg.UseLLMJudge
			for _, p := range drafts {
				if processed >= cfg.MaxDraftPromptsPerCycle {
					break
				}
				if containsSensitiveSecret(p.Content) {
					_, _ = s.rejectPromptPatch(p.ID, "auto-evolution-2.0", "自动安全巡检拦截：疑似包含未脱敏敏感凭据")
					s.recordEvolutionAutoEvent("prompt_patch_rejected", p.ID, "skipped",
						fmt.Sprintf("Prompt 补丁 %s 含疑似敏感信息，已自动驳回", p.ID), p.TargetAgent)
					continue
				}
				if bad, scReason := containsShortcutContamination(p.Title + "\n" + p.Content); bad {
					_, _ = s.rejectPromptPatch(p.ID, "auto-evolution-2.0", "反捷径防污染拦截："+scReason)
					s.recordEvolutionAutoEvent("prompt_patch_rejected", p.ID, "skipped",
						fmt.Sprintf("Prompt 补丁 %s 命中反捷径防火墙，已自动驳回", p.ID), scReason)
					continue
				}
				updated, bErr := s.runAutoBenchmarkForPromptPatch(ctx, p.ID, AutoBenchmarkOptions{
					Trials:      1,
					Concurrency: 2,
					AutoApply:   cfg.AutoApplyPromptPatches,
					UseLLMJudge: &useJudge,
				})
				if bErr != nil {
					report.Notes = append(report.Notes, fmt.Sprintf("prompt patch %s auto-eval skipped: %v", p.ID, bErr))
					if strings.Contains(bErr.Error(), "no LLM provider configured") {
						break
					}
					continue
				}
				processed++
				report.PromptsEvaluated++
				if updated.Status == "applied" {
					report.PromptsApplied++
					s.recordEvolutionAutoEvent("prompt_patch_applied", updated.ID, "ok",
						fmt.Sprintf("Prompt 补丁 %s（%s）通过 A/B 门禁并自动上线 v%d", updated.ID, updated.TargetAgent, updated.AppliedVersion),
						updated.Title)
				} else {
					s.recordEvolutionAutoEvent("prompt_patch_evaluated", updated.ID, updated.Status,
						fmt.Sprintf("Prompt 补丁 %s（%s）自动评测完成：%s", updated.ID, updated.TargetAgent, updated.Status),
						updated.Title)
				}
			}
		}
	}

	// Stage 4: Scheduled Budget-Capped Multi-Candidate Mutation Tournament.
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	if runtimeState.TournamentDay != today {
		runtimeState.TournamentDay = today
		runtimeState.TournamentsToday = 0
	}
	if cfg.AutoTournamentEnabled && s.m != nil && s.m.pg != nil {
		allRuns, _ := s.readEvolutionRuns(0, 200)
		newRuns := countNewRunsSince(allRuns, runtimeState.LastTournamentAt)
		intervalDue := runtimeState.LastTournamentAt.IsZero() || now.Sub(runtimeState.LastTournamentAt) >= time.Duration(cfg.TournamentIntervalHours)*time.Hour
		budgetOK := runtimeState.TournamentsToday < cfg.MaxTournamentsPerDay
		runsOK := manual || newRuns >= cfg.TournamentMinNewRuns
		if (manual || intervalDue) && budgetOK && runsOK {
			targetRole := s.selectAutoTournamentRole(cfg.TournamentRoles, runtimeState.LastTournamentRole)
			useJudge := cfg.UseLLMJudge
			trn, tErr := s.runPromptMutationTournament(ctx, PromptTournamentRequest{
				TargetAgent:  targetRole,
				VariantCount: 3,
				Trials:       1,
				Concurrency:  2,
				AutoApply:    cfg.AutoApplyPromptPatches,
				UseLLMJudge:  &useJudge,
			})
			if tErr != nil {
				report.Notes = append(report.Notes, fmt.Sprintf("auto tournament (%s) skipped: %v", targetRole, tErr))
			} else if trn != nil {
				report.TournamentRan = true
				report.TournamentTarget = targetRole
				runtimeState.LastTournamentAt = now
				runtimeState.LastTournamentRole = targetRole
				runtimeState.TournamentsToday++
				runtimeState.LastRunCountAtTrn = len(allRuns)
				if trn.Winner != nil {
					report.TournamentWinnerID = trn.Winner.ID
					if trn.Winner.Status == "applied" {
						report.PromptsApplied++
					}
					s.recordEvolutionAutoEvent("tournament_completed", trn.Winner.ID, "ok",
						fmt.Sprintf("自动锦标赛 %s（%s）决出胜者 %s（status=%s）", trn.TournamentID, targetRole, trn.Winner.ID, trn.Winner.Status),
						trn.Winner.Title)
				} else {
					s.recordEvolutionAutoEvent("tournament_completed", targetRole, "skipped",
						fmt.Sprintf("自动锦标赛 %s（%s）无候选通过门禁，保持基线", trn.TournamentID, targetRole),
						fmt.Sprintf("evaluated_cases=%d variants=%d", trn.EvaluatedCases, len(trn.Proposals)))
				}
			}
		} else if !budgetOK {
			report.Notes = append(report.Notes, fmt.Sprintf("今日锦标赛次数已达上限 (%d/%d)", runtimeState.TournamentsToday, cfg.MaxTournamentsPerDay))
		}
	}

	// Stage 5: Harness² Entropy Consolidation, L0->L1/L2 Reflexion Crystallization & Double-Blind Refinement.
	cons := s.consolidateHarness2Plugins()
	report.PluginsMerged = cons.MergedDuplicates
	report.ZombiesHibernated = cons.HibernatedZombies
	report.ReflectionsPromoted = cons.ReflectionsPromoted
	if cons.MergedDuplicates > 0 || cons.HibernatedZombies > 0 || cons.ReflectionsPromoted > 0 {
		s.recordEvolutionAutoEvent("harness2_consolidated", "harness2", "ok",
			fmt.Sprintf("Harness² 熵减自洁与反思升华：合并重复插件 %d 条，休眠零触发僵尸规则 %d 条，沉淀高频黑板反思 %d 条",
				cons.MergedDuplicates, cons.HibernatedZombies, cons.ReflectionsPromoted), "")
	}

	if cfg.AutoHarness2Enabled && s.m != nil && s.m.pg != nil {
		allRuns, _ := s.readEvolutionRuns(0, 200)
		failedNew, topRole, topTaskID := countNewFailedRunsSince(allRuns, runtimeState.LastHarness2At)
		intervalDue := runtimeState.LastHarness2At.IsZero() || now.Sub(runtimeState.LastHarness2At) >= time.Duration(cfg.Harness2IntervalHours)*time.Hour
		if manual || (intervalDue && failedNew >= cfg.Harness2MinFailedRuns) {
			if topRole == "" {
				topRole = s.selectAutoTournamentRole(cfg.TournamentRoles, runtimeState.LastHarness2Role)
			}
			h2Rec, h2Err := s.runHarness2Refinement(ctx, Harness2RefineRequest{
				TaskID:      topTaskID,
				TargetAgent: topRole,
				Mode:        "parallel",
				BudgetK:     1,
				AutoApply:   true,
			})
			if h2Err != nil {
				report.Notes = append(report.Notes, fmt.Sprintf("auto harness2 (%s) skipped: %v", topRole, h2Err))
			} else if h2Rec != nil {
				report.Harness2Ran = true
				report.Harness2CycleID = h2Rec.CycleID
				report.Harness2Applied = len(h2Rec.AppliedPlugins)
				runtimeState.LastHarness2At = now
				runtimeState.LastHarness2Role = topRole
				s.recordEvolutionAutoEvent("harness2_refined", h2Rec.CycleID, "ok",
					fmt.Sprintf("Harness² 双盲精炼 %s（%s）：采纳 %d 条插件，沉淀 %d 条教训", h2Rec.CycleID, topRole, len(h2Rec.AppliedPlugins), len(h2Rec.Decision.Lessons)),
					h2Rec.Decision.ContrastSummary)
			}
		}
	}

	// Stage 5.5: Layer-2.5 Read-Only Macro Playbook Draft Mining (always draft; requires human approval).
	if mined, mErr := s.mineMacroDraftsFromRuns(0, 2); mErr == nil && len(mined) > 0 {
		report.MacrosMined = len(mined)
		names := make([]string, 0, len(mined))
		for _, m := range mined {
			names = append(names, m.Name)
		}
		s.recordEvolutionAutoEvent("macros_mined", "macros", "ok",
			fmt.Sprintf("自动挖掘 %d 条 Layer-2.5 只读宏草稿（待人工审批激活）", len(mined)),
			strings.Join(names, ", "))
	}

	// Stage 6: Double-Ratchet Co-Evolution of Inspectable FindingPreGrader when Anchor Vault exposes a gap.
	if s.m != nil && s.m.pg != nil {
		if activeGrader, anchors, gErr := s.activeFindingGrader(); gErr == nil && len(anchors) >= 4 {
			m := evaluateGraderAgainstAnchors(activeGrader, anchors)
			if m.F1Score < 0.999 {
				if gRun, eErr := s.evolveFindingGrader(ctx, "auto", ""); eErr == nil && gRun != nil && gRun.Promoted {
					report.GraderEvolved = true
					report.GraderNewVersion = activeGrader.Version + 1
				}
			}
		}
	}

	// Refresh Hyperagents Cross-Target Priors ROI Ledger after each cycle.
	_, _ = s.rebuildCrossTargetPriorsLedger()

	// Persist updated runtime watermarks.
	runtimeState.LastCycleAt = time.Now().UTC()
	st.autoMu.Lock()
	disk, _ := st.readAutomationLocked()
	disk.Runtime = runtimeState
	_ = st.writeAutomationLocked(disk)
	st.autoMu.Unlock()

	report.FinishedAt = time.Now().UTC()
	log.Printf("[evolution-auto] cycle done manual=%v mem_promoted=%d skill_applied=%d prompts_eval=%d prompts_applied=%d trn=%v h2=%v",
		manual, report.MemoriesPromoted, report.SkillPatchesApplied, report.PromptsEvaluated, report.PromptsApplied, report.TournamentRan, report.Harness2Ran)
	return report, nil
}

func countNewFailedRunsSince(runs []EvolutionRunRecord, since time.Time) (int, string, int64) {
	roleFails := map[string]int{}
	var latestTaskID int64
	n := 0
	for _, r := range runs {
		if !since.IsZero() && !r.RecordedAt.After(since) {
			continue
		}
		if len(r.Summary.FailureSamples) > 0 || r.Summary.TotalToolFailures > 0 || r.NoYield {
			n++
			if allowedPromptEvolutionTarget(r.AgentKey) {
				roleFails[r.AgentKey] += max(1, len(r.Summary.FailureSamples))
			}
			if latestTaskID == 0 && r.TaskID > 0 {
				latestTaskID = r.TaskID
			}
		}
	}
	bestRole, bestScore := "", 0
	for role, sc := range roleFails {
		if sc > bestScore {
			bestRole, bestScore = role, sc
		}
	}
	return n, bestRole, latestTaskID
}

func countNewRunsSince(runs []EvolutionRunRecord, since time.Time) int {
	if since.IsZero() {
		return len(runs)
	}
	n := 0
	for _, r := range runs {
		if r.RecordedAt.After(since) {
			n++
		}
	}
	return n
}

func skillTextTokenSet(s string) map[string]struct{} {
	out := map[string]struct{}{}
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return out
	}
	// ASCII word tokens + Chinese character bigrams for robust bilingual dedup.
	for _, tok := range reDiffTokens.FindAllString(lower, 256) {
		r := []rune(tok)
		isASCII := true
		for _, ch := range r {
			if ch > 127 {
				isASCII = false
				break
			}
		}
		if isASCII {
			out[tok] = struct{}{}
			continue
		}
		if len(r) <= 2 {
			out[tok] = struct{}{}
			continue
		}
		for i := 0; i+1 < len(r); i++ {
			out[string(r[i:i+2])] = struct{}{}
		}
	}
	return out
}

func tokenSetJaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union <= 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

const (
	autoSkillPatchPreconditionLine = "- 依据本条目适用标签与真实任务观察确认前提，缺条件标 unknown，不凭单一特征定性。"
	autoSkillPatchBaselineLine     = "- 在授权范围内保留正常对照、变体尝试与独立读回证据，排除 200 软报错与缓存干扰；确认仍走 report_finding 与独立复核。"
	autoSkillPatchVariantsLine     = "- 遇 WAF/网关校验拦截时按上述机理优先做等价检测变形与入口对照，不堆砌纯 payload 字典，不触碰已排除的武器化原语。"
)

var skillPatchBoilerplateLines = map[string]struct{}{
	"## 1. 前置指纹 / 触发特征":            {},
	"## 2. 底层机理 / 缺陷根因":            {},
	"## 2. 底层机理与跨目标实战要点":           {},
	"## 3. 基础验证构造与对照":              {},
	"## 4. 常见拦截点与等价变形":             {},
	"## 跨目标实战要点":                   {},
	autoSkillPatchPreconditionLine: {},
	autoSkillPatchBaselineLine:     {},
	autoSkillPatchVariantsLine:     {},
}

// stripSkillPatchBoilerplate removes shared four-part template headings,
// auto-synthesized guidance boilerplate, and metadata lines before content
// Jaccard dedup so distinct short lessons under the same skill do not collide.
func stripSkillPatchBoilerplate(s string) string {
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if _, ok := skillPatchBoilerplateLines[trimmed]; ok {
			continue
		}
		if strings.HasPrefix(trimmed, "- 经验类别：") ||
			strings.HasPrefix(trimmed, "- 可信度：") ||
			strings.HasPrefix(trimmed, "- 标签：") {
			continue
		}
		kept = append(kept, trimmed)
	}
	if len(kept) == 0 {
		return s
	}
	return strings.Join(kept, "\n")
}

func renderAutoSkillPatchMarkdown(titleText string, m memory.Entry, bodyText string) string {
	return fmt.Sprintf(`# %s

- 经验类别：%s
- 可信度：%.2f（成功 %d / 失败 %d）
- 标签：%s

## 1. 前置指纹 / 触发特征

%s

## 2. 底层机理与跨目标实战要点

%s

## 3. 基础验证构造与对照

%s

## 4. 常见拦截点与等价变形

%s
`,
		titleText,
		defaultString(m.Category, "security"),
		m.Trust, m.Success, m.Failure,
		defaultString(strings.Join(m.Tags, ", "), "learned"),
		autoSkillPatchPreconditionLine,
		bodyText,
		autoSkillPatchBaselineLine,
		autoSkillPatchVariantsLine,
	)
}

func findDuplicateAppliedSkillPatch(draft SkillPatchProposal, applied []SkillPatchProposal) *SkillPatchProposal {
	if len(applied) == 0 {
		return nil
	}
	dTitle := skillTextTokenSet(draft.Title)
	dContent := skillTextTokenSet(stripSkillPatchBoilerplate(draft.Content))
	for i := range applied {
		cand := &applied[i]
		if strings.EqualFold(strings.TrimSpace(draft.RelPath), strings.TrimSpace(cand.RelPath)) {
			return cand
		}
		if tokenSetJaccard(dTitle, skillTextTokenSet(cand.Title)) >= 0.45 {
			return cand
		}
		if tokenSetJaccard(dContent, skillTextTokenSet(stripSkillPatchBoilerplate(cand.Content))) >= 0.60 {
			return cand
		}
	}
	return nil
}

// synthesizeSkillPatchDraftsFromMemory turns high-trust, portable Layer-1 active
// memories into deduplicated Layer-2 skill learned-reference drafts so Stage 2
// can automatically review and apply them into <skill>/references/learned/*.md.
func (s *Server) synthesizeSkillPatchDraftsFromMemory() int {
	if s == nil || strings.TrimSpace(s.skillDir) == "" {
		return 0
	}
	store := s.evolutionStore()
	if store == nil {
		return 0
	}
	entries, err := os.ReadDir(s.skillDir)
	if err != nil {
		return 0
	}
	installed := map[string]bool{}
	for _, de := range entries {
		if !de.IsDir() || !validSkillName(de.Name()) {
			continue
		}
		if _, statErr := os.Stat(filepath.Join(s.skillDir, de.Name(), "SKILL.md")); statErr == nil {
			installed[de.Name()] = true
		}
	}
	if len(installed) == 0 {
		return 0
	}
	pickSkill := func(text string) string {
		low := strings.ToLower(text)
		routes := []struct {
			keywords []string
			skills   []string
		}{
			{[]string{"oauth", "oidc", "jwt", "sso", "session", "cookie", "auth", "idor", "bola", "越权", "鉴权", "认证", "登录"}, []string{"auth-session-testing", "business-logic-testing", "api-testing"}},
			{[]string{"ssrf", "_next/image", "回源", "内网探测", "metadata", "169.254"}, []string{"ssrf-observation", "website-analysis"}},
			{[]string{"webpack", "sourcemap", ".js.map", "chunk", "bundle", "js-analysis", "js_analyst", "ast", "next.js", "nextjs", "react"}, []string{"js-analysis", "client-security-testing", "website-analysis"}},
			{[]string{"xss", "dom", "csp", "postmessage", "cors", "clickjack", "iframe", "浏览器"}, []string{"client-security-testing", "browser-validation", "website-analysis"}},
			{[]string{"sql", "sqli", "注入", "union select", "blind sql"}, []string{"sql-injection", "api-testing"}},
			{[]string{"graphql", "openapi", "swagger", "endpoint", "api", "rest", "403", "429", "waf", "cloudflare", "限流", "风控", "拦截"}, []string{"api-testing", "api-recon", "website-analysis"}},
			{[]string{"source", "leak", ".git", ".env", "源码", "备份", "泄露"}, []string{"source-leak-audit", "website-analysis"}},
			{[]string{"cloud", "s3", "oss", "bucket", "aws", "iam", "sts"}, []string{"cloud-storage-probe", "cloud-credential-audit"}},
			{[]string{"upload", "xxe", "ssti", "deserial", "解析", "模板"}, []string{"server-parser-testing", "website-analysis"}},
		}
		for _, r := range routes {
			for _, kw := range r.keywords {
				if strings.Contains(low, kw) {
					for _, sk := range r.skills {
						if installed[sk] {
							return sk
						}
					}
				}
			}
		}
		for _, fallback := range []string{"website-analysis", "api-testing", "research-workflow"} {
			if installed[fallback] {
				return fallback
			}
		}
		return ""
	}

	activeMems, err := store.QueryWithError(memory.QueryOptions{
		Project:       evolutionMemoryProject,
		Statuses:      []string{memory.StatusActive},
		StrictProject: true,
		Limit:         100,
	})
	if err != nil || len(activeMems) == 0 {
		return 0
	}
	existingAll, _ := s.listSkillPatches("all")
	usedMemID := map[string]bool{}
	existingBySkill := map[string][]SkillPatchProposal{}
	appliedCountBySkill := map[string]int{}
	for _, p := range existingAll {
		for _, mid := range p.SourceMemoryIDs {
			usedMemID[mid] = true
		}
		existingBySkill[p.SkillName] = append(existingBySkill[p.SkillName], p)
		if p.Status == "applied" {
			appliedCountBySkill[p.SkillName]++
		}
	}

	const maxSynthPerCycle = 2
	created := 0
	for _, m := range activeMems {
		if created >= maxSynthPerCycle {
			break
		}
		if usedMemID[m.ID] || m.Failure > 0 || m.Trust < 0.72 {
			continue
		}
		bodyText := strings.TrimSpace(sanitizePortableLesson(m.Text()))
		titleText := strings.TrimSpace(sanitizePortableLesson(m.Title))
		if len([]rune(bodyText)) < 60 || titleText == "" {
			continue
		}
		if containsSensitiveSecret(titleText) || containsSensitiveSecret(bodyText) {
			continue
		}
		if bad, _ := containsShortcutContamination(titleText + "\n" + bodyText); bad {
			continue
		}
		skillName := pickSkill(titleText + " " + bodyText + " " + strings.Join(m.Tags, " "))
		if skillName == "" || appliedCountBySkill[skillName] >= maxAutoSkillPatchesPerSkill {
			continue
		}
		md := renderAutoSkillPatchMarkdown(titleText, m, bodyText)
		cand := SkillPatchProposal{SkillName: skillName, Title: titleText, Content: md}
		if findDuplicateAppliedSkillPatch(cand, existingBySkill[skillName]) != nil {
			continue
		}
		slug := "auto-" + strings.TrimPrefix(m.ID, "mem-")
		if len(slug) > 36 {
			slug = slug[:36]
		}
		rationale := fmt.Sprintf("由高可信 L1 活跃经验 %s（trust=%.2f, source=%s）自动脱敏沉淀为 Skill 长期参考", m.ID, m.Trust, m.Source)
		prop, cErr := s.createSkillPatchProposal(skillName, slug, titleText, rationale, md, []string{m.ID}, 0)
		if cErr != nil || prop == nil {
			continue
		}
		usedMemID[m.ID] = true
		existingBySkill[skillName] = append(existingBySkill[skillName], *prop)
		created++
	}
	return created
}

// ---------- HTTP Handlers for Self-Evolution 2.0 Automation ----------

func (s *Server) evolutionAutomationGetAPI(w http.ResponseWriter, r *http.Request) {
	st := s.evolutionState()
	if st == nil {
		writeErr(w, 503, "evolution state unavailable")
		return
	}
	cfg, rt := s.getEvolutionAutomationSnapshot()
	events := s.listEvolutionAutoEvents(50)
	if events == nil {
		events = []EvolutionAutoEvent{}
	}
	patches, _ := s.listPromptPatches("applied")
	observing := 0
	for _, p := range patches {
		if p.Canary != nil && p.Canary.Status == "observing" {
			observing++
		}
	}
	writeJSON(w, 200, map[string]any{
		"config":             cfg,
		"runtime":            rt,
		"running":            st.autoRunning.Load(),
		"observing_canaries": observing,
		"events":             events,
	})
}

func (s *Server) evolutionAutomationSaveAPI(w http.ResponseWriter, r *http.Request) {
	var body EvolutionAutomationConfig
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	saved, err := s.saveEvolutionAutomationConfig(body)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.recordEvolutionAutoEvent("config_updated", "automation", "ok",
		fmt.Sprintf("更新自进化 2.0 自动化配置（enabled=%v, auto_tournament=%v, canary=%v）",
			saved.Enabled, saved.AutoTournamentEnabled, saved.CanaryRollbackEnabled), "")
	writeJSON(w, 200, map[string]any{"ok": true, "config": saved})
}

func (s *Server) evolutionAutomationRunAPI(w http.ResponseWriter, r *http.Request) {
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(baseCtx, 10*time.Minute)
	defer cancel()
	report, err := s.runEvolutionAutomationCycle(runCtx, true)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "already running") {
			status = 409
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "report": report})
}

func (s *Server) evolutionAutomationEventsAPI(w http.ResponseWriter, r *http.Request) {
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	events := s.listEvolutionAutoEvents(limit)
	if events == nil {
		events = []EvolutionAutoEvent{}
	}
	writeJSON(w, 200, map[string]any{"count": len(events), "events": events})
}
