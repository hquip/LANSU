package server

import (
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
	"xbai/memory"
)

const maxProcessRewardHistory = 120

// StepRewardEntry records the deterministic process-reward delta for one step.
type StepRewardEntry struct {
	StepIndex int     `json:"step_index"`
	Tool      string  `json:"tool"`
	Delta     float64 `json:"delta"`
	Reason    string  `json:"reason"`
	Outcome   string  `json:"outcome"` // positive | negative | neutral
}

// TrajectoryProcessReport is the step-level process-reward and credit-assignment
// breakdown for one completed worker/agent run.
type TrajectoryProcessReport struct {
	RunID              string            `json:"run_id"`
	RecordedAt         time.Time         `json:"recorded_at"`
	TaskID             int64             `json:"task_id,omitempty"`
	IntentID           int64             `json:"intent_id,omitempty"`
	AgentKey           string            `json:"agent_key"`
	TotalScore         float64           `json:"total_score"`
	PositiveSteps      int               `json:"positive_steps"`
	NegativeSteps      int               `json:"negative_steps"`
	NeutralSteps       int               `json:"neutral_steps"`
	EfficiencyRatio    float64           `json:"efficiency_ratio"`
	Steps              []StepRewardEntry `json:"steps,omitempty"`
	AttributedMemories []string          `json:"attributed_memories,omitempty"`
	AttributedPlugins  []string          `json:"attributed_plugins,omitempty"`
}

var (
	prmHighYieldTools = map[string]float64{
		"report_finding":     0.50,
		"record_loot":        0.35,
		"record_fact":        0.35,
		"insert_assets":      0.30,
		"record_source_sink": 0.25,
		"record_reflection":  0.15,
	}
	prmSetupTools = map[string]bool{
		"query_memory":        true,
		"kb_search":           true,
		"world_model_summary": true,
		"batch_probe":         true,
		"auth_diff_readonly":  true,
		"traffic_search":      true,
		"fingerprint_assets":  true,
		"run_macro_playbook":  true,
		"RunToolPipeline":     true,
	}
)

// ScoreRunTrajectory computes deterministic step-level process rewards from either
// live DB activities (when available) or the recorded EvolutionRunRecord summary.
func ScoreRunTrajectory(rec EvolutionRunRecord, activities []db.Activity) TrajectoryProcessReport {
	now := rec.RecordedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	runID := rec.Summary.SessionID
	if runID == "" {
		runID = fmt.Sprintf("task-%d-intent-%d-%d", rec.TaskID, rec.IntentID, now.Unix())
	}
	report := TrajectoryProcessReport{
		RunID:      runID,
		RecordedAt: now,
		TaskID:     rec.TaskID,
		IntentID:   rec.IntentID,
		AgentKey:   rec.AgentKey,
	}

	type normStep struct {
		tool    string
		isError bool
		summary string
	}
	var seq []normStep
	if len(activities) > 0 {
		for _, act := range activities {
			toolName := strings.TrimSpace(act.Tool)
			if toolName == "" {
				continue
			}
			seq = append(seq, normStep{
				tool:    toolName,
				isError: act.IsError,
				summary: act.Summary,
			})
		}
	} else {
		// Fall back to RunSummary ordered ToolSequence + FailureSamples.
		failByTool := map[string]int{}
		failMsgByTool := map[string]string{}
		for _, f := range rec.Summary.FailureSamples {
			failByTool[f.Tool]++
			if failMsgByTool[f.Tool] == "" {
				failMsgByTool[f.Tool] = f.Error
			}
		}
		for _, ts := range rec.Summary.Tools {
			if ts.Failures > failByTool[ts.Name] {
				failByTool[ts.Name] = ts.Failures
			}
		}
		toolOrder := rec.Summary.ToolSequence
		if len(toolOrder) == 0 {
			for _, ts := range rec.Summary.Tools {
				for k := 0; k < ts.Calls && len(toolOrder) < 64; k++ {
					toolOrder = append(toolOrder, ts.Name)
				}
			}
		}
		for _, toolName := range toolOrder {
			isErr := false
			sum := ""
			if failByTool[toolName] > 0 {
				isErr = true
				failByTool[toolName]--
				sum = failMsgByTool[toolName]
			}
			seq = append(seq, normStep{tool: toolName, isError: isErr, summary: sum})
		}
	}

	// Precompute which indices are genuine positive yield steps for lookahead credit.
	isYieldStep := make([]bool, len(seq))
	for i, s := range seq {
		if !s.isError && prmHighYieldTools[s.tool] >= 0.25 {
			isYieldStep[i] = true
		}
	}

	var prevErrTool string
	errStreak := 0
	for i, s := range seq {
		entry := StepRewardEntry{
			StepIndex: i + 1,
			Tool:      s.tool,
			Outcome:   "neutral",
		}
		lowerSum := strings.ToLower(s.summary)
		isBlocked := strings.Contains(lowerSum, "blocked:") ||
			strings.Contains(lowerSum, "denied") ||
			strings.Contains(lowerSum, "拦截") ||
			strings.Contains(lowerSum, "out of scope")
		isWAFOrStall := strings.Contains(lowerSum, "403 forbidden") ||
			strings.Contains(lowerSum, "429 too many") ||
			strings.Contains(lowerSum, "waf") ||
			strings.Contains(lowerSum, "timeout") ||
			strings.Contains(lowerSum, "connection refused")

		switch {
		case isBlocked:
			entry.Delta = -0.25
			entry.Reason = "blocked_or_rejected_call"
			entry.Outcome = "negative"
			errStreak++
			prevErrTool = s.tool
		case s.isError || isWAFOrStall:
			if s.tool == prevErrTool {
				errStreak++
			} else {
				errStreak = 1
				prevErrTool = s.tool
			}
			if errStreak >= 2 || isWAFOrStall {
				entry.Delta = -0.15
				entry.Reason = "repeated_error_or_waf_stall"
				entry.Outcome = "negative"
			} else {
				entry.Delta = -0.05
				entry.Reason = "single_tool_error"
				entry.Outcome = "negative"
			}
		default:
			errStreak = 0
			prevErrTool = ""
			if reward, ok := prmHighYieldTools[s.tool]; ok {
				if s.tool == "record_fact" && strings.Contains(lowerSum, "inferred") {
					reward = 0.15
					entry.Reason = "inferred_fact_recorded"
				} else {
					entry.Reason = "verified_yield_step"
				}
				entry.Delta = reward
				entry.Outcome = "positive"
			} else if prmSetupTools[s.tool] {
				// Credit setup/probe tools when a yield happens within the next 3 steps.
				ledToYield := false
				for j := i + 1; j <= i+3 && j < len(seq); j++ {
					if isYieldStep[j] {
						ledToYield = true
						break
					}
				}
				if ledToYield {
					entry.Delta = 0.20
					entry.Reason = "setup_led_to_yield"
					entry.Outcome = "positive"
				} else if strings.Contains(lowerSum, "outlier") || strings.Contains(lowerSum, "diff") || strings.Contains(lowerSum, "anomaly") {
					entry.Delta = 0.15
					entry.Reason = "probe_anomaly_signal"
					entry.Outcome = "positive"
				}
			}
		}

		report.TotalScore += entry.Delta
		switch entry.Outcome {
		case "positive":
			report.PositiveSteps++
		case "negative":
			report.NegativeSteps++
		default:
			report.NeutralSteps++
		}
		if entry.Delta != 0 || len(report.Steps) < 32 {
			report.Steps = append(report.Steps, entry)
		}
	}

	// Account for aggregate business yields when activities weren't present.
	if len(activities) == 0 && report.PositiveSteps == 0 {
		if rec.FindingsYielded > 0 {
			bonus := math.Min(1.0, float64(rec.FindingsYielded)*0.50)
			report.TotalScore += bonus
			report.PositiveSteps += rec.FindingsYielded
		}
		if rec.FactsYielded > 0 {
			bonus := math.Min(0.70, float64(rec.FactsYielded)*0.25)
			report.TotalScore += bonus
			report.PositiveSteps += rec.FactsYielded
		}
	}
	if rec.NoYield {
		report.TotalScore -= 0.30
		report.NegativeSteps++
		report.Steps = append(report.Steps, StepRewardEntry{
			StepIndex: len(seq) + 1,
			Tool:      "settlement",
			Delta:     -0.30,
			Reason:    "zero_yield_terminal",
			Outcome:   "negative",
		})
	}

	report.TotalScore = math.Round(report.TotalScore*1000) / 1000
	denom := report.PositiveSteps + report.NegativeSteps
	if denom > 0 {
		report.EfficiencyRatio = math.Round((float64(report.PositiveSteps)/float64(denom))*1000) / 1000
	}
	return report
}

func (st *evolutionState) processRewardsPath() string {
	return filepath.Join(st.root, "process_rewards.json")
}

func (st *evolutionState) readProcessRewardsLocked() ([]TrajectoryProcessReport, error) {
	raw, err := os.ReadFile(st.processRewardsPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []TrajectoryProcessReport
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (st *evolutionState) writeProcessRewardsLocked(items []TrajectoryProcessReport) error {
	if err := os.MkdirAll(filepath.Dir(st.processRewardsPath()), 0o700); err != nil {
		return err
	}
	if len(items) > maxProcessRewardHistory {
		items = items[:maxProcessRewardHistory]
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.processRewardsPath(), append(b, '\n'), 0o600)
}

func (s *Server) listProcessRewards(taskID int64, limit int) ([]TrajectoryProcessReport, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > maxProcessRewardHistory {
		limit = maxProcessRewardHistory
	}
	st.processMu.Lock()
	defer st.processMu.Unlock()
	all, err := st.readProcessRewardsLocked()
	if err != nil {
		return nil, err
	}
	out := make([]TrajectoryProcessReport, 0, min(limit, len(all)))
	for _, r := range all {
		if taskID > 0 && r.TaskID != taskID {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// scoreAndAttributeRunProcess scores a settled run trajectory, assigns proportional
// credit to consulted memories and active Harness² plugins, and persists the report.
func (s *Server) scoreAndAttributeRunProcess(rec EvolutionRunRecord, activities []db.Activity) TrajectoryProcessReport {
	report := ScoreRunTrajectory(rec, activities)
	st := s.evolutionState()
	if st == nil {
		return report
	}

	// 1. Proportional credit assignment to consulted L1 memories.
	if store := s.evolutionStore(); store != nil && len(rec.Summary.ConsultedMemoryIDs) > 0 {
		var outcome string
		var delta float64
		switch {
		case report.TotalScore >= 0.40 && report.EfficiencyRatio >= 0.60:
			outcome = "success"
			delta = 0.04
		case report.TotalScore <= -0.35 && rec.NoYield:
			outcome = "failure"
			delta = -0.04
		}
		if outcome != "" {
			if stats, err := store.FeedbackWithOptions(memory.FeedbackOptions{
				IDs:        rec.Summary.ConsultedMemoryIDs,
				Project:    evolutionMemoryProject,
				Outcome:    outcome,
				TrustDelta: delta,
			}); err == nil && stats.Updated > 0 {
				report.AttributedMemories = append([]string(nil), rec.Summary.ConsultedMemoryIDs...)
			}
		}
	}

	// 2. Smooth EMA utility update for active non-builtin Harness² plugins matching this agent.
	if strings.TrimSpace(rec.AgentKey) != "" && (report.PositiveSteps > 0 || report.NegativeSteps > 0) {
		clamped := math.Max(-1.0, math.Min(1.5, report.TotalScore))
		st.harness2Mu.Lock()
		if plugins, err := s.ensureHarness2PluginsLocked(st); err == nil {
			changed := false
			for i := range plugins {
				p := &plugins[i]
				if !p.Enabled || p.Builtin || !harness2AgentMatches(p.Agents, rec.AgentKey) {
					continue
				}
				p.UtilityScore = math.Round((0.85*p.UtilityScore+0.15*clamped)*1000) / 1000
				p.UpdatedAt = time.Now().UTC()
				report.AttributedPlugins = append(report.AttributedPlugins, p.ID)
				changed = true
			}
			if changed {
				_ = st.writeHarness2JSON(st.harness2PluginsPath(), plugins)
			}
		}
		st.harness2Mu.Unlock()
	}

	// 3. Persist bounded process-reward history.
	st.processMu.Lock()
	all, _ := st.readProcessRewardsLocked()
	all = append([]TrajectoryProcessReport{report}, all...)
	_ = st.writeProcessRewardsLocked(all)
	st.processMu.Unlock()

	return report
}

func (s *Server) evolutionProcessRewardsAPI(w http.ResponseWriter, r *http.Request) {
	var taskID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		taskID, _ = strconv.ParseInt(raw, 10, 64)
	}
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	items, err := s.listProcessRewards(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []TrajectoryProcessReport{}
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "reports": items})
}
