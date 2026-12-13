package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lansu/db"
)

const (
	metacogMaxSamples              = 500
	metacogDefaultEscalateStep     = 4
	metacogTightenedEscalateStep   = 2
	metacogMinSamplesForTightening = 4
	metacogBrierTightenThreshold   = 0.25
	metacogOverconfTightenThresh   = 0.30
)

// CalibrationSample records one predicted probability vs verified ground-truth
// binary outcome (1.0 = confirmed true positive, 0.0 = false positive).
type CalibrationSample struct {
	ID            string    `json:"id"`
	RecordedAt    time.Time `json:"recorded_at"`
	AgentKey      string    `json:"agent_key"`
	TaskID        int64     `json:"task_id,omitempty"`
	FindingID     int64     `json:"finding_id,omitempty"`
	Category      string    `json:"category,omitempty"`
	PredictedProb float64   `json:"predicted_prob"`
	Outcome       float64   `json:"outcome"` // 1.0 confirmed, 0.0 false_positive
	Source        string    `json:"source,omitempty"`
}

// CalibrationBin summarizes one confidence interval bin for ECE calculation.
type CalibrationBin struct {
	Lower         float64 `json:"lower"`
	Upper         float64 `json:"upper"`
	Count         int     `json:"count"`
	AvgConfidence float64 `json:"avg_confidence"`
	EmpiricalAcc  float64 `json:"empirical_acc"`
	Gap           float64 `json:"gap"`
}

// AgentCalibrationStats summarizes metacognitive calibration health and the
// derived System 1 -> System 2 escalation threshold for one agent role.
type AgentCalibrationStats struct {
	AgentKey           string           `json:"agent_key"`
	Samples            int              `json:"samples"`
	Confirmed          int              `json:"confirmed"`
	FalsePositives     int              `json:"false_positives"`
	Accuracy           float64          `json:"accuracy"`
	MeanConfidence     float64          `json:"mean_confidence"`
	BrierScore         float64          `json:"brier_score"`
	ECE                float64          `json:"ece"`
	OverconfidenceRate float64          `json:"overconfidence_rate"`
	System2BiasActive  bool             `json:"system2_bias_active"`
	EscalateAfterStep  int              `json:"escalate_after_step"`
	Bins               []CalibrationBin `json:"bins,omitempty"`
}

// MetacognitionReport aggregates global and per-agent calibration metrics.
type MetacognitionReport struct {
	UpdatedAt             time.Time               `json:"updated_at"`
	TotalSamples          int                     `json:"total_samples"`
	OverallBrier          float64                 `json:"overall_brier"`
	OverallECE            float64                 `json:"overall_ece"`
	OverallOverconfidence float64                 `json:"overall_overconfidence"`
	Agents                []AgentCalibrationStats `json:"agents"`
}

func clampProb(p float64) float64 {
	if math.IsNaN(p) || math.IsInf(p, 0) {
		return 0.5
	}
	if p < 0.01 {
		return 0.01
	}
	if p > 0.99 {
		return 0.99
	}
	return math.Round(p*10000) / 10000
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// ComputeAgentCalibrationStats computes exact Brier Score, 5-bin ECE,
// high-confidence overconfidence rate, and recommended System 1/2 step threshold.
func ComputeAgentCalibrationStats(agentKey string, samples []CalibrationSample) AgentCalibrationStats {
	stats := AgentCalibrationStats{
		AgentKey:          agentKey,
		EscalateAfterStep: metacogDefaultEscalateStep,
	}
	if len(samples) == 0 {
		return stats
	}

	const numBins = 5
	type binAcc struct {
		count   int
		sumConf float64
		sumAcc  float64
	}
	bins := make([]binAcc, numBins)

	var (
		sumBrier    float64
		sumConf     float64
		confirmed   int
		highConfAll int
		highConfFP  int
	)

	for _, s := range samples {
		p := clampProb(s.PredictedProb)
		y := 0.0
		if s.Outcome >= 0.5 {
			y = 1.0
			confirmed++
		}
		diff := p - y
		sumBrier += diff * diff
		sumConf += p
		if p >= 0.75 {
			highConfAll++
			if y < 0.5 {
				highConfFP++
			}
		}
		idx := int(p * float64(numBins))
		if idx >= numBins {
			idx = numBins - 1
		}
		if idx < 0 {
			idx = 0
		}
		bins[idx].count++
		bins[idx].sumConf += p
		bins[idx].sumAcc += y
	}

	n := float64(len(samples))
	stats.Samples = len(samples)
	stats.Confirmed = confirmed
	stats.FalsePositives = len(samples) - confirmed
	stats.Accuracy = round4(float64(confirmed) / n)
	stats.MeanConfidence = round4(sumConf / n)
	stats.BrierScore = round4(sumBrier / n)

	ece := 0.0
	binOut := make([]CalibrationBin, 0, numBins)
	for i := 0; i < numBins; i++ {
		lower := float64(i) / float64(numBins)
		upper := float64(i+1) / float64(numBins)
		b := CalibrationBin{Lower: round4(lower), Upper: round4(upper), Count: bins[i].count}
		if bins[i].count > 0 {
			c := float64(bins[i].count)
			b.AvgConfidence = round4(bins[i].sumConf / c)
			b.EmpiricalAcc = round4(bins[i].sumAcc / c)
			b.Gap = round4(math.Abs(b.AvgConfidence - b.EmpiricalAcc))
			ece += (c / n) * math.Abs(bins[i].sumConf/c-bins[i].sumAcc/c)
		}
		binOut = append(binOut, b)
	}
	stats.ECE = round4(ece)
	stats.Bins = binOut
	if highConfAll > 0 {
		stats.OverconfidenceRate = round4(float64(highConfFP) / float64(highConfAll))
	}

	if stats.Samples >= metacogMinSamplesForTightening &&
		(stats.BrierScore > metacogBrierTightenThreshold || stats.OverconfidenceRate > metacogOverconfTightenThresh) {
		stats.System2BiasActive = true
		stats.EscalateAfterStep = metacogTightenedEscalateStep
	}
	return stats
}

func (st *evolutionState) calibrationPath() string {
	return filepath.Join(st.root, "calibration.json")
}

func (st *evolutionState) readCalibrationLocked() ([]CalibrationSample, error) {
	raw, err := os.ReadFile(st.calibrationPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []CalibrationSample
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (st *evolutionState) writeCalibrationLocked(items []CalibrationSample) error {
	if err := os.MkdirAll(filepath.Dir(st.calibrationPath()), 0o700); err != nil {
		return err
	}
	if len(items) > metacogMaxSamples {
		items = items[:metacogMaxSamples]
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.calibrationPath(), append(b, '\n'), 0o600)
}

func (s *Server) recordCalibrationSample(sample CalibrationSample) (*CalibrationSample, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	sample.AgentKey = strings.TrimSpace(sample.AgentKey)
	if sample.AgentKey == "" {
		sample.AgentKey = "worker"
	}
	if sample.RecordedAt.IsZero() {
		sample.RecordedAt = time.Now().UTC()
	}
	sample.PredictedProb = clampProb(sample.PredictedProb)
	if sample.Outcome >= 0.5 {
		sample.Outcome = 1.0
	} else {
		sample.Outcome = 0.0
	}
	if sample.ID == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%d\x00%d", sample.AgentKey, sample.TaskID, sample.FindingID, sample.RecordedAt.UnixNano())))
		sample.ID = "cal-" + hex.EncodeToString(sum[:8])
	}

	st.calibMu.Lock()
	defer st.calibMu.Unlock()
	all, err := st.readCalibrationLocked()
	if err != nil {
		return nil, err
	}
	// Replace existing sample for the same finding_id if re-adjudicated.
	replaced := false
	if sample.FindingID > 0 {
		for i := range all {
			if all[i].FindingID == sample.FindingID {
				all[i] = sample
				replaced = true
				break
			}
		}
	}
	if !replaced {
		all = append([]CalibrationSample{sample}, all...)
	}
	if err := st.writeCalibrationLocked(all); err != nil {
		return nil, err
	}
	return &sample, nil
}

// recordFindingCalibration translates a finding verification verdict into a
// metacognitive calibration sample attributed to the responsible execution agent.
func (s *Server) recordFindingCalibration(finding *db.DBFinding, verdict, actor string) {
	if s == nil || finding == nil {
		return
	}
	v := strings.ToLower(strings.TrimSpace(verdict))
	var outcome float64
	switch v {
	case "confirmed":
		outcome = 1.0
	case "false_positive":
		outcome = 0.0
	default:
		return
	}
	prob := estimateFindingConfidence(finding)
	agentKey, taskID := s.resolveFindingCalibrationAgent(finding)
	_, _ = s.recordCalibrationSample(CalibrationSample{
		AgentKey:      agentKey,
		TaskID:        taskID,
		FindingID:     finding.ID,
		Category:      strings.TrimSpace(finding.VulnClass),
		PredictedProb: prob,
		Outcome:       outcome,
		Source:        defaultString(actor, "auto-verdict"),
	})
}

func estimateFindingConfidence(finding *db.DBFinding) float64 {
	if finding == nil {
		return 0.80
	}
	// Check explicit confidence hint in evidence/summary first (e.g. "confidence: 0.72" or "置信度: 85%").
	for _, src := range []string{finding.Evidence, finding.Summary} {
		if p, ok := parseExplicitConfidence(src); ok {
			return clampProb(p)
		}
	}
	prob := 0.85
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical":
		prob = 0.92
	case "high":
		prob = 0.88
	case "medium":
		prob = 0.80
	case "low":
		prob = 0.72
	case "info":
		prob = 0.65
	}
	return prob
}

func parseExplicitConfidence(text string) (float64, bool) {
	low := strings.ToLower(text)
	for _, key := range []string{"confidence", "置信度"} {
		idx := strings.Index(low, key)
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(low[idx+len(key):])
		rest = strings.TrimLeft(rest, ":：= \t\"'")
		end := 0
		hasDot := false
		for end < len(rest) {
			c := rest[end]
			if c >= '0' && c <= '9' {
				end++
				continue
			}
			if c == '.' && !hasDot {
				hasDot = true
				end++
				continue
			}
			break
		}
		if end == 0 {
			continue
		}
		var val float64
		if _, err := fmt.Sscanf(rest[:end], "%f", &val); err != nil {
			continue
		}
		isPct := end < len(rest) && rest[end] == '%'
		if isPct || (val > 1.0 && val <= 100.0) {
			val = val / 100.0
		}
		if val > 0 && val <= 1.0 {
			return val, true
		}
	}
	return 0, false
}

func normalizeAgentRoleFromWorkerName(worker string) string {
	low := strings.ToLower(strings.TrimSpace(worker))
	if low == "" {
		return ""
	}
	for _, role := range []string{"auth_logic_tester", "injection_tester", "client_xss_tester", "pentest", "worker"} {
		if low == role || strings.HasPrefix(low, role+"-") || strings.HasPrefix(low, role+"_") || strings.HasPrefix(low, role+":") {
			return role
		}
	}
	return ""
}

func (s *Server) resolveFindingCalibrationAgent(finding *db.DBFinding) (string, int64) {
	var taskID int64
	if finding.TaskID != nil && *finding.TaskID > 0 {
		taskID = *finding.TaskID
	}
	var runs []EvolutionRunRecord
	if taskID > 0 {
		runs, _ = s.readEvolutionRuns(taskID, 80)
	}
	// 1. Exact intent/node attribution from finding.NodeID.
	if finding.NodeID != nil && *finding.NodeID > 0 {
		for i := len(runs) - 1; i >= 0; i-- {
			if runs[i].IntentID == *finding.NodeID && runs[i].AgentKey != "" {
				return runs[i].AgentKey, taskID
			}
		}
	}
	// 2. Direct role prefix from finding.Worker (e.g., "auth_logic_tester-1").
	if role := normalizeAgentRoleFromWorkerName(finding.Worker); role != "" {
		return role, taskID
	}
	// 3. Most recent run in this task that actually yielded a finding.
	for i := len(runs) - 1; i >= 0; i-- {
		if runs[i].FindingsYielded > 0 && runs[i].AgentKey != "" && runs[i].AgentKey != "planner" && runs[i].AgentKey != "retester" {
			return runs[i].AgentKey, taskID
		}
	}
	// 4. Fallback to latest execution run in this task.
	for i := len(runs) - 1; i >= 0; i-- {
		if runs[i].AgentKey != "" && runs[i].AgentKey != "planner" && runs[i].AgentKey != "retester" {
			return runs[i].AgentKey, taskID
		}
	}
	return "worker", taskID
}

func (s *Server) computeMetacognitionReport() (MetacognitionReport, error) {
	rep := MetacognitionReport{UpdatedAt: time.Now().UTC(), Agents: []AgentCalibrationStats{}}
	st := s.evolutionState()
	if st == nil {
		return rep, nil
	}
	st.calibMu.Lock()
	all, err := st.readCalibrationLocked()
	st.calibMu.Unlock()
	if err != nil {
		return rep, err
	}
	rep.TotalSamples = len(all)
	if len(all) == 0 {
		return rep, nil
	}

	overall := ComputeAgentCalibrationStats("all", all)
	rep.OverallBrier = overall.BrierScore
	rep.OverallECE = overall.ECE
	rep.OverallOverconfidence = overall.OverconfidenceRate

	byAgent := map[string][]CalibrationSample{}
	for _, sm := range all {
		k := strings.TrimSpace(sm.AgentKey)
		if k == "" {
			k = "worker"
		}
		byAgent[k] = append(byAgent[k], sm)
	}
	keys := make([]string, 0, len(byAgent))
	for k := range byAgent {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rep.Agents = append(rep.Agents, ComputeAgentCalibrationStats(k, byAgent[k]))
	}
	return rep, nil
}

// metacognitiveEscalationStep dynamically tightens System 1 -> System 2 escalation
// from step 4 down to step 2 whenever an agent role exhibits miscalibration or
// overconfidence over recent verified outcomes.
func (s *Server) metacognitiveEscalationStep(agentKey string) int {
	if s == nil {
		return metacogDefaultEscalateStep
	}
	st := s.evolutionState()
	if st == nil {
		return metacogDefaultEscalateStep
	}
	agentKey = strings.TrimSpace(agentKey)
	if agentKey == "" {
		agentKey = "worker"
	}
	st.calibMu.Lock()
	all, err := st.readCalibrationLocked()
	st.calibMu.Unlock()
	if err != nil || len(all) == 0 {
		return metacogDefaultEscalateStep
	}
	var matched []CalibrationSample
	for _, sm := range all {
		if strings.EqualFold(strings.TrimSpace(sm.AgentKey), agentKey) {
			matched = append(matched, sm)
		}
	}
	if len(matched) < metacogMinSamplesForTightening {
		return metacogDefaultEscalateStep
	}
	stats := ComputeAgentCalibrationStats(agentKey, matched)
	return stats.EscalateAfterStep
}

// ---------- HTTP APIs for Metacognition ----------

func (s *Server) evolutionMetacognitionGetAPI(w http.ResponseWriter, _ *http.Request) {
	rep, err := s.computeMetacognitionReport()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) evolutionMetacognitionRecordAPI(w http.ResponseWriter, r *http.Request) {
	var body CalibrationSample
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if body.Source == "" {
		body.Source = "manual"
	}
	saved, err := s.recordCalibrationSample(body)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rep, _ := s.computeMetacognitionReport()
	writeJSON(w, 200, map[string]any{"sample": saved, "report": rep})
}
