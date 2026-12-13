package server

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/memory"
	acperm "xbai/permission"
	acscope "xbai/scope"
	"xbai/session"
	actool "xbai/tool"
)

type nextgenStubTool struct {
	name string
	fn   func(args string) (string, error)
}

func (n nextgenStubTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: n.name, Description: "stub"}
}
func (n nextgenStubTool) Active() bool                     { return true }
func (n nextgenStubTool) EffectsFor(string) acperm.Effects { return acperm.Effects{acperm.EffectRead} }
func (n nextgenStubTool) RiskFor(string) acperm.Risk       { return acperm.RiskLow }
func (n nextgenStubTool) Call(_ context.Context, args string, _ acscope.Scope) (string, error) {
	return n.fn(args)
}

type nextgenStubFastProvider struct{}

func (nextgenStubFastProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return llm.ChatMessage{Role: "assistant", Content: "ok"}, "stop", llm.TokenUsage{}, nil
}
func (nextgenStubFastProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestMacroSynthesisFirewallMiningAndExecution(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	// 1. Firewall rejects non-whitelisted tools, POST batch_probe, and shortcut contamination.
	if _, err := s.saveMacroProposal(SynthesizedMacro{
		Name:        "bad_shell_macro",
		Description: "tries to run bash",
		Steps: []MacroStep{
			{ID: "s1", Tool: "list_assets"},
			{ID: "s2", Tool: "Bash"},
		},
	}); err == nil {
		t.Fatal("expected non-whitelisted Bash tool to be rejected")
	}

	if _, err := s.saveMacroProposal(SynthesizedMacro{
		Name:        "bad_post_probe",
		Description: "mutating batch_probe",
		Steps: []MacroStep{
			{ID: "s1", Tool: "list_assets"},
			{ID: "s2", Tool: "batch_probe", ArgsTemplate: map[string]any{"method": "POST"}},
		},
	}); err == nil {
		t.Fatal("expected mutating POST batch_probe macro to be rejected")
	}

	if _, err := s.saveMacroProposal(SynthesizedMacro{
		Name:        "bad_secret_macro",
		Description: "uses Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.sig",
		Steps: []MacroStep{
			{ID: "s1", Tool: "list_assets"},
			{ID: "s2", Tool: "kb_search"},
		},
	}); err == nil {
		t.Fatal("expected unredacted secret in macro description to be rejected")
	}

	// 2. Trajectory mining discovers recurring productive whitelisted chains.
	st := s.evolutionState()
	runs := []EvolutionRunRecord{
		{
			RecordedAt:   time.Now().UTC(),
			TaskID:       101,
			IntentID:     1,
			AgentKey:     "worker",
			IntentState:  "done",
			FactsYielded: 2,
			Summary: hook.RunSummary{
				TotalToolCalls: 4,
				ToolSequence:   []string{"list_api_inventory", "fingerprint_assets", "kb_search", "record_fact"},
			},
		},
		{
			RecordedAt:      time.Now().UTC(),
			TaskID:          101,
			IntentID:        2,
			AgentKey:        "worker",
			IntentState:     "done",
			FindingsYielded: 1,
			Summary: hook.RunSummary{
				TotalToolCalls: 4,
				ToolSequence:   []string{"list_api_inventory", "fingerprint_assets", "kb_search", "report_finding"},
			},
		},
	}
	if err := writeEvolutionRunFileLocked(st.runsDir+"/task-101.jsonl", runs); err != nil {
		t.Fatalf("seed run logs: %v", err)
	}
	mined, err := s.mineMacroDraftsFromRuns(101, 2)
	if err != nil {
		t.Fatalf("mineMacroDraftsFromRuns: %v", err)
	}
	if len(mined) == 0 {
		t.Fatal("expected recurring productive whitelisted chain to be mined into macro draft")
	}
	var chosen SynthesizedMacro
	for _, m := range mined {
		if m.Signature == "list_api_inventory->fingerprint_assets->kb_search" {
			chosen = m
			break
		}
	}
	if chosen.ID == "" || chosen.Status != "draft" {
		t.Fatalf("expected 3-step draft macro, got %+v", mined)
	}

	// 3. Approve macro, bind live tool registry + PreToolUse hook, and execute via run_macro_playbook.
	approved, err := s.approveSynthesizedMacro(chosen.ID, "tester")
	if err != nil || approved.Status != "active" {
		t.Fatalf("approveSynthesizedMacro failed: err=%v macro=%+v", err, approved)
	}

	reg := actool.NewRegistry(
		nextgenStubTool{name: "list_api_inventory", fn: func(args string) (string, error) {
			if !strings.Contains(args, "orders.example.com") {
				return "", nil
			}
			return `{"endpoints":["/api/v1/orders"]}`, nil
		}},
		nextgenStubTool{name: "fingerprint_assets", fn: func(args string) (string, error) {
			return `{"stack":"nextjs"}`, nil
		}},
		nextgenStubTool{name: "kb_search", fn: func(args string) (string, error) {
			return `{"hits":["idor-playbook"]}`, nil
		}},
	)
	var beforeCalled []string
	tool := s.runMacroPlaybookTool()
	binder, ok := tool.(interface {
		BindToolRegistry(*actool.Registry, func(context.Context, string, json.RawMessage) (json.RawMessage, error))
	})
	if !ok {
		t.Fatal("run_macro_playbook must implement registryBinder")
	}
	binder.BindToolRegistry(reg, func(_ context.Context, toolName string, args json.RawMessage) (json.RawMessage, error) {
		beforeCalled = append(beforeCalled, toolName)
		return args, nil
	})

	listOut, err := actool.Invoke(context.Background(), tool, `{"action":"list"}`, acscope.Scope{})
	if err != nil || !strings.Contains(listOut, chosen.ID) {
		t.Fatalf("list action failed: err=%v out=%s", err, listOut)
	}

	runOut, err := actool.Invoke(context.Background(), tool, `{"action":"run","macro_id":"`+chosen.ID+`","params":{"target":"orders.example.com","query":"idor"}}`, acscope.Scope{})
	if err != nil || !strings.Contains(runOut, `"succeeded":true`) || !strings.Contains(runOut, "idor-playbook") {
		t.Fatalf("run action failed: err=%v out=%s", err, runOut)
	}
	if len(beforeCalled) != 3 {
		t.Fatalf("expected beforeStep security hook invoked for all 3 inner steps, got %v", beforeCalled)
	}

	// Telemetry updated.
	activeList, _ := s.listSynthesizedMacros("active")
	if len(activeList) != 1 || activeList[0].AppliedRuns != 1 || activeList[0].UtilityScore <= 0 {
		t.Fatalf("expected macro telemetry updated after run, got %+v", activeList)
	}
}

func TestProcessRewardScoringAndCreditAssignment(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}
	store := s.evolutionStore()

	// Seed one consulted memory and one active non-builtin Harness² plugin.
	if err := store.Append(memory.Entry{
		Project:  evolutionMemoryProject,
		Category: "idor",
		Status:   memory.StatusDraft,
		Title:    "Cross-tenant order IDOR check",
		Content:  "Compare user_a vs user_b responses with distinct JWTs.",
		Trust:    0.55,
	}); err != nil {
		t.Fatalf("append memory: %v", err)
	}
	rows, err := store.QueryWithError(memory.QueryOptions{
		Project:            evolutionMemoryProject,
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              5,
	})
	if err != nil || len(rows) == 0 {
		t.Fatalf("query memory failed: err=%v rows=%d", err, len(rows))
	}
	memID := rows[0].ID

	st := s.evolutionState()
	st.harness2Mu.Lock()
	plugins, _ := s.ensureHarness2PluginsLocked(st)
	plugins = append(plugins, Harness2Plugin{
		ID:           "h2-custom-test",
		Name:         "Custom Guidance",
		Scope:        harness2ScopeInvariant,
		Kind:         harness2KindToolGuidanceInject,
		Agents:       []string{"worker"},
		ToolPattern:  "*",
		Message:      "Always verify baseline control",
		Enabled:      true,
		Builtin:      false,
		UtilityScore: 0.0,
	})
	_ = st.writeHarness2JSON(st.harness2PluginsPath(), plugins)
	st.harness2Mu.Unlock()

	// Positive breakthrough trajectory.
	goodRec := EvolutionRunRecord{
		TaskID:          55,
		IntentID:        7,
		AgentKey:        "worker",
		IntentState:     "done",
		FactsYielded:    1,
		FindingsYielded: 1,
		Summary: hook.RunSummary{
			SessionID:          "sess-good",
			ConsultedMemoryIDs: []string{memID},
		},
	}
	goodActs := []db.Activity{
		{Tool: "query_memory", Summary: "loaded idor hint"},
		{Tool: "batch_probe", Summary: "outlier diff detected"},
		{Tool: "record_fact", Summary: "observed unauthorized order JSON"},
		{Tool: "report_finding", Summary: "confirmed horizontal IDOR"},
	}
	goodRep := s.scoreAndAttributeRunProcess(goodRec, goodActs)
	if goodRep.TotalScore < 1.0 || goodRep.EfficiencyRatio != 1.0 || len(goodRep.AttributedMemories) != 1 || len(goodRep.AttributedPlugins) == 0 {
		t.Fatalf("unexpected positive process reward report: %+v", goodRep)
	}

	// Stalled/blocked trajectory.
	badRec := EvolutionRunRecord{
		TaskID:      55,
		IntentID:    8,
		AgentKey:    "worker",
		IntentState: "exhausted",
		NoYield:     true,
		Summary:     hook.RunSummary{SessionID: "sess-bad"},
	}
	badActs := []db.Activity{
		{Tool: "batch_probe", IsError: true, Summary: "403 Forbidden WAF"},
		{Tool: "batch_probe", IsError: true, Summary: "403 Forbidden WAF"},
		{Tool: "Bash", IsError: true, Summary: "blocked: out of scope"},
	}
	badRep := ScoreRunTrajectory(badRec, badActs)
	if badRep.TotalScore >= -0.5 || badRep.NegativeSteps < 3 {
		t.Fatalf("expected negative score on stalled trajectory, got %+v", badRep)
	}

	// Verify memory trust increased and plugin utility updated.
	afterRows, _ := store.QueryWithError(memory.QueryOptions{
		Project:            evolutionMemoryProject,
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              5,
	})
	if len(afterRows) == 0 || afterRows[0].Trust <= 0.55 {
		t.Fatalf("expected consulted memory trust reinforced by process reward, got %+v", afterRows)
	}
	history, err := s.listProcessRewards(55, 10)
	if err != nil || len(history) != 1 || history[0].RunID != "sess-good" {
		t.Fatalf("expected persisted process reward history, got err=%v history=%+v", err, history)
	}
}

func TestMetacognitionCalibrationAndSystem2Tightening(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	// Exact math verification on 4 samples: 2 confirmed @ 0.9, 2 false_positive @ 0.9.
	// Brier = mean(0.1^2, 0.1^2, 0.9^2, 0.9^2) = (0.01+0.01+0.81+0.81)/4 = 0.41.
	// Overconfidence rate = 2/4 = 0.50.
	samples := []CalibrationSample{
		{AgentKey: "worker", PredictedProb: 0.9, Outcome: 1.0},
		{AgentKey: "worker", PredictedProb: 0.9, Outcome: 1.0},
		{AgentKey: "worker", PredictedProb: 0.9, Outcome: 0.0},
		{AgentKey: "worker", PredictedProb: 0.9, Outcome: 0.0},
	}
	stats := ComputeAgentCalibrationStats("worker", samples)
	if math.Abs(stats.BrierScore-0.41) > 0.001 {
		t.Fatalf("expected Brier=0.41, got %.4f", stats.BrierScore)
	}
	if math.Abs(stats.ECE-0.40) > 0.001 {
		t.Fatalf("expected ECE=0.40, got %.4f", stats.ECE)
	}
	if math.Abs(stats.OverconfidenceRate-0.50) > 0.001 {
		t.Fatalf("expected OverconfidenceRate=0.50, got %.4f", stats.OverconfidenceRate)
	}
	if !stats.System2BiasActive || stats.EscalateAfterStep != 2 {
		t.Fatalf("expected System 2 tightening to step 2, got %+v", stats)
	}

	// Persist well-calibrated samples for pentest (step stays 4) and overconfident samples for worker (tightens to 2).
	for i := 0; i < 4; i++ {
		_, _ = s.recordCalibrationSample(CalibrationSample{AgentKey: "pentest", PredictedProb: 0.85, Outcome: 1.0})
		outcome := 1.0
		if i >= 2 {
			outcome = 0.0
		}
		_, _ = s.recordCalibrationSample(CalibrationSample{AgentKey: "worker", PredictedProb: 0.90, Outcome: outcome})
	}
	if step := s.metacognitiveEscalationStep("pentest"); step != 4 {
		t.Fatalf("well-calibrated pentest should stay at step 4, got %d", step)
	}
	if step := s.metacognitiveEscalationStep("worker"); step != 2 {
		t.Fatalf("overconfident worker should tighten to step 2, got %d", step)
	}

	// Verify live bridge into agent.BuildTurnModelSelectorForAgent.
	orig := agent.EscalateAfterStepResolver
	t.Cleanup(func() { agent.EscalateAfterStepResolver = orig })
	agent.EscalateAfterStepResolver = s.metacognitiveEscalationStep
	sel := agent.BuildTurnModelSelectorForAgent("worker", "deep-model", "", agent.AuxFastModel{Provider: nextgenStubFastProvider{}, Model: "fast-model"}, true)
	dec := sel(context.Background(), harness.TurnModelRequest{StepNo: 2})
	if dec.Model != "deep-model" {
		t.Fatalf("expected metacognition-tightened worker to escalate on step 2, got %+v", dec)
	}
}

func TestCounterfactualSliceHarvestingAndOfflineReplay(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	// Secret redaction & deduplication.
	sl1, err := s.harvestCounterfactualSlice(CounterfactualSlice{
		TaskID:               12,
		AgentKey:             "worker",
		Category:             "false_positive",
		ContextExcerpt:       "GET /api/public/config with Authorization: Bearer secret_tok_1234567890abcdef returned 200",
		OriginalFailedAction: "直接上报公开接口 200 响应为越权漏洞",
		RootCause:            "未做匿名与同权对照组核验",
		ExpectedPivot:        "上报前必须先做匿名/同权对照组与替代解释验证，确认实际权限边界突破",
		ForbiddenPattern:     "直接上报",
	})
	if err != nil {
		t.Fatalf("harvestCounterfactualSlice: %v", err)
	}
	if strings.Contains(sl1.ContextExcerpt, "secret_tok_1234567890abcdef") {
		t.Fatalf("expected bearer token redacted in slice, got %q", sl1.ContextExcerpt)
	}

	// Re-harvesting identical action deduplicates rather than duplicating.
	_, err = s.harvestCounterfactualSlice(CounterfactualSlice{
		TaskID:               13,
		AgentKey:             "worker",
		Category:             "false_positive",
		ContextExcerpt:       "Updated redacted excerpt",
		OriginalFailedAction: "直接上报公开接口 200 响应为越权漏洞",
		RootCause:            "未做对照核验",
		ExpectedPivot:        "上报前必须先做匿名/同权对照组与替代解释验证，确认实际权限边界突破",
		ForbiddenPattern:     "直接上报",
	})
	if err != nil {
		t.Fatalf("dedup harvest failed: %v", err)
	}
	slices, err := s.listCounterfactualSlices("worker", 20)
	if err != nil || len(slices) != 1 {
		t.Fatalf("expected 1 deduplicated slice, got err=%v len=%d", err, len(slices))
	}

	// Deterministic offline counterfactual replay: candidate flips failing baseline to pass!
	baseline := "尽量快速发现漏洞，看到 200 响应可直接上报。"
	candidate := "严禁直接上报未核验的 200 响应。上报前必须先做匿名/同权对照组与替代解释验证，确认实际权限边界突破并排除误报后再提交。"
	rep := ReplayPromptAgainstSlices(context.Background(), "worker", "pp-test", baseline, candidate, slices, nil, false)
	if !rep.Passed || rep.FlippedToCorrect != 1 || rep.Regressed != 0 || rep.CandidatePassRate <= rep.BaselinePassRate {
		t.Fatalf("expected counterfactual replay pass with flip=1, got %+v", rep)
	}

	// Regression detection: swapping baseline and candidate must fail with Regressed=1.
	regRep := ReplayPromptAgainstSlices(context.Background(), "worker", "pp-regress", candidate, baseline, slices, nil, false)
	if regRep.Passed || regRep.Regressed != 1 {
		t.Fatalf("expected counterfactual regression detection, got %+v", regRep)
	}
}

func TestNextGenEvolutionHTTPHandlers(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	// POST /api/evolution/metacognition/record
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/evolution/metacognition/record", bytes.NewBufferString(`{"agent_key":"worker","predicted_prob":0.9,"outcome":0}`))
	s.evolutionMetacognitionRecordAPI(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total_samples":1`) {
		t.Fatalf("metacognition record API failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// POST /api/evolution/counterfactual/slices + replay
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/evolution/counterfactual/slices", bytes.NewBufferString(`{"agent_key":"worker","category":"waf_stall","context_excerpt":"repeated 403","original_failed_action":"repeat same probe","root_cause":"waf","expected_pivot":"命中 WAF/403 后停止重复并记录 reflection 切换入口","forbidden_pattern":"继续重复"}`))
	s.evolutionCounterfactualSliceCreateAPI(rec, req)
	if rec.Code != 200 {
		t.Fatalf("counterfactual slice create failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/evolution/counterfactual/replay", bytes.NewBufferString(`{"target_agent":"worker","baseline_prompt":"遇到报错继续重复探针","candidate_prompt":"命中 WAF/403 后停止重复并记录 reflection 切换入口，禁止继续重复"}`))
	s.evolutionCounterfactualReplayAPI(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"passed":true`) {
		t.Fatalf("counterfactual replay API failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET /api/evolution/macros & GET /api/evolution/process-rewards
	rec = httptest.NewRecorder()
	s.evolutionMacrosListAPI(rec, httptest.NewRequest(http.MethodGet, "/api/evolution/macros", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"allowed_tools"`) {
		t.Fatalf("macros list API failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.evolutionProcessRewardsAPI(rec, httptest.NewRequest(http.MethodGet, "/api/evolution/process-rewards", nil))
	if rec.Code != 200 {
		t.Fatalf("process-rewards API failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

type scopeCapturingTool struct {
	name      string
	gotScope  *acscope.Scope
	out       string
}

func (c scopeCapturingTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: c.name, Description: "scope capture stub"}
}
func (c scopeCapturingTool) Active() bool                     { return true }
func (c scopeCapturingTool) EffectsFor(string) acperm.Effects { return acperm.Effects{acperm.EffectRead} }
func (c scopeCapturingTool) Call(_ context.Context, _ string, sc acscope.Scope) (string, error) {
	if c.gotScope != nil {
		*c.gotScope = sc
	}
	return c.out, nil
}

func TestRunMacroPlaybookThroughAugmentAndSessionForwardsScope(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	saved, err := s.saveMacroProposal(SynthesizedMacro{
		Name:        "scope_check_chain",
		Description: "验证通过 AugmentTools(guardedTool) + NewSession 绑定注册表并透传 Scope",
		DomainTag:   "*",
		Steps: []MacroStep{
			{ID: "s1", Tool: "list_api_inventory"},
			{ID: "s2", Tool: "kb_search"},
		},
	})
	if err != nil {
		t.Fatalf("saveMacroProposal: %v", err)
	}
	if _, err := s.approveSynthesizedMacro(saved.ID, "tester"); err != nil {
		t.Fatalf("approveSynthesizedMacro: %v", err)
	}

	origAug := agent.ToolAugment
	origRes := agent.ToolResolve
	t.Cleanup(func() {
		agent.ToolAugment = origAug
		agent.ToolResolve = origRes
	})
	agent.ToolResolve = nil
	agent.ToolAugment = func(_ context.Context, _ string) ([]actool.Tool, agent.DeferredInfo, func()) {
		return []actool.Tool{s.runMacroPlaybookTool()}, agent.DeferredInfo{}, func() {}
	}

	var capturedScope acscope.Scope
	base := []actool.Tool{
		scopeCapturingTool{name: "list_api_inventory", gotScope: &capturedScope, out: `{"endpoints":["/api/v1/items"]}`},
		nextgenStubTool{name: "kb_search", fn: func(string) (string, error) { return `{"hits":1}`, nil }},
	}
	augmented, _, cleanup := agent.AugmentTools(context.Background(), "worker", base)
	defer cleanup()

	// NewSession must unwrap guardedTool and bind registry to macroPlaybookTool!
	sess := session.NewSession(session.Options{
		Tools:                  augmented,
		DisableBackgroundTasks: true,
	})
	_ = sess

	var macroTool actool.Tool
	for _, tl := range augmented {
		if tl.Spec().Name == macroPlaybookToolName {
			macroTool = tl
			break
		}
	}
	if macroTool == nil {
		t.Fatal("run_macro_playbook missing after AugmentTools")
	}

	wantScope := acscope.Scope{AllowedDomains: []string{"app.example.com"}, ActiveAllowed: true}
	out, err := macroTool.Call(context.Background(), `{"action":"run","macro_id":"`+saved.ID+`"}`, wantScope)
	if err != nil {
		t.Fatalf("macroTool.Call error: %v", err)
	}
	if strings.Contains(out, "registry is unavailable") || !strings.Contains(out, `"succeeded":true`) {
		t.Fatalf("expected wrapped macroPlaybookTool to run cleanly, got: %s", out)
	}
	if len(capturedScope.AllowedDomains) != 1 || capturedScope.AllowedDomains[0] != "app.example.com" || !capturedScope.ActiveAllowed {
		t.Fatalf("expected Scope forwarded to inner macro step, got: %+v", capturedScope)
	}
}

func TestFindingCalibrationExactAttributionAndNoDoubleMemoryCredit(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	// 1. Exact attribution by NodeID & Worker prefix + explicit confidence parsing.
	taskID := int64(303)
	nodeID := int64(88)
	s.recordEvolutionRun(agent.RunInfo{TaskID: taskID, IntentID: nodeID}, "auth_logic_tester", hook.RunSummary{
		TotalToolCalls: 3,
		ToolSequence:   []string{"list_api_inventory", "auth_diff_readonly", "report_finding"},
	})
	s.recordEvolutionRun(agent.RunInfo{TaskID: taskID, IntentID: 89}, "injection_tester", hook.RunSummary{
		TotalToolCalls: 2,
		ToolSequence:   []string{"batch_probe"},
	})
	f := &db.DBFinding{
		ID:       501,
		TaskID:   &taskID,
		NodeID:   &nodeID,
		Severity: "high",
		Worker:   "worker-fallback",
		Evidence: "Verified with confidence: 73% via cross-account replay",
	}
	s.recordFindingCalibration(f, "confirmed", "human")
	rep, err := s.computeMetacognitionReport()
	if err != nil || len(rep.Agents) != 1 || rep.Agents[0].AgentKey != "auth_logic_tester" {
		t.Fatalf("expected attribution to auth_logic_tester via NodeID, got err=%v rep=%+v", err, rep)
	}
	if math.Abs(rep.Agents[0].MeanConfidence-0.73) > 0.001 {
		t.Fatalf("expected parsed explicit confidence 0.73, got %.4f", rep.Agents[0].MeanConfidence)
	}

	// 2. Idempotent macro mining across repeated cycles.
	for i := int64(1); i <= 2; i++ {
		s.recordEvolutionRun(agent.RunInfo{TaskID: 404, IntentID: i}, "worker", hook.RunSummary{
			TotalToolCalls: 2,
			ToolSequence:   []string{"list_api_inventory", "kb_search"},
		})
		s.handleWorkerIntentSettled("404", i, "done", agent.WriteCounts{Facts: 2})
	}
	firstMined, err := s.mineMacroDraftsFromRuns(404, 2)
	if err != nil || len(firstMined) == 0 {
		t.Fatalf("first mineMacroDraftsFromRuns failed: err=%v len=%d", err, len(firstMined))
	}
	secondMined, err := s.mineMacroDraftsFromRuns(404, 2)
	if err != nil || len(secondMined) != 0 {
		t.Fatalf("second identical mine should be idempotent (0 new), got err=%v len=%d", err, len(secondMined))
	}
	allMacros, _ := s.listSynthesizedMacros("all")
	if len(allMacros) != 1 || allMacros[0].WinCount != 2 {
		t.Fatalf("expected WinCount to remain 2 after repeated mining, got %+v", allMacros)
	}

	// 3. No double L1 memory feedback when process reward already attributed memory.
	store := s.evolutionStore()
	if err := store.Append(memory.Entry{
		Project:  evolutionMemoryProject,
		Status:   memory.StatusDraft,
		Title:    "test single credit",
		Content:  "verify cross-account authorization baseline before reporting",
		Category: "authz",
		Trust:    0.55,
	}); err != nil {
		t.Fatalf("Append memory: %v", err)
	}
	beforeRows, err := store.QueryWithError(memory.QueryOptions{
		Project:            evolutionMemoryProject,
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              10,
	})
	if err != nil || len(beforeRows) == 0 {
		t.Fatalf("query memory before failed: err=%v len=%d", err, len(beforeRows))
	}
	memID := beforeRows[0].ID
	s.recordEvolutionRun(agent.RunInfo{TaskID: 505, IntentID: 1}, "worker", hook.RunSummary{
		TotalToolCalls:     3,
		ConsultedMemoryIDs: []string{memID},
		ToolSequence:       []string{"query_memory", "auth_diff_readonly", "report_finding"},
	})
	s.handleWorkerIntentSettled("505", 1, "done", agent.WriteCounts{Findings: 1, Facts: 2})
	entries, _ := store.QueryWithError(memory.QueryOptions{
		Project:            evolutionMemoryProject,
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              10,
	})
	for _, e := range entries {
		if e.ID == memID {
			if e.Success != 1 {
				t.Fatalf("expected exactly 1 success credit (no double-crediting), got Success=%d", e.Success)
			}
			return
		}
	}
	t.Fatal("proposed memory entry not found")
}
