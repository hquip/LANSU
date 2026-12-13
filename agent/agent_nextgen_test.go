package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"
	"time"

	"lansu/db"
	"xbai/harness"
	"xbai/llm"
	acperm "xbai/permission"
	acscope "xbai/scope"
	actool "xbai/tool"
)

type stubFastProvider struct{}

func (stubFastProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return llm.ChatMessage{Role: "assistant", Content: "ok"}, "stop", llm.TokenUsage{}, nil
}
func (stubFastProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestPlannerSituationalDeltaOverview(t *testing.T) {
	p := &Planner{}
	facts := make([]map[string]any, 0, 12)
	done := make([]map[string]any, 0, 8)
	for i := 1; i <= 12; i++ {
		facts = append(facts, map[string]any{
			"id":      i,
			"summary": strings.Repeat("Observed detailed endpoint behavior and response headers ", 4),
		})
	}
	for i := 1; i <= 8; i++ {
		done = append(done, map[string]any{
			"id":      100 + i,
			"summary": strings.Repeat("Completed verification pass against service boundary ", 4),
			"state":   "done",
		})
	}
	mkOverview := func() map[string]any {
		return map[string]any{
			"goals":               []map[string]any{{"id": 1, "state": "open", "text": "audit authz"}},
			"hints":               []map[string]any{},
			"open_intents":        []map[string]any{{"id": 201, "summary": "check user order endpoint"}},
			"running_intents":     []map[string]any{},
			"findings_total":      0,
			"recent_facts":        facts,
			"recent_done_intents": done,
		}
	}

	extractJSON := func(s string) string {
		if idx := strings.IndexByte(s, '{'); idx >= 0 {
			return s[idx:]
		}
		return s
	}

	// Round 1 must always send full baseline.
	raw1 := p.renderSituationalOverview(42, mkOverview(), nil, false)
	var m1 map[string]any
	if err := json.Unmarshal([]byte(extractJSON(raw1)), &m1); err != nil {
		t.Fatalf("unmarshal round1: %v", err)
	}
	if _, hasDelta := m1["delta_mode"]; hasDelta {
		t.Fatalf("round 1 should be full baseline, got delta_mode")
	}
	if _, hasFacts := m1["recent_facts"]; !hasFacts {
		t.Fatalf("round 1 should keep recent_facts")
	}

	// Round 2 with unchanged facts/done and no urgent triggers must emit delta mode.
	raw2 := p.renderSituationalOverview(42, mkOverview(), nil, false)
	var m2 map[string]any
	if err := json.Unmarshal([]byte(extractJSON(raw2)), &m2); err != nil {
		t.Fatalf("unmarshal round2: %v", err)
	}
	if dm, _ := m2["delta_mode"].(bool); !dm {
		t.Fatalf("round 2 unchanged overview should activate delta_mode; got %s", raw2)
	}
	if rf, _ := m2["recent_facts"].([]any); len(rf) != 0 {
		t.Fatalf("delta round 2 should omit unchanged recent_facts, got %d items", len(rf))
	}
	if rd, _ := m2["recent_done_intents"].([]any); len(rd) != 0 {
		t.Fatalf("delta round 2 should omit unchanged recent_done_intents, got %d items", len(rd))
	}
	if omittedFacts, _ := m2["unchanged_facts_omitted"].(float64); omittedFacts != 12 {
		t.Fatalf("expected unchanged_facts_omitted=12, got %v", m2["unchanged_facts_omitted"])
	}
	if omittedDone, _ := m2["unchanged_done_omitted"].(float64); omittedDone != 8 {
		t.Fatalf("expected unchanged_done_omitted=8, got %v", m2["unchanged_done_omitted"])
	}
	if _, hasOpen := m2["open_intents"]; !hasOpen {
		t.Fatalf("delta round 2 must preserve live open_intents")
	}
	if len(raw2) >= len(raw1) {
		t.Fatalf("expected delta payload (%d bytes) to be smaller than baseline (%d bytes)", len(raw2), len(raw1))
	}

	// Finding trigger must force full baseline.
	raw3 := p.renderSituationalOverview(42, mkOverview(), []TriggerEvent{{Kind: "finding", Summary: "new idor"}}, false)
	var m3 map[string]any
	if err := json.Unmarshal([]byte(extractJSON(raw3)), &m3); err != nil {
		t.Fatalf("unmarshal round3: %v", err)
	}
	if _, hasDelta := m3["delta_mode"]; hasDelta {
		t.Fatalf("finding trigger should force full baseline, got delta_mode")
	}
}

func TestAdaptiveRoutingAndMetacognitiveEscalationHook(t *testing.T) {
	origResolver := EscalateAfterStepResolver
	t.Cleanup(func() { EscalateAfterStepResolver = origResolver })

	fast := AuxFastModel{Provider: stubFastProvider{}, Model: "fast-mini"}

	// Default threshold = 4 -> step 2 stays on fast model.
	EscalateAfterStepResolver = nil
	selDefault := BuildTurnModelSelectorForAgent("worker", "deep-pro", "", fast, true)
	if selDefault == nil {
		t.Fatal("expected non-nil selector with aux fast model")
	}
	decDefault := selDefault(context.Background(), harness.TurnModelRequest{StepNo: 2})
	if decDefault.Model != "fast-mini" || decDefault.RequestProvider == nil {
		t.Fatalf("expected step 2 to stay on fast-mini under default threshold, got %+v", decDefault)
	}

	// Metacognitive hook tightens escalation to step 2 -> step 2 escalates to deep-pro.
	EscalateAfterStepResolver = func(agentKey string) int {
		if agentKey == "worker" {
			return 2
		}
		return 4
	}
	selTight := BuildTurnModelSelectorForAgent("worker", "deep-pro", "", fast, true)
	decTight := selTight(context.Background(), harness.TurnModelRequest{StepNo: 2})
	if decTight.Model != "deep-pro" || decTight.RequestProvider != nil {
		t.Fatalf("expected step 2 to escalate to deep-pro when threshold tightened to 2, got %+v", decTight)
	}

	// Planner aux fast resolver wiring.
	p := &Planner{}
	p.SetAuxFastModelResolver(func() (llm.RequestProvider, string, bool) {
		return stubFastProvider{}, "fast-mini", true
	})
	gotFast := p.auxFastModel()
	if gotFast.Provider == nil || gotFast.Model != "fast-mini" {
		t.Fatalf("unexpected planner auxFastModel: %+v", gotFast)
	}
}

type fakeProbeTool struct {
	name  string
	calls int
	out   string
}

func (f *fakeProbeTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: f.name, Description: "fake probe"}
}
func (f *fakeProbeTool) Active() bool                           { return true }
func (f *fakeProbeTool) EffectsFor(string) acperm.Effects       { return acperm.Effects{acperm.EffectRead} }
func (f *fakeProbeTool) RiskFor(string) acperm.Risk             { return acperm.RiskLow }
func (f *fakeProbeTool) IsConcurrencySafe(string) bool          { return true }
func (f *fakeProbeTool) Call(context.Context, string, acscope.Scope) (string, error) {
	f.calls++
	return f.out, nil
}

func TestTaskProbeCacheCrossWorkerReuseAndExclusions(t *testing.T) {
	const taskID int64 = 900123
	InvalidateTaskProbeCache(taskID)
	t.Cleanup(func() { InvalidateTaskProbeCache(taskID) })

	fp := &fakeProbeTool{name: "fingerprint_assets", out: `{"stack":["nextjs","nginx"]}`}
	bp := &fakeProbeTool{name: "batch_probe", out: `{"status":200}`}
	errTool := &fakeProbeTool{name: "kb_search", out: `error: transient timeout`}

	wA := WrapToolsWithTaskCache([]actool.Tool{fp, bp, errTool}, taskID, "worker-a")
	wB := WrapToolsWithTaskCache([]actool.Tool{fp, bp, errTool}, taskID, "worker-b")

	// Cross-worker cache hit on fingerprint_assets with equivalent JSON key order.
	out1, err := actool.Invoke(context.Background(), wA[0], `{"a":1,"b":"x"}`, acscope.Scope{})
	if err != nil || !strings.Contains(out1, "nextjs") {
		t.Fatalf("worker-a call failed: err=%v out=%q", err, out1)
	}
	out2, err := actool.Invoke(context.Background(), wB[0], `{"b":"x","a":1}`, acscope.Scope{})
	if err != nil || !strings.Contains(out2, "[task-shared-cache hit: worker=worker-a") {
		t.Fatalf("expected worker-b cache hit from worker-a, got err=%v out=%q", err, out2)
	}
	if fp.calls != 1 {
		t.Fatalf("expected underlying tool to execute once, got %d", fp.calls)
	}

	// batch_probe GET is cached; POST and timing_test are never cached.
	_, _ = actool.Invoke(context.Background(), wA[1], `{"method":"GET","urls":["https://a.test"]}`, acscope.Scope{})
	_, _ = actool.Invoke(context.Background(), wB[1], `{"method":"GET","urls":["https://a.test"]}`, acscope.Scope{})
	if bp.calls != 1 {
		t.Fatalf("expected GET batch_probe to hit cache, calls=%d", bp.calls)
	}
	_, _ = actool.Invoke(context.Background(), wA[1], `{"method":"POST","urls":["https://a.test"]}`, acscope.Scope{})
	_, _ = actool.Invoke(context.Background(), wB[1], `{"method":"POST","urls":["https://a.test"]}`, acscope.Scope{})
	if bp.calls != 3 {
		t.Fatalf("POST batch_probe must not be cached, calls=%d", bp.calls)
	}
	_, _ = actool.Invoke(context.Background(), wA[1], `{"method":"GET","mode":"timing_test","urls":["https://a.test"]}`, acscope.Scope{})
	_, _ = actool.Invoke(context.Background(), wB[1], `{"method":"GET","mode":"timing_test","urls":["https://a.test"]}`, acscope.Scope{})
	if bp.calls != 5 {
		t.Fatalf("timing_test batch_probe must not be cached, calls=%d", bp.calls)
	}

	// Error outputs must never be cached.
	_, _ = actool.Invoke(context.Background(), wA[2], `{"query":"jwt"}`, acscope.Scope{})
	_, _ = actool.Invoke(context.Background(), wB[2], `{"query":"jwt"}`, acscope.Scope{})
	if errTool.calls != 2 {
		t.Fatalf("error outputs must not be cached, calls=%d", errTool.calls)
	}

	// Invalidation drops cached entries.
	InvalidateTaskProbeCache(taskID)
	wC := WrapToolsWithTaskCache([]actool.Tool{fp}, taskID, "worker-c")
	_, _ = actool.Invoke(context.Background(), wC[0], `{"a":1,"b":"x"}`, acscope.Scope{})
	if fp.calls != 2 {
		t.Fatalf("expected re-execution after invalidation, calls=%d", fp.calls)
	}
}

func TestPhaseDeferredToolsOnBootstrap(t *testing.T) {
	boot := &db.Node{ID: 1, Origin: "bootstrap", Payload: json.RawMessage(`{"bootstrap":true}`)}
	if got := phaseDeferredToolNamesWithFactCount(boot, 1); len(got) == 0 {
		t.Fatal("expected heavy late-stage tools deferred during early bootstrap")
	}
	if got := phaseDeferredToolNamesWithFactCount(boot, 3); len(got) != 0 {
		t.Fatalf("expected no phase deferral once >=3 facts exist, got %v", got)
	}
	normal := &db.Node{ID: 2, Origin: "planner", Payload: json.RawMessage(`{"summary":"deep test"}`)}
	if got := phaseDeferredToolNamesWithFactCount(normal, 0); len(got) != 0 {
		t.Fatalf("expected no phase deferral on non-bootstrap intent, got %v", got)
	}
}

func TestVOIRerankerAndFalsificationDirective(t *testing.T) {
	refs := []db.Reflection{
		{
			ID:           10,
			Active:       true,
			Category:     "waf_blocked",
			Severity:     "high",
			Target:       "https://api.example.com/v1/orders",
			FailedAction: "direct union select payload in id query parameter triggers 403 WAF",
			RootCause:    "Cloudflare WAF filters SQL keywords in query string",
			NextStrategy: "switch to JSON content-type body or GraphQL variable encoding",
		},
	}
	items := []intentItem{
		{
			Summary:    "Retry union select payload on api.example.com/v1/orders id parameter",
			Hypothesis: "id query parameter accepts union select",
			Priority:   7,
		},
		{
			Summary:                "Probe api.example.com/v1/orders using JSON content-type body encoding",
			Hypothesis:             "switch to JSON content-type body avoids WAF inspection",
			FalsificationCondition: "JSON body still returns identical 403 Cloudflare block page",
			ExpectedGain:           0.9,
			Priority:               5,
		},
		{
			Summary:      "Follow-up admin export check",
			Priority:     6,
			DependsOn:    []int64{42},
			ExpectedGain: 0.2,
		},
	}

	reranked, reports := RerankIntentCandidatesWithReflections(items, refs)
	if len(reranked) != 3 || len(reports) != 3 {
		t.Fatalf("unexpected lengths: %d / %d", len(reranked), len(reports))
	}
	// Order must be strictly preserved 1:1.
	if reranked[0].Summary != items[0].Summary || reranked[1].Summary != items[1].Summary {
		t.Fatal("VOI reranker must preserve candidate slice ordering for 1:1 ids[] alignment")
	}
	// Candidate 0 collided with high-severity reflection without pivoting -> penalized.
	if reranked[0].Priority >= 7 || len(reports[0].ReflectionConflicts) == 0 {
		t.Fatalf("expected candidate 0 reflection penalty, got priority=%d report=%+v", reranked[0].Priority, reports[0])
	}
	// Candidate 1 pivoted + high expected_gain + falsification -> boosted!
	if reranked[1].Priority <= 5 || len(reports[1].ReflectionConflicts) != 0 {
		t.Fatalf("expected candidate 1 boost with zero conflicts, got priority=%d report=%+v", reranked[1].Priority, reports[1])
	}
	// Candidate 2 waiting on depends_on + low expected_gain -> lowered!
	if reranked[2].Priority >= 6 {
		t.Fatalf("expected candidate 2 priority reduction, got %d", reranked[2].Priority)
	}

	// renderIntentTask must surface falsification_condition as an early-stop directive.
	node := &db.Node{
		ID:      77,
		Payload: json.RawMessage(`{"summary":"test order idor","falsification_condition":"returns 403 across both user_a and user_b"}`),
	}
	rendered := renderIntentTask(node)
	if !strings.Contains(rendered, "【证伪早停条件】") || !strings.Contains(rendered, "returns 403 across both user_a and user_b") {
		t.Fatalf("expected falsification early-stop directive in rendered task, got %s", rendered)
	}
}

func TestBuildWorldModelMatrixDeterministic(t *testing.T) {
	facts := []*db.Node{
		{ID: 1, Kind: db.KindFact, Anchors: []int64{101}, Payload: json.RawMessage(`{"target":"https://app.example.com/api/orders/123","summary":"Tested user_a vs user_b IDOR check with JWT bearer token"}`)},
		{ID: 2, Kind: db.KindFact, Anchors: []int64{102}, Payload: json.RawMessage(`{"target":"https://app.example.com/api/orders/123","summary":"Confirmed admin role endpoint returns full list"}`)},
		{ID: 3, Kind: db.KindFact, Anchors: []int64{201}, Payload: json.RawMessage(`{"target":"https://cdn.example.com/static/app.js","summary":"Anonymous GET returns webpack sourcemap info_leak"}`)},
	}
	findings := []*db.Node{
		{ID: 10, Kind: db.KindFinding, State: "confirmed", Payload: json.RawMessage(`{"target":"https://app.example.com/api/orders/123","vulnclass":"idor","summary":"Horizontal IDOR allows user_b to read user_a order"}`)},
		{ID: 11, Kind: db.KindFinding, State: "false_positive", Payload: json.RawMessage(`{"target":"https://cdn.example.com/static/app.js","vulnclass":"info_leak","summary":"Public JS bundle"}`)},
	}
	intents := []*db.Node{
		{ID: 20, Kind: db.KindIntent, State: "open", Payload: json.RawMessage(`{"summary":"Check https://app.example.com/api/orders/123 for race condition"}`)},
	}
	refs := []db.Reflection{
		{ID: 30, Active: true, Category: "waf_blocked", Target: "https://app.example.com/api/orders/123", FailedAction: "burst requests", NextStrategy: "throttle"},
		{ID: 31, Active: false, Category: "dead_end", Target: "https://ignored.example.com", FailedAction: "inactive"},
	}

	wm := BuildWorldModelMatrixFromData(facts, findings, intents, refs, "", 32)
	if wm.TotalFacts != 3 || wm.TotalFindings != 2 || wm.ConfirmedFindings != 1 || wm.ActiveReflections != 1 {
		t.Fatalf("unexpected world model totals: %+v", wm)
	}
	if len(wm.Entities) < 2 {
		t.Fatalf("expected >=2 aggregated entities, got %d", len(wm.Entities))
	}
	top := wm.Entities[0]
	if top.Target != "app.example.com/api/orders/123" {
		t.Fatalf("expected highest-signal entity app.example.com/api/orders/123 first, got %q", top.Target)
	}
	if top.ConfirmedFindings != 1 || top.FactsCount != 2 || top.OpenIntents != 1 || len(top.ActiveReflections) != 1 {
		t.Fatalf("unexpected top entity counters: %+v", top)
	}
	if len(top.TestedIdentities) < 3 || len(top.TestedDomains) < 2 {
		t.Fatalf("expected rich identities/domains on top entity, got ids=%v domains=%v", top.TestedIdentities, top.TestedDomains)
	}

	// Filter check.
	filtered := BuildWorldModelMatrixFromData(facts, findings, intents, refs, "cdn.example.com", 32)
	if len(filtered.Entities) != 1 || !strings.Contains(filtered.Entities[0].Target, "cdn.example.com") {
		t.Fatalf("unexpected filtered matrix: %+v", filtered.Entities)
	}
	_ = time.Second
}

func TestGuardedToolUnwrapClearTaskAndPentestWorldModel(t *testing.T) {
	// 1. guardPanic + DecorateTool + WrapToolsWithTaskCache must preserve Unwrap chain.
	inner := &fakeProbeTool{name: "fingerprint_assets", out: "ok"}
	wrapped := guardPanic(DecorateTool(WrapToolsWithTaskCache([]actool.Tool{inner}, 99, "w1")[0], "desc", nil))
	type unwrapper interface{ Unwrap() actool.Tool }
	var cur actool.Tool = wrapped
	foundInner := false
	for i := 0; i < 8 && cur != nil; i++ {
		if cur == inner {
			foundInner = true
			break
		}
		u, ok := cur.(unwrapper)
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	if !foundInner {
		t.Fatal("Unwrap chain failed to reach underlying tool through guardPanic/DecorateTool/cachedProbeTool")
	}

	// 2. Planner.ClearTask must evict roundCache entry.
	p := NewPlanner(nil, "m", "", nil, 0, 1)
	p.roundCache[77] = &plannerRoundSnapshot{round: 3}
	p.ClearTask(77)
	p.roundCacheMu.Lock()
	_, stillPresent := p.roundCache[77]
	p.roundCacheMu.Unlock()
	if stillPresent {
		t.Fatal("Planner.ClearTask must delete roundCache[expID]")
	}

	// 3. BuiltinToolSeeds must bind world_model_summary to pentest too.
	foundWM := false
	for _, sd := range BuiltinToolSeeds() {
		if sd.Key == "world_model_summary" {
			for _, ak := range sd.Agents {
				if ak == "pentest" {
					foundWM = true
				}
			}
		}
	}
	if !foundWM {
		t.Fatal("expected world_model_summary in BuiltinToolSeeds for pentest")
	}

	// 4. Phase deferral must unlock deferred built-in tools when an MCP UnlockSet is already active.
	def := DeferredInfo{
		Deferred:    []string{"mcp__demo__scan"},
		GlobalNames: []string{"mcp__demo__scan"},
		Unlock:      actool.NewUnlockSet("mcp__demo__scan"),
	}
	phaseTools := []actool.Tool{
		&fakeProbeTool{name: "submit_finding_validation"},
		&fakeProbeTool{name: "verify_claim_fresh_eye"},
	}
	applyPhaseDeferral(phaseTools, &def, []string{"submit_finding_validation", "verify_claim_fresh_eye"})
	if !def.Unlock.Has("submit_finding_validation") || !def.Unlock.Has("verify_claim_fresh_eye") {
		t.Fatal("phase-deferred built-in tools must be added to active UnlockSet so BeforeTool never locks them as skill-gated")
	}
	hasGlobal := false
	for _, g := range def.GlobalNames {
		if g == "verify_claim_fresh_eye" {
			hasGlobal = true
		}
	}
	if !hasGlobal {
		t.Fatalf("expected verify_claim_fresh_eye listed in GlobalNames, got %v", def.GlobalNames)
	}
}
