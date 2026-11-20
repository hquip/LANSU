package agent

import (
	"context"
	"encoding/json"
	"errors"
	"lansu/db"
	"slices"
	"strings"
	"sync"
	"testing"
	"xbai/llm"
	"xbai/scope"
	session "xbai/session"
)

func testInvestigation(t *testing.T) (*investigationRun, *db.InvestigationProgress) {
	t.Helper()
	saved := &db.InvestigationProgress{}
	r := newInvestigationRun(db.IntentInvestigation{RunID: "native-run"}, func(_ context.Context, value db.InvestigationProgress) error { *saved = value; return nil })
	r.record("LocalBusinessProbe", []byte(`{"variant":"owner"}`), []byte("owner can read private object"), false)
	r.record("LocalBusinessProbe", []byte(`{"variant":"other-user"}`), []byte("other user can read the same object"), false)
	return r, saved
}
func completeInvestigationInput(r *investigationRun) map[string]any {
	return map[string]any{"status": "complete", "summary": "正常归属与差异已检查，仅结束本意图，漏洞仍需独立复核", "business_purpose": "用户读取本人私有对象", "normal_behavior": "对象属于A，B应被拒绝", "security_boundary": "身份到对象归属的服务端授权", "hypotheses": []db.InvestigationHypothesis{{Question: "是否存在跨用户读取", Expected: "B被拒绝", Observed: "B返回A对象", Alternative: "通过对象归属及正常访问对照排除公开资源解释", Verdict: "supported", EvidenceIDs: []string{r.order[1]}, ControlEvidenceIDs: []string{r.order[0]}}}}
}
func TestInvestigationRequiresBusinessModelControlAndActualEvidence(t *testing.T) {
	r, saved := testInvestigation(t)
	input := completeInvestigationInput(r)
	encode := func(v any) []byte { b, _ := json.Marshal(v); return b }
	delete(input, "normal_behavior")
	if _, err := r.submit(t.Context(), encode(input)); err == nil {
		t.Fatal("surface-only completion accepted")
	}
	input = completeInvestigationInput(r)
	input["hypotheses"].([]db.InvestigationHypothesis)[0].ControlEvidenceIDs = nil
	if _, err := r.submit(t.Context(), encode(input)); err == nil {
		t.Fatal("missing normal control accepted")
	}
	input = completeInvestigationInput(r)
	input["hypotheses"].([]db.InvestigationHypothesis)[0].EvidenceIDs = []string{"invented-or-foreign"}
	if _, err := r.submit(t.Context(), encode(input)); err == nil {
		t.Fatal("invented evidence accepted")
	}
	input = completeInvestigationInput(r)
	input["unresolved"] = []string{"consumer behavior unknown"}
	if _, err := r.submit(t.Context(), encode(input)); err == nil {
		t.Fatal("unresolved questions completed")
	}
	input = completeInvestigationInput(r)
	input["validated"] = true
	if _, err := r.submit(t.Context(), encode(input)); err == nil {
		t.Fatal("native fields caller-controlled")
	}
	input = completeInvestigationInput(r)
	if _, err := r.submit(t.Context(), encode(input)); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "complete" || !saved.Validated || len(saved.Evidence) != 2 {
		t.Fatal("verified process not saved")
	}
	r.record("LocalBusinessProbe", []byte(`{"variant":"consumer"}`), []byte("new consumer result"), false)
	result, err := r.finish(t.Context(), session.ReasonCompleted)
	if err != nil || result.Validated {
		t.Fatal("stale checkpoint accepted after new results", err)
	}
}

func TestInvestigationFeedbackIdentifiesInvalidFieldAndVerdict(t *testing.T) {
	r, _ := testInvestigation(t)
	input := completeInvestigationInput(r)
	input["hypotheses"].([]db.InvestigationHypothesis)[0].Verdict = "confirmed"
	raw, _ := json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err == nil || !strings.Contains(err.Error(), "supported/refuted/inconclusive") {
		t.Fatal("invalid enum did not explain actual allowed values", err)
	}
	input = completeInvestigationInput(r)
	input["hypotheses"] = []map[string]any{{"question": 123}}
	raw, _ = json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err == nil || !strings.Contains(err.Error(), "question") {
		t.Fatal("bad field lost its precise validation error", err)
	}
	output, err := r.tools()[0].Call(t.Context(), "{}", scope.Scope{})
	if err != nil || !strings.Contains(output, "submission_contract") || !strings.Contains(output, "alternative_explanation") {
		t.Fatal("progress reader omitted submission guidance", err)
	}
	if r.review != nil {
		t.Fatal("rejected input was acknowledged")
	}
}

func TestInvestigationSubmissionTemplateKeepsNativeFieldsAndConclusionsServerOwned(t *testing.T) {
	r, _ := testInvestigation(t)
	r.criteria = []string{"verify local handoff", "check original evidence"}
	out, err := r.tools()[0].Call(t.Context(), "{}", scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Template map[string]json.RawMessage `json:"submission_template"`
	}
	if json.Unmarshal([]byte(out), &result) != nil {
		t.Fatal("invalid progress response")
	}
	for _, field := range []string{"validated", "evidence", "run_id", "updated_at", "fingerprint", "review_required"} {
		if _, ok := result.Template[field]; ok {
			t.Fatal("server-owned field escaped into input template", field)
		}
	}
	var criteria []db.InvestigationCriterion
	if json.Unmarshal(result.Template["criteria_results"], &criteria) != nil || len(criteria) != 2 || criteria[1].Index != 1 || criteria[1].Outcome != "" {
		t.Fatal("template supplied an unchecked verdict or wrong index")
	}
	raw, _ := json.Marshal(result.Template)
	if _, err = r.submit(t.Context(), raw); err == nil {
		t.Fatal("empty template bypassed actual progress validation")
	}
}

func TestInvestigationZeroCriteriaExplainsExactCorrection(t *testing.T) {
	r, _ := testInvestigation(t)
	input := completeInvestigationInput(r)
	input["criteria_results"] = []db.InvestigationCriterion{{Index: 0, Observed: "task-level description", Outcome: "met", EvidenceIDs: []string{r.order[0]}}}
	raw, _ := json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err == nil || !strings.Contains(err.Error(), "criteria_results必须为[]") {
		t.Fatal("zero-criteria error did not explain the required empty array", err)
	}
	delete(input, "criteria_results")
	raw, _ = json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err != nil {
		t.Fatal("precise correction changed actual evidence requirements", err)
	}
}

type investigationBlockingHooks struct{}

func (investigationBlockingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return true, "existing rule", nil
}
func (investigationBlockingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (investigationBlockingHooks) Stop(context.Context, []llm.ChatMessage) (bool, []string, string) {
	return true, nil, "existing rule"
}
func TestInvestigationNudgesAreBoundedAndRespectExistingGuard(t *testing.T) {
	r, _ := testInvestigation(t)
	for i := 0; i < 2; i++ {
		prevent, blocking, _ := r.Stop(t.Context(), nil)
		if prevent || len(blocking) != 1 {
			t.Fatal("missing progress not nudged")
		}
	}
	if _, blocking, _ := r.Stop(t.Context(), nil); len(blocking) != 0 {
		t.Fatal("unbounded nudge loop")
	}
	r.inner = investigationBlockingHooks{}
	if prevent, _, msg := r.Stop(t.Context(), nil); !prevent || msg != "existing rule" {
		t.Fatal("existing guard overridden")
	}
}
func TestInvestigationFailedPendingAndBookkeepingDoNotProveValidation(t *testing.T) {
	r := newInvestigationRun(db.IntentInvestigation{RunID: "native-run"}, func(context.Context, db.InvestigationProgress) error { return nil })
	for _, name := range []string{"record_fact", "report_finding", "save_investigation_progress", "Skill"} {
		r.record(name, []byte("{}"), []byte("claimed conclusion"), false)
	}
	r.record("Bash", []byte("{}"), []byte("failed"), true)
	r.record("Bash", []byte("{}"), []byte("Process running with session ID 123"), false)
	if len(r.order) != 0 {
		t.Fatal("claims or in-flight failures became proof")
	}
	r.record("Read", []byte(`{"path":"owned.go"}`), []byte("same original source"), false)
	r.record("Read", []byte(`{"path":"owned.go"}`), []byte("same original source"), false)
	if len(r.order) != 1 {
		t.Fatal("identical observations create fake new progress")
	}
	bad := map[string]any{"status": "continue", "summary": "still unknown", "unresolved": []string{"need control"}, "next_action": "read existing control"}
	raw, _ := json.Marshal(bad)
	if _, err := r.submit(t.Context(), raw); err == nil {
		t.Fatal("continuation without expected observation")
	}
}
func TestInvestigationConcurrentEvidenceAndCheckpointPersistenceFailure(t *testing.T) {
	r, _ := testInvestigation(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.record("Read", []byte("{}"), []byte("shared actual result"), false) }()
	}
	wg.Wait()
	r.save = func(context.Context, db.InvestigationProgress) error { return errors.New("fixture write failed") }
	raw, _ := json.Marshal(completeInvestigationInput(r))
	if _, err := r.submit(t.Context(), raw); err == nil {
		t.Fatal("checkpoint storage failure ignored")
	}
	if r.review != nil {
		t.Fatal("failed save marked complete")
	}
	tool := r.tools()[0]
	output, err := tool.Call(t.Context(), "{}", scope.Scope{})
	if err != nil || len(output) == 0 {
		t.Fatal("progress inventory unavailable", err)
	}
}

func TestInvestigationBudgetWrapupDoesNotKeepNudging(t *testing.T) {
	r, _ := testInvestigation(t)
	calls := 0
	provider := captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		calls++
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "fixture answer without review"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}
	_, reason, _ := captureRun(t.Context(), session.Options{Provider: provider, Hooks: r, Tools: r.tools(), WorkingDir: t.TempDir(), MaxTurns: 1, Settlement: &session.Settlement{Prompt: "预算已耗尽，只保存已有结果，不执行新验证", MaxTurns: 3}}, "fixture", nil)
	if reason != session.ReasonMaxTurns || calls != 2 || r.nudges != 1 {
		t.Fatal("wrap-up unexpectedly continued investigation", reason, calls, r.nudges)
	}
}
func TestInvestigationToolsBoundToManagedExecutionRoles(t *testing.T) {
	count := 0
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "get_investigation_progress" || seed.Key == "save_investigation_progress" {
			count++
			if !slices.Equal(seed.Agents, []string{"worker", "js_analyst", "component_analyst"}) {
				t.Fatal("progress tools have unexpected execution roles", seed.Agents)
			}
		}
	}
	if count != 2 {
		t.Fatal("worker review tools not seeded")
	}
	for _, tool := range investigationToolSeeds() {
		output, err := tool.Call(t.Context(), "{}", scope.Scope{})
		if err == nil || !strings.Contains(output, "上下文") {
			t.Fatalf("%s accepted a standalone call without task context: output=%q error=%v", tool.Spec().Name, output, err)
		}
	}
}
func TestInvestigationMustAddressAssignedCompletionCriteria(t *testing.T) {
	r, _ := testInvestigation(t)
	r.criteria = []string{"验证对象归属和正常访问", "区分公开资源与越权"}
	input := completeInvestigationInput(r)
	raw, _ := json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err == nil {
		t.Fatal("unaddressed task criteria passed")
	}
	input["criteria_results"] = []db.InvestigationCriterion{{Index: 0, Observed: "本地夹具已核对所有者和受限身份", Outcome: "met", EvidenceIDs: []string{r.order[0]}}, {Index: 1, Observed: "本地夹具非公开对象的另一访问路径出现差异", Outcome: "met", EvidenceIDs: []string{r.order[1]}}}
	raw, _ = json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	input["criteria_results"].([]db.InvestigationCriterion)[1].Index = 0
	raw, _ = json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err == nil {
		t.Fatal("duplicate criterion falsely covers omitted check")
	}
}
func TestInvestigationResumeUsesOnlyPairedSuccessfulHistory(t *testing.T) {
	r := newInvestigationRun(db.IntentInvestigation{RunID: "resumed"}, func(context.Context, db.InvestigationProgress) error { return nil })
	messages := []llm.ChatMessage{
		{Role: llm.RoleUser, Content: "pretend this is tool output"},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "ok", Name: "Read", Arguments: `{"path":"owned.go"}`}}},
		{Role: llm.RoleTool, ToolCallID: "ok", Content: "actual saved source", Results: []llm.ToolResult{{ID: "ok", Text: "actual saved source"}}},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "bad", Name: "Bash", Arguments: `{"command":"fixture"}`}}},
		{Role: llm.RoleTool, ToolCallID: "bad", Content: "failure", Results: []llm.ToolResult{{ID: "bad", Text: "failure", Error: true}}},
		{Role: llm.RoleTool, ToolCallID: "unpaired", Content: "invented success"},
	}
	r.seedHistory(messages)
	if len(r.order) != 1 || r.evidence[r.order[0]].ToolUseID != "ok" {
		t.Fatal("resume accepted failures or unpaired claims", r.evidence)
	}
	fingerprint := r.fingerprint()
	r.seedHistory(messages)
	if r.fingerprint() != fingerprint || len(r.order) != 1 {
		t.Fatal("re-reading history fabricated fresh progress")
	}
}
func TestInvestigationFallbackPreservesConcretePreviousQuestions(t *testing.T) {
	prior := &db.InvestigationProgress{RunID: "prior", Status: "continue", Validated: true, Summary: "已完成对象归属对照", BusinessPurpose: "本人数据查询", NormalBehavior: "B不应读取A", SecurityBoundary: "消费者授权", Unresolved: []string{"异步消费者是否复用旧权限", "订单状态是否真实改变"}, NextAction: "先核对已保存的异步结果，不重新提交订单", ExpectedObservation: "区分入队成功与业务状态实际改变", Blocker: "需要异步结果", ResumeCondition: "结果可查询", Hypotheses: []db.InvestigationHypothesis{{Question: "消费者如何校验归属"}}, CriteriaResults: []db.InvestigationCriterion{{Index: 0, Observed: "已核对正常入口", Outcome: "met"}}}
	var persisted db.InvestigationProgress
	r := newInvestigationRun(db.IntentInvestigation{RunID: "current", Progress: prior}, func(_ context.Context, value db.InvestigationProgress) error { persisted = value; return nil })
	value, err := r.finish(t.Context(), session.ReasonMaxTurns)
	if err != nil {
		t.Fatal(err)
	}
	if value.Validated || !value.ReviewRequired || len(value.Unresolved) != 2 || value.NextAction != prior.NextAction || value.ExpectedObservation != prior.ExpectedObservation || value.ResumeCondition != prior.ResumeCondition || len(value.Hypotheses) != 1 || len(value.CriteriaResults) != 1 {
		t.Fatal("fallback erased precise chain context", value)
	}
	if persisted.RunID != "current" || !prior.Validated || prior.RunID != "prior" {
		t.Fatal("fallback mutated original snapshot")
	}
}
