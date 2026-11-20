package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lansu/db"
	"xbai/scope"
)

func TestPublishMaterialAnalysisValidatesJSBeforeSavingAndPreservesCoverage(t *testing.T) {
	s, job, m, executorCtx, childCtx, _ := jsAnalysisJobFixture(t, false)
	if err := s.m.pg.StartAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	call := func(input any) (string, error) {
		body, _ := json.Marshal(input)
		return s.publishMaterialAnalysisTool().Call(childCtx, string(body), scope.Scope{})
	}
	valid := validJSFixtureDelivery(m)
	markdown := "# Saved local analysis\nActual fixture analyzed; no security claim is made."
	if _, err := s.publishMaterialAnalysisTool().Call(executorCtx, `{"analysis":{},"markdown":"not a child"}`, scope.Scope{}); err == nil {
		t.Fatal("executor gained child workspace write authority")
	}
	invalid := valid
	invalid.Sources[0].SHA256 = "invented"
	if _, err := call(map[string]any{"analysis": invalid, "markdown": markdown}); err == nil {
		t.Fatal("invalid source digest accepted")
	}
	path := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID), "js-analysis.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed validation wrote an output")
	}
	valid = validJSFixtureDelivery(m)
	output, err := call(map[string]any{"analysis": valid, "markdown": markdown})
	if err != nil || !strings.Contains(output, `"saved":true`) {
		t.Fatal("publication failed", err)
	}
	if err = s.validateJSAnalysisDelivery(childCtx, job, true); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), `"full_text_read": false`) {
		t.Fatal("publication falsely acknowledged unread source", err)
	}
	if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", "saved fixture", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = call(map[string]any{"analysis": valid, "markdown": markdown}); err == nil {
		t.Fatal("completed child output remained writable")
	}
}

func TestPublishComponentAnalysisWritesOwnedPairAndRejectsIncompleteFeatures(t *testing.T) {
	s, _, _, _, _, ctx, item := executorAnalysisFixture(t)
	out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": "Analyze local function", "record_ids": []int64{item.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var job db.AgentDelegation
	if json.Unmarshal([]byte(out), &job) != nil {
		t.Fatal("invalid job")
	}
	if err = s.m.pg.StartAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	child, _ := s.m.pg.GetConversation(job.ChildConversationID)
	childCtx := s.prepareDelegationContext(s.ctx, child)
	call := func(input string) (string, error) {
		return s.publishMaterialAnalysisTool().Call(childCtx, input, scope.Scope{})
	}
	input := `{"analysis":{"summary":"Local calculation only","features":[{"purpose":"Multiply quantity by price","entrypoints":[],"components":[],"data_flow":["input -> Number -> multiply"],"risks":[],"validation_tasks":[],"unknowns":["Backend not supplied"]}]},"markdown":"# Local calculation analysis\nOnly saved material was analyzed. Backend and security remain unknown."}`
	if _, err = call(strings.Replace(input, `"risks":[]`, `"risks":null`, 1)); err == nil {
		t.Fatal("null collection accepted")
	}
	if _, err = call(strings.TrimSuffix(input, "}") + `,"task_id":"foreign"}`); err == nil {
		t.Fatal("caller task override accepted")
	}
	output, err := call(input)
	if err != nil || !strings.Contains(output, `"saved":true`) {
		t.Fatal("component publication failed", err)
	}
	for _, name := range job.OutputFiles {
		body, err := os.ReadFile(filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID), name))
		if err != nil || len(body) == 0 {
			t.Fatalf("actual file %s missing", name)
		}
	}
	stored, _ := s.m.pg.AgentDelegation(job.ID)
	if stored.State != "running" || stored.Delivered || stored.ExecutorCollected {
		t.Fatal("saving falsely completed or collected the analysis")
	}
	if _, err = call(fmt.Sprintf(`{"analysis":{},"markdown":%q}`, strings.Repeat("x", 2<<20))); err == nil {
		t.Fatal("oversized publication accepted")
	}
}

func TestExecutorAnalysisInlineJSONBoundAndExactReadPath(t *testing.T) {
	s, c, _, _, _, ctx, item := executorAnalysisFixture(t)
	out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": "Analyze local material", "record_ids": []int64{item.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var job db.AgentDelegation
	_ = json.Unmarshal([]byte(out), &job)
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(c.ID), "delegations", fmt.Sprint(job.ID))
	if err = os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range job.OutputFiles {
		if err = os.WriteFile(filepath.Join(parent, name), []byte(`{"summary":"实际保存的完整正文"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", strings.Repeat("长摘要", 2001), "", nil); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		out, e := executorTool(t, s, "get_task_analysis_result", ctx, map[string]any{"delegation_id": job.ID})
		if e != nil {
			t.Fatal(e)
		}
		var v map[string]any
		if json.Unmarshal([]byte(out), &v) != nil {
			t.Fatal("invalid result")
		}
		return v
	}
	result := read()
	if result["result_preview_truncated"] != true || len([]rune(result["result"].(string))) != 2000 {
		t.Fatal("chat summary was not bounded")
	}
	file := result["artifacts"].([]any)[0].(map[string]any)
	if file["content_complete"] != true || file["content"].(map[string]any)["summary"] != "实际保存的完整正文" || file["path_base"] != "current_intent_working_directory" {
		t.Fatal("complete work package or relative path missing")
	}
	if err = os.WriteFile(filepath.Join(parent, job.OutputFiles[0]), []byte(`{"summary":"`+strings.Repeat("x", 16384)+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	result = read()
	file = result["artifacts"].([]any)[0].(map[string]any)
	if _, exists := file["content"]; exists {
		t.Fatal("large JSON was inlined without a bound")
	}
	if file["path"] == "" || file["size"].(float64) <= 16384 {
		t.Fatal("large output lost its actual file reader")
	}
}
