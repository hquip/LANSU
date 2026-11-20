package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"lansu/agent"
	"lansu/db"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
	"xbai/transcript"
)

type depthFixtureProvider struct {
	prefix        string
	step          int
	mode          string
	t             *testing.T
	sawCheckpoint bool
}

func (p *depthFixtureProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return llm.ChatMessage{}, "", llm.TokenUsage{}, errors.New("stream fixture")
}
func (p *depthFixtureProvider) Stream(ctx context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.step++
		for _, m := range llm.ExpandMessages(request.Messages) {
			if strings.Contains(m.Content, "同一意图的续跑检查点") {
				p.sawCheckpoint = true
			}
		}
		name := ""
		args := map[string]any{}
		saveStep := 4
		if p.mode == "complete_from_checkpoint" {
			saveStep = 2
			if p.step == 1 {
				name = "get_investigation_progress"
			}
		} else {
			if p.step == 1 {
				name = "LocalBusinessProbe"
				args["variant"] = "control"
			}
			if p.step == 2 {
				name = "LocalBusinessProbe"
				args["variant"] = "candidate"
			}
			if p.step == 3 && p.mode != "no_review" {
				name = "get_investigation_progress"
			}
		}
		if p.step == saveStep && p.mode != "no_review" {
			var evidence []db.InvestigationEvidence
			for _, m := range llm.ExpandMessages(request.Messages) {
				if m.Role != llm.RoleTool {
					continue
				}
				var inventory struct {
					Evidence []db.InvestigationEvidence `json:"evidence"`
				}
				if json.Unmarshal([]byte(m.Content), &inventory) == nil && len(inventory.Evidence) > 0 {
					evidence = inventory.Evidence
				}
			}
			if len(evidence) < 2 {
				p.t.Errorf("progress inventory lost real control/probe evidence: %+v", evidence)
				return
			}
			name = "save_investigation_progress"
			args = map[string]any{"status": "complete", "summary": "业务归属与正常对照已完成；漏洞确认仍由独立流程处理", "business_purpose": "用户查询本人私有对象", "normal_behavior": "所有者可读，其他身份被拒绝", "security_boundary": "用户身份到对象归属的服务端检查", "hypotheses": []db.InvestigationHypothesis{{Question: "不同身份是否越过对象归属边界", Expected: "其他身份被拒绝", Observed: "候选路径返回所有者对象", Alternative: "同一对象的正常访问和非公开归属排除公开资源解释", Verdict: "supported", EvidenceIDs: []string{evidence[0].ID}, ControlEvidenceIDs: []string{evidence[1].ID}}}}
			if p.mode == "continue" {
				args["status"] = "continue"
				args["unresolved"] = []string{"需要核对现有结果的消费端边界"}
				args["next_action"] = "先读取已保存结果，核对消费端归属，不重复已发请求"
				args["expected_observation"] = "区分公开资源与私有对象越权"
			}
		}
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "本轮已整理结果"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if name != "" {
			raw, _ := json.Marshal(args)
			events = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("%s-%d", p.prefix, p.step), ToolName: name}, {Type: llm.SEToolInputJSON, Text: string(raw)}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}
func TestInvestigationWorkerCompletionAndCheckpointContinuation(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task := s.m.ResolveTask(fmt.Sprint(*finding.TaskID))
	priorAugment, priorResolve := agent.ToolAugment, agent.ToolResolve
	agent.ToolAugment = nil
	agent.ToolResolve = nil
	t.Cleanup(func() { agent.ToolAugment = priorAugment; agent.ToolResolve = priorResolve })
	engine := NewEngine(s.m)
	calls := 0
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Owned local fixture: the canonical consumer checks ownership, while
		// the alternate consumer deliberately demonstrates the missing check.
		if r.URL.Path == "/control" && r.Header.Get("X-Test-Actor") != "A" {
			w.WriteHeader(403)
			io.WriteString(w, `{"allowed":false,"policy":"private-by-owner","object":"owned-object-1"}`)
			return
		}
		if r.URL.Path != "/control" && r.URL.Path != "/candidate" {
			w.WriteHeader(404)
			return
		}
		io.WriteString(w, `{"id":"owned-object-1","owner":"A","visibility":"private","value":"local-fixture-only"}`)
	}))
	defer fixture.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	probe := actool.Define(actool.Definition{Name: "LocalBusinessProbe", Schema: map[string]any{"type": "object"}, Execute: func(ctx context.Context, input json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
		calls++
		var args struct{ Variant string }
		if json.Unmarshal(input, &args) != nil || (args.Variant != "control" && args.Variant != "candidate") {
			return actool.Errorf("invalid local fixture variant"), nil
		}
		request, err := http.NewRequestWithContext(ctx, "GET", fixture.URL+"/"+args.Variant, nil)
		if err != nil {
			return actool.Result{}, err
		}
		request.Header.Set("X-Test-Actor", "B")
		response, err := client.Do(request)
		if err != nil {
			return actool.Result{}, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return actool.Result{}, err
		}
		result, _ := json.Marshal(map[string]any{"http_status": response.StatusCode, "actor": "B", "body": json.RawMessage(body)})
		return actool.Text(string(result)), nil
	}})
	transcripts := transcript.NewConversationStore(filepath.Join(s.m.dir, "depth-transcripts"))
	newWorker := func(mode string) (*agent.Worker, *depthFixtureProvider) {
		provider := &depthFixtureProvider{mode: mode, t: t}
		provider.prefix = fmt.Sprintf("depth-call-%p", provider)
		return agent.NewWorker(provider, "fixture", s.m.dir, transcripts, 0, 20, probe), provider
	}
	add := func(summary string) int64 {
		id, err := task.Store.AddIntent(map[string]any{"summary": summary}, 5, nil, "test")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	missing := add("local missing completion review")
	worker, _ := newWorker("no_review")
	if !engine.runWorkerStep(t.Context(), task, "work#depth", worker) {
		t.Fatal("intent not claimed")
	}
	node, _ := task.Store.GetNode(missing)
	if node.State != "exhausted" {
		t.Fatal("surface run marked complete", node.State)
	}
	saved := db.InvestigationFromPayload(node.Payload)
	if saved.Progress == nil || saved.Progress.Validated {
		t.Fatal("missing review claimed validation")
	}
	complete := add("local complete business model")
	worker, _ = newWorker("complete")
	engine.runWorkerStep(t.Context(), task, "work#depth", worker)
	node, _ = task.Store.GetNode(complete)
	if node.State != "done" {
		t.Fatal("business-reviewed intent did not complete", node.State, string(node.Payload))
	}
	continuation := add("local evidence-based continuation")
	worker, _ = newWorker("continue")
	before := calls
	engine.runWorkerStep(t.Context(), task, "work#depth", worker)
	node, _ = task.Store.GetNode(continuation)
	saved = db.InvestigationFromPayload(node.Payload)
	if node.State != "open" || saved.Continuations != 1 || saved.Progress.NextAction == "" {
		t.Fatal("checkpoint was not queued on same intent", node.State, saved)
	}
	if calls != before+2 {
		t.Fatal("fixture expected a control and a candidate observation")
	}
	worker, provider := newWorker("complete_from_checkpoint")
	engine.runWorkerStep(t.Context(), task, "work#depth", worker)
	node, _ = task.Store.GetNode(continuation)
	if node.State != "done" || !provider.sawCheckpoint || calls != before+2 {
		t.Fatal("continuation lost checkpoint or repeated prior probes", node.State, provider.sawCheckpoint, calls)
	}
	if agent.WorkerSessionID(task.ExpID, continuation) == agent.WorkerSessionID(task.ExpID, complete) {
		t.Fatal("different intents share transcript identity")
	}
}
func TestInvestigationScopedReceiptsAndContinuationLimits(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	store := s.m.pg.Exploration(task.ExplorationID)
	planner := agent.NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	for _, tool := range planner.PlannerTools() {
		if tool.Spec().Name == "add_intent" {
			input := `{"summary":"structured business verification fixture","business_purpose":"读取本人私有对象","normal_behavior":"A可读其资源，B应拒绝","security_boundary":"身份与资源归属","hypothesis":"另一消费者路径是否缺少归属检查","verification_plan":["正常访问对照","区分公开资源与权限缺失"],"completion_criteria":["核对实际归属与对照","观察消费端实际结果"]}`
			if _, err := tool.Call(t.Context(), input, scope.Scope{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var planned json.RawMessage
	if err := s.m.pg.QueryRow("SELECT payload FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'summary'='structured business verification fixture'", task.ExplorationID).Scan(&planned); err != nil {
		t.Fatal("planner dropped structured business plan", err)
	}
	var plan map[string]any
	json.Unmarshal(planned, &plan)
	if plan["hypothesis"] == nil || len(plan["completion_criteria"].([]any)) != 2 {
		t.Fatal("business plan not persisted")
	}
	if _, err := store.AddIntent(map[string]any{"summary": "forged", "investigation": map[string]any{"run_id": "forged"}}, 5, nil, "test"); err == nil {
		t.Fatal("caller forged native checkpoint")
	}
	id, _ := store.AddNode("intent", map[string]any{"summary": "native checkpoint limit fixture"}, 5, "running", "test", nil)
	state, err := store.BeginInvestigation(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	review := db.InvestigationProgress{Status: "continue", Validated: true, Summary: "local fixture", NextAction: "read existing owned result", ExpectedObservation: "compare expected and actual", Unresolved: []string{"owned local state"}, Evidence: []db.InvestigationEvidence{{ID: "fixture", Tool: "LocalBusinessProbe", Digest: "fixture"}}, Fingerprint: "first"}
	if err = store.SaveInvestigation(t.Context(), id, "foreign-run", review); err == nil {
		t.Fatal("stale or foreign run overwrote checkpoint")
	}
	if err = store.SaveInvestigation(t.Context(), id, state.RunID, review); err != nil {
		t.Fatal(err)
	}
	queued, _, err := store.QueueInvestigationContinuation(t.Context(), id, state.RunID, 2)
	if err != nil || !queued {
		t.Fatal("first progress not resumed", err)
	}
	store.SetIntentState(id, "running")
	state, err = store.BeginInvestigation(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	store.SaveInvestigation(t.Context(), id, state.RunID, review)
	queued, reason, err := store.QueueInvestigationContinuation(t.Context(), id, state.RunID, 2)
	if err != nil || queued || reason != "no_new_evidence" {
		t.Fatal("identical evidence loop", queued, reason, err)
	}
	review.Fingerprint = "second"
	store.SaveInvestigation(t.Context(), id, state.RunID, review)
	queued, _, err = store.QueueInvestigationContinuation(t.Context(), id, state.RunID, 2)
	if err != nil || !queued {
		t.Fatal("second actual progress not resumed", err)
	}
	store.SetIntentState(id, "running")
	state, _ = store.BeginInvestigation(t.Context(), id)
	review.Fingerprint = "third"
	store.SaveInvestigation(t.Context(), id, state.RunID, review)
	queued, reason, err = store.QueueInvestigationContinuation(t.Context(), id, state.RunID, 2)
	if err != nil || queued || reason != "continuation_limit" {
		t.Fatal("continuation cap bypassed", queued, reason, err)
	}
	store.SetIntentState(id, "paused")
	if _, _, err = store.QueueInvestigationContinuation(t.Context(), id, state.RunID, 2); err == nil {
		t.Fatal("paused intent resumed")
	}
}

func TestInvestigationDisabledReviewToolsRemainBlocked(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task := s.m.ResolveTask(fmt.Sprint(*f.TaskID))
	priorAugment, priorResolve := agent.ToolAugment, agent.ToolResolve
	agent.ToolAugment = nil
	agent.ToolResolve = func(_ context.Context, _ string, tools []actool.Tool) []actool.Tool {
		kept := []actool.Tool{}
		for _, tool := range tools {
			if tool.Spec().Name != "save_investigation_progress" {
				kept = append(kept, tool)
			}
		}
		return kept
	}
	t.Cleanup(func() { agent.ToolAugment = priorAugment; agent.ToolResolve = priorResolve })
	id, _ := task.Store.AddIntent(map[string]any{"summary": "review disabled must not probe"}, 5, nil, "fixture")
	provider := &depthFixtureProvider{mode: "no_review", t: t, prefix: "disabled"}
	worker := agent.NewWorker(provider, "fixture", s.m.dir, nil, 0, 10)
	if !NewEngine(s.m).runWorkerStep(t.Context(), task, "work#disabled", worker) {
		t.Fatal("intent not claimed")
	}
	node, _ := task.Store.GetNode(id)
	progress := db.InvestigationFromPayload(node.Payload).Progress
	if node.State != "blocked" || provider.step != 0 || progress == nil || progress.Blocker == "" || progress.Validated {
		t.Fatal("disabled policy silently bypassed completion gate", node.State, provider.step, progress)
	}
}
