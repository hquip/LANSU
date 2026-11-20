package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"lansu/research"
	"xbai/llm"
	actool "xbai/tool"
)

func awaitWorkflowStep(t *testing.T, s *Server, id int64) *db.TaskStep {
	t.Helper()
	until := time.Now().Add(12 * time.Second)
	for time.Now().Before(until) {
		step, err := s.m.pg.TaskStep(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if step.State != "queued" && step.State != "running" {
			return step
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("workflow step did not finish")
	return nil
}

// Actual local HTTP, normal agent/tool loops and actual DOCX export. The model
// is scripted here so backend ownership/commit/collection invariants are tested
// independently of external model reliability.
func TestTaskWorkflowFullBusinessContractWithLocalHTTPAndRealExport(t *testing.T) {
	s, c, row, task, root, record := workflowFixture(t)
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.SetAgentExecutor("retester", "native")
	_ = s.m.pg.SetAgentExecutor("reporter", "native")
	_ = s.m.pg.SetAgentExecutor("asset_mapper", "native")
	_ = s.m.pg.SetAgentDelegatable("asset_mapper", true)
	assetID, err := s.m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "owned-workflow.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.Assets().AttachAssetsToTask(row.TaskID, []int64{assetID}, "Local fixture inventory"); err != nil {
		t.Fatal(err)
	}
	var fixed atomic.Bool
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proof" && !fixed.Load() {
			fmt.Fprint(w, "OWNED_FIXTURE_BOUNDARY_PROOF")
		} else {
			fmt.Fprint(w, "OWNED_FIXTURE_NORMAL_CONTROL")
		}
	}))
	defer local.Close()
	workspace := filepath.Join(s.m.dir, "tasks", task.ID)
	_ = os.MkdirAll(workspace, 0700)
	var pngData bytes.Buffer
	_ = png.Encode(&pngData, image.NewRGBA(image.Rect(0, 0, 8, 4)))
	_ = os.WriteFile(filepath.Join(workspace, "fixture.png"), pngData.Bytes(), 0600)
	var report strings.Builder
	for _, section := range research.ReportSections {
		report.WriteString("## " + section + "\n仅本地接口测试，不代表真实业务漏洞。\n")
		if strings.Contains(section, "POC") {
			report.WriteString("### 步骤 1：本地测试\n本轮请求正常对照和受控证明，见真实执行记录。\n![测试图像占位，非真实页面截图](fixture.png)\n")
		}
	}
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride
	defer func() { agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = oldAugment, oldResolve, oldPrompt }()
	var mu sync.Mutex
	turns := map[int64]int{}
	refs := map[int64][]db.ValidationRef{}
	collector := actool.Define(actool.Definition{Name: "collect_owned_fixture_evidence", Description: "Only request the two fixed local fixture URLs", Schema: objSchema(map[string]any{}), Execute: func(ctx context.Context, _ json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
		metadata := agent.BusinessRunFrom(ctx)
		if metadata.Mode != "active_retest" || agent.RunInfoFrom(ctx).TaskID != row.TaskID || metadata.Proxy == "" {
			return actool.Errorf("business task context or capture route missing"), nil
		}
		out := []db.ValidationRef{}
		for _, name := range []string{"baseline", "proof"} {
			path := "/normal"
			if name == "proof" {
				path = "/proof"
			}
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, local.URL+path, nil)
			response, e := s.identityStore(ctx).Client.Do(request)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			body, e := io.ReadAll(io.LimitReader(response.Body, 4096))
			response.Body.Close()
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			id := verificationExecution(t, s, task.ExpID, fmt.Sprintf("http-%d-%s", intercept.ConvIDFromContext(ctx), name), "WebFetch", string(body))
			out = append(out, db.ValidationRef{Kind: "command", ID: id, Role: name})
		}
		mu.Lock()
		refs[intercept.ConvIDFromContext(ctx)] = out
		mu.Unlock()
		return jsonResult(map[string]any{"evidence": out, "requests": 2})
	}})
	agent.ToolAugment = func(context.Context, string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, _ := s.hostTools()
		return append(tools, collector), agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	agent.PromptOverride = func(key string) (string, bool) { return "Local deterministic workflow contract for " + key, true }
	provider := retestProvider{complete: func(ctx context.Context, request llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		conv := intercept.ConvIDFromContext(ctx)
		mu.Lock()
		turn := turns[conv]
		turns[conv]++
		evidence := refs[conv]
		mu.Unlock()
		call := func(name string, args any) (llm.ChatMessage, string, llm.TokenUsage, error) {
			body, _ := json.Marshal(args)
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: fmt.Sprintf("c%d-t%d", conv, turn), Name: name, Input: body}}), "tool_use", llm.TokenUsage{}, nil
		}
		if agent.MaterialAnalysis(ctx) {
			if turn == 0 {
				return call("Write", map[string]any{"file_path": "asset-analysis.json", "content": "{\"nodes\":[\"owned-workflow.example.test\"],\"unknowns\":[]}"})
			}
			if turn == 1 {
				return call("Write", map[string]any{"file_path": "asset-analysis.md", "content": "# Local inventory\nOne owned fixture domain; no target requests."})
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Owned asset inventory complete")}), "end_turn", llm.TokenUsage{}, nil
		}
		if agent.TaskEvidenceReviewID(ctx) > 0 {
			if turn == 0 {
				return call("get_agent_task_review_context", map[string]any{})
			}
			if turn == 1 {
				return call("get_task_graph", map[string]any{"task_id": task.ID})
			}
			if turn == 2 {
				var evidenceID int64
				_ = s.m.pg.QueryRow(`SELECT max(id) FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error`, task.ExpID).Scan(&evidenceID)
				return call("record_agent_task_review", map[string]any{"verdict": "accepted", "note": "Owned local workflow goal and actual successful HTTP evidence checked", "evidence_ids": []int64{evidenceID}})
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Independent task acceptance complete")}), "end_turn", llm.TokenUsage{}, nil
		}
		business := agent.BusinessRunFrom(ctx)
		switch business.Mode {
		case "active_retest":
			currentRetest, _ := s.m.pg.FindingRetestForConversation(ctx, conv)
			if currentRetest != nil && currentRetest.Purpose == "retest" {
				switch turn {
				case 0:
					return call("get_finding_retest_context", map[string]any{})
				case 1:
					return call("collect_owned_fixture_evidence", map[string]any{})
				case 2:
					return call("record_finding_retest_result", map[string]any{"verdict": "fixed", "summary": "Owned proof now matches normal control after local fix", "evidence": "Two fresh controlled HTTP observations, no task resume", "evidence_refs": evidence})
				}
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Owned post-fix retest complete")}), "end_turn", llm.TokenUsage{}, nil
			}
			switch turn {
			case 0:
				return call("get_finding_retest_context", map[string]any{})
			case 1:
				return call("collect_owned_fixture_evidence", map[string]any{})
			case 2:
				return call("get_finding_validation", map[string]any{"finding_id": record.FindingID})
			case 3:
				if len(evidence) < 2 {
					return llm.ChatMessage{}, "", llm.TokenUsage{}, fmt.Errorf("fixture evidence collection failed")
				}
				current, e := s.m.pg.FindingVerification(ctx, record.FindingID)
				if e != nil {
					return llm.ChatMessage{}, "", llm.TokenUsage{}, e
				}
				value := verificationInput(evidence[0].ID, evidence[1].ID)
				value.Version = current.Version
				value.EvidenceVersion = current.EvidenceVersion
				return call("submit_finding_validation", map[string]any{"finding_id": record.FindingID, "validation": value})
			case 4:
				return call("record_finding_retest_result", map[string]any{"verdict": "reproduced", "summary": "Actual owned HTTP baseline/proof observed", "evidence": "Two actual local requests and execution records", "evidence_refs": evidence})
			}
		case "review":
			switch turn {
			case 0:
				return call("get_finding_retest_context", map[string]any{})
			case 1:
				return call("get_finding_validation", map[string]any{})
			case 2:
				return call("read_finding_validation_evidence", map[string]any{"index": 0})
			case 3:
				return call("read_finding_validation_evidence", map[string]any{"index": 1})
			case 4:
				return call("record_finding_verification", map[string]any{"verdict": "confirmed", "reason": "Owned local normal/proof snapshots compared", "counter_evidence": "Only controlled fixture difference; no real-world vulnerability claim"})
			}
		case "report":
			if turn == 0 {
				return call("Read", map[string]any{"file_path": "fixture.png"})
			}
			if turn == 1 {
				finding, _ := s.m.pg.GetFinding(record.FindingID)
				return call("update_finding_report", map[string]any{"finding_id": *finding.NodeID, "evidence_version": finding.EvidenceVersion, "report": report.String()})
			}
			if turn == 2 {
				return call("export_finding_docx", map[string]any{"finding_id": record.FindingID})
			}
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Owned business fixture complete")}), "end_turn", llm.TokenUsage{}, nil
	}}
	setRetestProvider(s, provider)
	frame, _ := root.Value(delegationContextKey{}).(*delegationContext)
	asset, err := s.createTaskStep(root, row, task, taskStepArgs{Kind: "assets", Notes: "Owned local inventory", RequestKey: "contract-assets"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	asset = awaitWorkflowStep(t, s, asset.ID)
	if asset.State != "completed" {
		t.Fatalf("assets: %s %s", asset.State, asset.Result)
	}
	if _, err = s.taskStepResponse(root, asset, true, false, 0, 8192); err != nil {
		t.Fatal(err)
	}
	_ = s.engine.execContextFor(s.ctx, task.ID)
	repro, err := s.createTaskStep(root, row, task, taskStepArgs{Kind: "reproduce", FindingID: record.FindingID, Notes: "Only the fixed owned HTTP fixture endpoints", RequestKey: "contract-repro", DependsOn: []int64{asset.ID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	repro = awaitWorkflowStep(t, s, repro.ID)
	if repro.State != "completed" {
		if repro.ConversationID != nil {
			events, _, _ := s.m.pg.ConvActivityList(*repro.ConversationID, 0, 1000)
			for _, event := range events {
				if event.Kind == "tool_result" && event.IsError {
					detail, _ := s.m.pg.ConvActivityDetail(*repro.ConversationID, event.ID)
					t.Logf("owned fixture tool error: %s", detail)
				}
			}
		}
		t.Fatalf("reproduce: %s %s", repro.State, repro.Result)
	}
	if _, err = s.taskStepResponse(root, repro, true, false, 0, 8192); err != nil {
		t.Fatal(err)
	}
	s.startNextVerification(s.ctx)
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		f, _ := s.m.pg.GetFinding(record.FindingID)
		if f.VerificationState == "confirmed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	f, _ := s.m.pg.GetFinding(record.FindingID)
	if f.VerificationState != "confirmed" {
		t.Fatalf("independent evidence review: %s", f.VerificationState)
	}
	word, err := s.createTaskStep(root, row, task, taskStepArgs{Kind: "report", FindingID: f.ID, Notes: "Local fixture Markdown and DOCX only", RequestKey: "contract-report", DependsOn: []int64{repro.ID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	word = awaitWorkflowStep(t, s, word.ID)
	if word.State != "completed" {
		t.Fatalf("report: %s %s", word.State, word.Result)
	}
	var exported struct {
		Docx struct {
			Path string `json:"workspace_path"`
		} `json:"docx"`
	}
	_ = json.Unmarshal(word.Result, &exported)
	data, err := os.ReadFile(filepath.Join(s.m.dir, filepath.FromSlash(exported.Docx.Path)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal("not an actual DOCX", err)
	}
	if _, err = s.taskStepResponse(root, word, true, false, 0, 8192); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.workflowStopCheck(frame); err != nil || len(pending) > 0 {
		t.Fatal("finished pipeline still blocked", err)
	}
	if _, err = s.taskWorkflowView(root, row, task); err != nil {
		t.Fatal(err)
	}
	metadata := agent.WithBusinessRun(agent.WithRunInfo(root, agent.RunInfo{TaskID: row.TaskID}), agent.BusinessRun{Mode: "report", TaskID: row.TaskID, FindingID: f.ID})
	if _, err = s.exportFindingWord(metadata, row.TaskID, f.ID+999); err == nil {
		t.Fatal("report step exported another finding")
	}
	requests, _ := s.m.traffic.CountTaskCaptureExchanges(row.TaskID)
	if requests < 2 {
		t.Fatal("active reproduction requests not captured under source task")
	}
	fixed.Store(true)
	if err = s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	post, err := s.createTaskStep(root, row, task, taskStepArgs{Kind: "retest", FindingID: record.FindingID, Notes: "Authorized new round after the owned fixture fix", RequestKey: "contract-postfix", DependsOn: []int64{word.ID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post = awaitWorkflowStep(t, s, post.ID)
	if post.State != "completed" {
		t.Fatalf("postfix: %s %s", post.State, post.Result)
	}
	f, _ = s.m.pg.GetFinding(record.FindingID)
	if f.Status != db.FindingFixed {
		t.Fatal("fresh independent fixed result did not reach triage")
	}
	if task.lifecycleSnapshot().Status != "done" {
		t.Fatal("post-fix retest resumed the source task")
	}
	if _, err = s.taskStepResponse(root, post, true, false, 0, 8192); err != nil {
		t.Fatal(err)
	}
	goal, err := task.Store.AddGoal(map[string]any{"text": "Complete the owned local workflow contract"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err = task.Store.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}
	review, err := s.requestAgentTaskReview(root, task.ID, "native")
	if err != nil {
		t.Fatal(err)
	}
	until = time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		job, _ := s.m.pg.AgentDelegation(review.ID)
		if job.State == "completed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	job, _ := s.m.pg.AgentDelegation(review.ID)
	if job.State != "completed" {
		t.Fatal("independent task reviewer failed to finish")
	}
	if err = s.m.pg.DeliverAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	row, _ = s.m.pg.AgentTaskRun(row.TaskID)
	result, err := s.agentTaskResult(row, true)
	if err != nil || result.IsError || !strings.Contains(result.Output, `"phase":"accepted"`) {
		t.Fatal("full workflow failed final task collection", err)
	}
	_ = c
}
