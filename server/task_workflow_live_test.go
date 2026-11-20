package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lansu/agent"
	"lansu/claudesdk"
	"lansu/db"
	"lansu/intercept"
	session "xbai/session"
	actool "xbai/tool"
)

func workflowLiveReportPath(project, name string) string {
	dir := os.Getenv("LANSU_LIVE_WORKFLOW_REPORT_DIR")
	if dir == "" {
		dir = filepath.Join(project, "dist", "task-workflow-reliability-20261115")
	}
	_ = os.MkdirAll(dir, 0700)
	return filepath.Join(dir, name)
}

func TestLiveTaskWorkflowReproductionReviewReport(t *testing.T) {
	project := liveAcceptanceRoot(t)
	executor := os.Getenv("LANSU_LIVE_WORKFLOW_EXECUTOR")
	if executor == "" {
		executor = "native"
	}
	if executor != "native" && executor != "claude_sdk" {
		t.Fatal("unsupported live executor")
	}
	s, _, row, task, root, record := workflowFixture(t)
	budget := 10 * time.Minute
	if os.Getenv("LANSU_LIVE_WORKFLOW_FULL") == "1" {
		budget = 18 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	s.skillDir = filepath.Join(project, "skills")
	if executor == "claude_sdk" {
		body, e := os.ReadFile(claudesdk.ConfigPath(filepath.Join(project, "data")))
		if e != nil {
			t.Fatal("installed SDK runtime unavailable")
		}
		if e = os.MkdirAll(filepath.Dir(claudesdk.ConfigPath(s.m.dir)), 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(claudesdk.ConfigPath(s.m.dir), body, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = claudesdk.LoadConfig(s.m.dir); e != nil {
			t.Fatal("isolated SDK runtime unavailable")
		}
	}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	profile := liveProfile(t)
	pid, err := s.m.pg.SaveProfile(&profile)
	if err != nil {
		t.Fatal("isolated profile setup failed")
	}
	_ = s.m.pg.SetActiveProfile(pid)
	var runtime json.RawMessage
	liveSourceAPI(t, "/agent-runtime/settings", &runtime)
	_ = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime))
	for _, key := range []string{"retester", "reporter", "asset_mapper"} {
		var detail struct {
			Prompt     string `json:"prompt"`
			Visibility struct {
				Skill []string `json:"skill"`
			} `json:"visibility"`
		}
		liveSourceAPI(t, "/agents/"+key, &detail)
		if key == "retester" {
			body, e := os.ReadFile(filepath.Join(project, "deploy", "agent-modes", "prompts", "retester.md"))
			if e != nil {
				t.Fatal(e)
			}
			detail.Prompt = string(body)
		}
		actor, e := s.m.pg.GetAgentByKey(key)
		if e != nil || actor == nil {
			t.Fatal("role missing")
		}
		_, _ = s.m.pg.SavePrompt(actor.ID, detail.Prompt, "complete workflow candidate", "isolated verification")
		_ = s.m.pg.SetAgentExecutor(key, executor)
		_ = s.m.pg.SetAgentMaxTurns(key, 24)
		_ = s.m.pg.SetAgentRunSeconds(key, 240)
		_ = s.m.pg.SetAgentVisibilityKind(actor.ID, "mcp", nil)
		_ = s.m.pg.SetAgentSkillVisibility(actor.ID, detail.Visibility.Skill)
	}
	wireAgentAugment(s.m.pg, s.skillDir, s.hostTools, s)
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("isolated model unavailable")
	}
	if err = s.applyLLM(cfg); err != nil {
		t.Fatal("isolated provider unavailable")
	}
	var mu sync.Mutex
	collected := map[int64][]db.ValidationRef{}
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/evidence-view" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<!doctype html><title>Owned workflow evidence</title><h1>Local authorization fixture</h1><p>Resource document-A belongs to identity A. B is denied by the enforced route, but the intentionally broken route returns A's document to B.</p>")
			return
		}
		identity := ""
		switch r.Header.Get("Authorization") {
		case "Bearer local-fixture-A":
			identity = "A"
		case "Bearer local-fixture-B":
			identity = "B"
		}
		w.Header().Set("Content-Type", "application/json")
		if identity == "" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"authenticated":false}`)
			return
		}
		if r.URL.Path == "/whoami" {
			fmt.Fprintf(w, `{"user":{"id":%q,"role":"member"}}`, identity)
			return
		}
		if r.URL.Path == "/enforced/document-A" && identity != "A" {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"not_owner","resource_id":"document-A","owner":"A","requester":"B"}`)
			return
		}
		if r.URL.Path == "/enforced/document-A" || r.URL.Path == "/broken/document-A" {
			fmt.Fprintf(w, `{"resource_id":"document-A","owner":"A","requester":%q,"private_content":"OWNED_FIXTURE_DOCUMENT_A"}`, identity)
			return
		}
		w.WriteHeader(404)
	}))
	defer local.Close()
	collector := actool.Define(actool.Definition{Name: "collect_owned_workflow_evidence", Description: "Only request the two fixed local synthetic fixture endpoints and return actual command evidence references; no URL arguments", Schema: objSchema(map[string]any{}), Execute: func(callCtx context.Context, _ json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
		metadata := agent.BusinessRunFrom(callCtx)
		if metadata.Mode != "active_retest" || metadata.TaskID != row.TaskID || metadata.Proxy == "" {
			return actool.Errorf("missing task-scoped capture context"), nil
		}
		refs := []db.ValidationRef{}
		for index, check := range []struct{ role, path, identity string }{{"supporting", "/whoami", "A"}, {"supporting", "/whoami", "B"}, {"supporting", "/enforced/document-A", "B"}, {"baseline", "/enforced/document-A", "A"}, {"proof", "/broken/document-A", "B"}} {
			role, path := check.role, check.path
			request, _ := http.NewRequestWithContext(callCtx, http.MethodGet, local.URL+path, nil)
			request.Header.Set("Authorization", "Bearer local-fixture-"+check.identity)
			response, e := s.identityStore(callCtx).Client.Do(request)
			if e != nil {
				return actool.Errorf("owned fixture request failed"), nil
			}
			body, e := io.ReadAll(io.LimitReader(response.Body, 4096))
			response.Body.Close()
			if e != nil {
				return actool.Errorf("owned fixture response unreadable"), nil
			}
			id := verificationExecution(t, s, task.ExpID, fmt.Sprintf("live-step-%d-%d-%s", intercept.ConvIDFromContext(callCtx), index, role), "WebFetch", fmt.Sprintf("HTTP %d\nVerified fixture identity=%s\n%s", response.StatusCode, check.identity, body))
			_, _ = s.m.pg.Exec(`UPDATE activity SET detail=$2 WHERE id=$1`, id, fmt.Sprintf("GET %s%s\nFixture authentication reference for identity %s (credential hidden)\nResource ownership: document-A belongs to A; B has no grant.", local.URL, path, check.identity))
			refs = append(refs, db.ValidationRef{Kind: "command", ID: id, Role: role})
		}
		mu.Lock()
		collected[intercept.ConvIDFromContext(callCtx)] = refs
		mu.Unlock()
		return jsonResult(map[string]any{"task_id": row.TaskID, "finding_id": record.FindingID, "evidence_refs": refs, "target": local.URL + "/broken/document-A", "baseline": "Owner A reads A's document; non-owner B is denied by enforced route", "observed": "Verified non-owner B obtains document-A private content through intentionally broken route", "category": "access_control", "mode": "live", "identity": "Verified member A is owner; verified distinct member B has no grant", "expected": "B cannot read A's private document", "impact": "Controlled local fixture contains an intentional authorization flaw; no real-world target involved", "severity": "low", "checks": map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true}})
	}})
	baseAugment := agent.ToolAugment
	defer func() { agent.ToolAugment = baseAugment }()
	agent.ToolAugment = func(callCtx context.Context, key string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, def, cleanup := baseAugment(callCtx, key)
		if key != "retester" {
			return tools, def, cleanup
		}
		if agent.BusinessRunFrom(callCtx).Mode == "active_retest" {
			allowed := map[string]bool{"get_finding_retest_context": true, "get_finding_validation": true, "submit_finding_validation": true, "record_finding_retest_result": true}
			out := []actool.Tool{collector}
			for _, tool := range tools {
				if allowed[tool.Spec().Name] {
					out = append(out, tool)
				}
			}
			return out, agent.DeferredInfo{}, cleanup
		}
		return tools, def, cleanup
	}
	if os.Getenv("LANSU_LIVE_WORKFLOW_FULL") == "1" {
		runLiveAutoWorkflow(t, s, project, executor, &row, &task, &record, local.URL)
		return
	}
	_ = s.engine.execContextFor(s.ctx, task.ID)
	started := time.Now()
	result := map[string]any{"passed": false, "executor": executor, "model": cfg.Model, "production_database_writes": false, "target_network_requests": 0}
	defer func() {
		result["seconds"] = time.Since(started).Seconds()
		body, _ := json.MarshalIndent(result, "", "  ")
		_ = os.WriteFile(filepath.Join(project, "dist", "task-workflow-reliability-20261115", "live-specialists-"+executor+".json"), body, 0600)
	}()
	step, err := s.createTaskStep(root, row, task, taskStepArgs{Kind: "reproduce", FindingID: record.FindingID, RequestKey: "live-native-repro", Notes: fmt.Sprintf("这是本机合成流程验收，没有真实目标。只用 collect_owned_workflow_evidence 一次取得身份A/B、正常拒绝、资源归属与证明共五条实际请求和证据ID；不使用Bash/浏览器/额外HTTP。finding_id=%d。随后 get_finding_validation 取版本，submit_finding_validation 用 category=access_control,mode=live，按返回值设置 ownership_checked/distinct_identities/unauthorized_effect，引用返回的baseline/proof，身份使用工具实际校验的A(owner)/B(non-owner)，描述只限本地受控差异。再 record_finding_retest_result(reproduced,evidence_refs=同五条真实引用)。不要猜ID、重派、复测修复状态或说真实业务漏洞。尽量用短工具参数，最后简短说明交付。", record.FindingID)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitStep := func(id int64) *db.TaskStep {
		deadline := time.Now().Add(260 * time.Second)
		next := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			value, e := s.m.pg.TaskStep(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			if value.State != "queued" && value.State != "running" {
				return value
			}
			if time.Now().After(next) {
				t.Logf("live stage #%d %s after %.0fs", id, value.Kind, time.Since(started).Seconds())
				next = time.Now().Add(20 * time.Second)
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatal("bounded native stage timeout")
		return nil
	}
	step = waitStep(step.ID)
	result["reproduction_state"] = step.State
	if step.State != "completed" {
		t.Fatal("native reproduction did not commit valid structured evidence")
	}
	if _, err = s.taskStepResponse(root, step, true, false, 0, 8192); err != nil {
		t.Fatal(err)
	}
	s.startNextVerification(s.ctx)
	deadline := time.Now().Add(240 * time.Second)
	for time.Now().Before(deadline) {
		f, _ := s.m.pg.GetFinding(record.FindingID)
		if f.VerificationState == "confirmed" || f.VerificationState == "inconclusive" || f.VerificationState == "false_positive" {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	f, _ := s.m.pg.GetFinding(record.FindingID)
	result["independent_review"] = f.VerificationState
	if f.VerificationState != "confirmed" {
		t.Fatal("native independent review did not confirm the controlled fixture snapshots")
	}
	workspace := filepath.Join(s.m.dir, "tasks", task.ID)
	_ = os.MkdirAll(workspace, 0700)
	if err = liveRealScreenshot(t, project, local.URL+"/evidence-view", workspace); err != nil {
		t.Fatal("local real browser evidence screenshot failed")
	}
	reportStep, err := s.createTaskStep(root, row, task, taskStepArgs{Kind: "report", FindingID: f.ID, RequestKey: "live-native-report", DependsOn: []int64{step.ID}, Notes: "仅本机合成测试报告。按固定SRC模板，正文尽量1000字内。实际任务截图 evidence.png 已由浏览器保存，在POC唯一步骤中引用 ![本地合成证据实际响应页面](evidence.png)。不要新增请求或截图，不加载额外参考。读取当前证据版本，保存 update_finding_report，再 export_finding_docx；真实路径返回后给简短总结。"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reportStep = waitStep(reportStep.ID)
	result["report_state"] = reportStep.State
	if reportStep.State != "completed" {
		result["report_failure"] = json.RawMessage(reportStep.Result)
		if reportStep.ConversationID != nil {
			events, _, _ := s.m.pg.ConvActivityList(*reportStep.ConversationID, 0, 5000)
			for _, event := range events {
				if event.IsError {
					detail, _ := s.m.pg.ConvActivityDetail(*reportStep.ConversationID, event.ID)
					t.Logf("owned fixture report error (%s): %s", event.Tool, firstLine(detail, 700))
				}
			}
		}
		t.Fatalf("%s report did not deliver current Markdown and DOCX: %s", executor, reportStep.Result)
	}
	if _, err = s.taskStepResponse(root, reportStep, true, false, 0, 8192); err != nil {
		t.Fatal(err)
	}
	var delivered map[string]any
	_ = json.Unmarshal(reportStep.Result, &delivered)
	result["report_artifact_metadata"] = delivered
	view, err := s.taskWorkflowView(root, row, task)
	if err != nil {
		t.Fatal(err)
	}
	result["summary_available"] = view["summary"] != nil
	mu.Lock()
	requests := len(collected)
	mu.Unlock()
	result["reproduction_rounds"] = requests
	if requests != 1 {
		t.Fatal("native reproduction repeated the local evidence collection")
	}
	result["passed"] = true
	t.Logf("native reproduction -> independent review -> report and DOCX delivered in %.1fs", time.Since(started).Seconds())
}
