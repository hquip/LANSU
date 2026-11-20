package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/db"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xbai/llm"
	"xbai/scope"
)

func addJSCapture(t *testing.T, s *Server, taskID int64, id, path string, body []byte) {
	t.Helper()
	store := s.m.traffic.DB()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'fixture.invalid','GET',?, ?,200,'text/javascript',0,?,'')`, []any{id, path, "http://fixture.invalid" + path, len(body)}},
		{`INSERT INTO exchange_bodies(id,resp_body) VALUES(?,?)`, []any{id, body}},
		{`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES(?,'fixture',?,'channel','','','','channel_observed')`, []any{id, taskID}},
	} {
		if _, e := store.Exec(q.sql, q.args...); e != nil {
			t.Fatal(e)
		}
	}
}

func jsAnalysisJobFixture(t *testing.T, large bool, setup ...func(*Server)) (*Server, *db.AgentDelegation, *jsAnalysisManifest, context.Context, context.Context, []byte) {
	t.Helper()
	s, _, row, _, _, ctx, _ := executorAnalysisFixture(t)
	for _, configure := range setup {
		configure(s)
	}
	body := []byte("fetch('/api/orders', {method:'POST'});\n")
	if large {
		body = []byte("/*" + strings.Repeat("x", 5<<20) + "*/\nfetch('/api/tail');\n")
	}
	addJSCapture(t, s, row.TaskID, "js-fixture", "/app.js", body)
	output, e := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "js_analyst", "instruction": "Analyze owned JS fixture", "traffic_ids": []string{"js-fixture"}, "request_key": "js-contract-fixture"})
	if e != nil {
		t.Fatal(e)
	}
	var job db.AgentDelegation
	if e = json.Unmarshal([]byte(output), &job); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.jsManifest(&job)
	if e != nil || m == nil {
		t.Fatal("typed JS manifest absent", e)
	}
	child, e := s.m.pg.GetConversation(job.ChildConversationID)
	if e != nil {
		t.Fatal(e)
	}
	childCtx := s.prepareDelegationContext(s.ctx, child)
	return s, &job, m, ctx, childCtx, body
}
func validJSFixtureDelivery(m *jsAnalysisManifest) jsAnalysisDelivery {
	d := jsAnalysisDelivery{Version: 1, Status: "analyzed", Summary: "Owned fixture static analysis, no vulnerability confirmed", Sources: []jsDeliverySource{}, Endpoints: []jsDeliveryEndpoint{}, Flows: []jsDeliveryFlow{}, ValidationTasks: []jsValidationTask{}, MaterialRequests: []jsMaterialRequest{}, Limitations: []string{}}
	for _, source := range m.Sources {
		notes := []string{}
		if !source.Parsed || !source.IndexComplete || source.CaptureTruncated {
			d.Status = "partial"
			notes = append(notes, "Fixture source has explicitly incomplete parser or capture coverage")
		}
		d.Sources = append(d.Sources, jsDeliverySource{SourceID: source.ID, SHA256: source.SHA256, Limitations: notes})
	}
	return d
}
func writeJSFixtureDelivery(t *testing.T, s *Server, job *db.AgentDelegation, d jsAnalysisDelivery) {
	t.Helper()
	root := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID))
	encoded, _ := json.Marshal(d)
	if e := os.WriteFile(filepath.Join(root, "js-analysis.json"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "js-analysis.md"), []byte("# Owned JS analysis\nActual static fixture material, limitations and next steps."), 0600); e != nil {
		t.Fatal(e)
	}
}

func TestJSAnalysisLargeHandoffReadCoverageResumeAndIntegrity(t *testing.T) {
	s, job, m, executorCtx, childCtx, body := jsAnalysisJobFixture(t, true)
	if len(m.Sources) != 1 || len(m.Sources[0].Chunks) < 5 || !m.Sources[0].Parsed {
		t.Fatal("large source was not chunked and parsed")
	}
	if e := s.m.pg.StartAgentDelegation(job.ID); e != nil {
		t.Fatal(e)
	}
	call := func(ctx context.Context, offset, length int) (map[string]any, error) {
		raw, _ := json.Marshal(map[string]any{"part": "source", "source_id": m.Sources[0].ID, "offset": offset, "length": length})
		out, e := s.inspectJSMaterialTool().Call(ctx, string(raw), scope.Scope{})
		if e != nil {
			return nil, e
		}
		var value map[string]any
		e = json.Unmarshal([]byte(out), &value)
		return value, e
	}
	if _, e := call(executorCtx, 0, 128); e == nil {
		t.Fatal("executor obtained child-only raw material reader")
	}
	if _, e := call(childCtx, len(body)-64, 64); e != nil {
		t.Fatal(e)
	}
	reads, e := s.m.pg.JSMaterialReads(childCtx, job.ID)
	if e != nil || reads[m.Sources[0].ID].Complete || reads[m.Sources[0].ID].NextOffset != 0 {
		t.Fatal("tail read acknowledged unread prefix", e)
	}
	if _, e = call(childCtx, 0, 128); e != nil {
		t.Fatal(e)
	}
	reads, _ = s.m.pg.JSMaterialReads(childCtx, job.ID)
	if reads[m.Sources[0].ID].NextOffset != 128 {
		t.Fatal("durable resume offset missing")
	}
	writeJSFixtureDelivery(t, s, job, validJSFixtureDelivery(m))
	if e = s.validateJSAnalysisDelivery(childCtx, job, true); e != nil {
		t.Fatal(e)
	}
	output, e := os.ReadFile(filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID), "js-analysis.json"))
	if e != nil || !strings.Contains(string(output), `"full_text_read": false`) || !strings.Contains(string(output), `"parsed_bytes": `+fmt.Sprint(len(body))) {
		t.Fatal("parser coverage conflated with analyst reading", e)
	}
	_, parent, e := s.jsManifest(job)
	if e != nil {
		t.Fatal(e)
	}
	chunk := m.Sources[0].Chunks[0]
	path := filepath.Join(parent, filepath.FromSlash(chunk.Path))
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	mutated := append([]byte{}, original...)
	mutated[3] = 'y'
	if e = os.WriteFile(path, mutated, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = call(childCtx, 0, 128); e == nil {
		t.Fatal("same-size source mutation was read as authentic")
	}
}

func TestJSAnalysisStrictContractRejectsFabricationAndIncompleteWorkPackages(t *testing.T) {
	_, _, m, _, _, _ := jsAnalysisJobFixture(t, false)
	base := validJSFixtureDelivery(m)
	encoded, _ := json.Marshal(base)
	if _, e := validateJSDelivery(encoded, m); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"missing_sources", func(v map[string]any) { v["sources"] = []any{} }},
		{"wrong_hash", func(v map[string]any) { v["sources"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("0", 64) }},
		{"forged_coverage", func(v map[string]any) { v["computed_coverage"] = map[string]any{"full_text_read": true} }},
		{"unsupported_confirmation", func(v map[string]any) { v["status"] = "confirmed" }},
		{"invalid_anchor", func(v map[string]any) {
			v["endpoints"] = []any{map[string]any{"source_id": m.Sources[0].ID, "line": 9999, "path": "/api", "method": "GET", "confidence": "observed", "basis": "fixture"}}
		}},
		{"missing_control", func(v map[string]any) {
			v["validation_tasks"] = []any{map[string]any{"id": "check", "source_id": m.Sources[0].ID, "line": 1, "hypothesis": "fixture", "entrypoint": "/api", "prerequisites": []any{}, "expected_if_vulnerable": "A", "expected_if_safe": "B"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var value map[string]any
			_ = json.Unmarshal(encoded, &value)
			tc.change(value)
			body, _ := json.Marshal(value)
			if _, e := validateJSDelivery(body, m); e == nil {
				t.Fatal("invalid analysis accepted")
			}
		})
	}
	m.Sources[0].CaptureTruncated = true
	if _, e := validateJSDelivery(encoded, m); e == nil {
		t.Fatal("truncated input claimed analyzed without limitations")
	}
}

func TestJSAnalysisSourceMapEmbeddedSourcesAndMissingModuleRelations(t *testing.T) {
	s, _, row, _, _, ctx, _ := executorAnalysisFixture(t)
	code := []byte("import {run} from './helper'; fetch('/api');\n//# sourceMappingURL=app.js.map\n")
	mapping := []byte(`{"version":3,"sources":["original.ts"],"sourcesContent":["export function original(x: string) { return fetch('/mapped'); }"],"names":[],"mappings":"AAAA"}`)
	addJSCapture(t, s, row.TaskID, "main", "/app.js", code)
	addJSCapture(t, s, row.TaskID, "map", "/app.js.map", mapping)
	parent := t.TempDir()
	if e := os.MkdirAll(filepath.Join(parent, "bundle"), 0700); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.prepareJSMaterials(ctx, row.TaskID, parent, "bundle", []string{"main", "map"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if len(m.Sources) != 3 || !m.Sources[2].Parsed {
		t.Fatal("embedded original TS not indexed")
	}
	states := map[string]string{}
	for _, relation := range m.Relations {
		states[relation.Kind+":"+relation.Reference] = relation.State
	}
	if states["source_map:app.js.map"] != "resolved" || states["source_map_original:original.ts"] != "resolved" || states["module:./helper"] != "missing" {
		t.Fatalf("module/map linkage inaccurate: %+v", states)
	}
	d := validJSFixtureDelivery(&m)
	encoded, _ := json.Marshal(d)
	if _, e = validateJSDelivery(encoded, &m); e == nil {
		t.Fatal("missing required module silently treated as analyzed")
	}
	d.Status = "needs_material"
	d.MaterialRequests = []jsMaterialRequest{{SourceID: m.Sources[0].ID, Reference: "./helper", Reason: "Resolve the called module using saved material"}}
	encoded, _ = json.Marshal(d)
	if _, e = validateJSDelivery(encoded, &m); e != nil {
		t.Fatal(e)
	}
}

func TestJSAnalysisNativeLoopValidatedDeliveryAndDualCollection(t *testing.T) {
	// Exercise the legacy Write/repair path when the optional typed publisher
	// is disabled. The publication path has separate ownership/integrity checks.
	s, job, m, executorCtx, _, _ := jsAnalysisJobFixture(t, false, func(s *Server) {
		if _, err := s.m.pg.Exec(`UPDATE tools SET enabled=false WHERE key='publish_material_analysis'`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key='publish_material_analysis'`) })
	})
	turn := 0
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, request llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		current := turn
		turn++
		name := ""
		var args any
		switch current {
		case 0:
			name = "inspect_js_material"
			args = map[string]any{"part": "manifest"}
		case 1:
			name = "inspect_js_material"
			args = map[string]any{"part": "inventory", "source_id": m.Sources[0].ID}
		case 2:
			name = "inspect_js_material"
			args = map[string]any{"part": "source", "source_id": m.Sources[0].ID}
		case 3:
			name = "Write"
			args = map[string]any{"file_path": "js-analysis.json", "content": "{}"}
		case 4:
			name = "Write"
			args = map[string]any{"file_path": "js-analysis.md", "content": "# Owned analysis\nReviewed actual fixture request; no vulnerability confirmed."}
		case 6:
			name = "Write"
			body, _ := json.Marshal(validJSFixtureDelivery(m))
			args = map[string]any{"file_path": "js-analysis.json", "content": string(body)}
		default:
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Owned JS material indexed, reviewed and delivered")}), "end_turn", llm.TokenUsage{}, nil
		}
		body, _ := json.Marshal(args)
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: fmt.Sprint(current), Name: name, Input: body}}), "tool_use", llm.TokenUsage{}, nil
	}})
	s.chatAgent.SetConversationHooks(s.delegationHooks)
	<-s.delegationSlots
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		stored, e := s.m.pg.AgentDelegation(job.ID)
		if e != nil {
			t.Fatal(e)
		}
		if stored.State != "queued" && stored.State != "running" {
			job = stored
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if job.State != "completed" {
		t.Fatalf("JS loop did not complete: state=%s reason=%s", job.State, job.Error)
	}
	output, e := executorTool(t, s, "get_task_analysis_result", executorCtx, map[string]any{"delegation_id": job.ID})
	if e != nil || !strings.Contains(output, "js-analysis.json") {
		t.Fatal("executor did not receive validated delivery", e)
	}
	stored, _ := s.m.pg.AgentDelegation(job.ID)
	if !stored.ExecutorCollected || stored.Delivered {
		t.Fatal("dual receipts conflated")
	}
	files, e := s.copyExecutorAnalysisFiles(stored)
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range files {
		if strings.HasSuffix(fmt.Sprint(file["path"]), "js-analysis.json") {
			body, e := os.ReadFile(filepath.Join(s.m.dir, "tasks", fmt.Sprint(*job.AnalysisTaskID), fmt.Sprintf("i%d", *job.RequestedByIntentID), filepath.FromSlash(fmt.Sprint(file["path"]))))
			if e != nil || !strings.Contains(string(body), `"full_text_read": true`) {
				t.Fatalf("actual JS source tool was not read to completion: %v", e)
			}
		}
	}
	owner, e := s.m.pg.GetConversation(job.ParentConversationID)
	if e != nil {
		t.Fatal(e)
	}
	controllerCtx := s.prepareDelegationContext(s.ctx, owner)
	request, _ := json.Marshal(map[string]any{"delegation_id": job.ID})
	controllerResult, e := s.readAgentResultTool(controllerCtx, request, false)
	if e != nil || controllerResult.IsError || !strings.Contains(controllerResult.Output, "analysis_page") || !strings.Contains(controllerResult.Output, "computed_coverage") {
		t.Fatal("Auto did not receive the structured JS work package", e)
	}
	stored, _ = s.m.pg.AgentDelegation(job.ID)
	if !stored.Delivered || !stored.ExecutorCollected {
		t.Fatal("dual collection missing")
	}
}

func TestJSAnalysisControllerStructuredPagesCannotAcknowledgeUnreadBody(t *testing.T) {
	s, job, m, _, childCtx, _ := jsAnalysisJobFixture(t, false)
	if e := s.m.pg.StartAgentDelegation(job.ID); e != nil {
		t.Fatal(e)
	}
	delivery := validJSFixtureDelivery(m)
	for i := 0; i < 100; i++ {
		delivery.Flows = append(delivery.Flows, jsDeliveryFlow{SourceID: m.Sources[0].ID, Line: 1, Source: "owned input", Sink: "owned consumer", Basis: strings.Repeat("合成材料", 40), Confidence: "inferred"})
	}
	writeJSFixtureDelivery(t, s, job, delivery)
	if e := s.validateJSAnalysisDelivery(childCtx, job, true); e != nil {
		t.Fatal(e)
	}
	child := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID))
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ParentConversationID))
	path := filepath.Join("delegations", fmt.Sprint(job.ID), "js-analysis.json")
	size, digest, e := copyDelegationArtifact(child, "js-analysis.json", parent, path, "")
	if e != nil {
		t.Fatal(e)
	}
	artifacts, _ := json.Marshal([]map[string]any{{"path": filepath.ToSlash(path), "size": size, "sha256": digest}})
	if e = s.m.pg.FinishAgentDelegation(job.ID, "completed", "Owned large structured delivery", "", artifacts); e != nil {
		t.Fatal(e)
	}
	owner, e := s.m.pg.GetConversation(job.ParentConversationID)
	if e != nil {
		t.Fatal(e)
	}
	ctx := s.prepareDelegationContext(s.ctx, owner)
	read := func(offset, length int) map[string]any {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"delegation_id": job.ID, "analysis_offset": offset, "analysis_length": length})
		result, e := s.readAgentResultTool(ctx, body, false)
		if e != nil || result.IsError {
			t.Fatalf("structured page unavailable: %v %s", e, result.Output)
		}
		var value map[string]any
		if e = json.Unmarshal([]byte(result.Output), &value); e != nil {
			t.Fatal(e)
		}
		return value["analysis_page"].(map[string]any)
	}
	tail := read(int(size), 8192)
	if tail["complete"] != false || tail["offset"] != float64(0) || tail["offset_corrected"] != true || tail["next_offset"] != float64(8192) {
		t.Fatal("tail request did not recover to unread prefix without acknowledging the body")
	}
	stored, _ := s.m.pg.AgentDelegation(job.ID)
	if stored.Delivered {
		t.Fatal("tail read marked Auto collected")
	}
	page := read(0, 128)
	if page["complete"] != false {
		t.Fatal("partial JSON acknowledged")
	}
	for page["complete"] != true {
		page = read(int(page["next_offset"].(float64)), 8192)
	}
	stored, _ = s.m.pg.AgentDelegation(job.ID)
	if !stored.Delivered || stored.ExecutorCollected {
		t.Fatal("Auto receipt missing or conflated with executor")
	}
}

func TestJSAnalysisStandaloneFilesUseSameFrontendAndWorkspaceBoundary(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	conversation, e := s.m.pg.CreateConversation("js_analyst", "Owned standalone fixture", nil)
	if e != nil {
		t.Fatal(e)
	}
	workspace := filepath.Join(s.m.dir, "sessions", s.convBusyKey(conversation.ID))
	if e = os.MkdirAll(workspace, 0700); e != nil {
		t.Fatal(e)
	}
	source := []byte("import {load} from './helper'; import pkg from 'helper'; export const run = () => load() + pkg();")
	if e = os.WriteFile(filepath.Join(workspace, "app.ts"), source, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(workspace, "helper.ts"), []byte("export const load = () => fetch('/api');"), 0600); e != nil {
		t.Fatal(e)
	}
	tool := s.analyzeJSFilesTool()
	if _, e = tool.Call(ctx, `{"paths":["app.ts"]}`, scope.Scope{}); e == nil {
		t.Fatal("non-JS controller gained workspace parser")
	}
	childCtx := s.prepareDelegationContext(s.ctx, conversation)
	text, e := tool.Call(childCtx, `{"paths":["app.ts","helper.ts"]}`, scope.Scope{})
	if e != nil {
		t.Fatal(e)
	}
	var result struct {
		Path string `json:"manifest_path"`
	}
	if e = json.Unmarshal([]byte(text), &result); e != nil {
		t.Fatal(e)
	}
	body, e := os.ReadFile(filepath.Join(workspace, filepath.FromSlash(result.Path)))
	if e != nil {
		t.Fatal(e)
	}
	var m jsAnalysisManifest
	if e = json.Unmarshal(body, &m); e != nil || len(m.Sources) != 2 || !m.Sources[0].Parsed {
		t.Fatal("standalone AST manifest unavailable", e)
	}
	found := false
	external := false
	for _, relation := range m.Relations {
		found = found || relation.Kind == "module" && relation.State == "resolved"
		external = external || relation.Reference == "helper" && relation.State == "external_or_unresolved"
	}
	if !found || !external {
		t.Fatal("standalone extensionless TS module not resolved")
	}
	if _, e = tool.Call(childCtx, `{"paths":["../jwt.key"]}`, scope.Scope{}); e == nil {
		t.Fatal("workspace escape accepted")
	}
}
