package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"lansu/agent"
	"lansu/db"
	"lansu/llmrec"
	"net/http"
	"os"
	"strconv"
	actool "xbai/tool"
)

func (s *Server) researchTask(ctx context.Context) (int64, error) {
	id := agent.RunInfoFrom(ctx).TaskID
	if id <= 0 {
		id, _ = strconv.ParseInt(llmrec.TaskIDFrom(ctx), 10, 64)
	}
	if id <= 0 {
		return 0, errors.New("需要当前任务上下文；平台会话应向已有任务交接，不能自行指定其他任务")
	}
	if s.m == nil || s.m.pg == nil {
		return 0, errors.New("任务存储不可用")
	}
	task, err := s.m.pg.GetTask(id)
	if err != nil {
		return 0, err
	}
	if task == nil {
		return 0, errors.New("任务不存在或已归档")
	}
	return id, nil
}
func (s *Server) researchTools() []actool.Tool {
	fields := map[string]any{}
	for _, key := range []string{"title", "state", "purpose", "hypothesis", "expected", "observed", "blocker", "resume_condition", "next_action", "action", "destination", "side_effect", "rollback_plan", "cleanup_status", "remaining_billing"} {
		fields[key] = strParam(key)
	}
	for _, key := range []string{"feature_id", "intent_id", "finding_id"} {
		fields[key] = map[string]any{"type": "integer", "minimum": 1}
	}
	for _, key := range []string{"actors", "normal_flow", "constraints", "sources", "unknowns"} {
		fields[key] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	}
	for _, key := range []string{"fact_ids", "command_ids"} {
		fields[key] = map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 1}}
	}
	fields["cleanup_due_at"] = map[string]any{"type": "string", "format": "date-time"}
	fields["steps"] = map[string]any{"type": "array", "minItems": 2, "maxItems": 20, "items": objSchema(map[string]any{"case_id": map[string]any{"type": "integer"}, "provides": strParam("该步实际提供什么"), "consumer": strParam("下一步消费者与待核边界")}, "case_id", "provides", "consumer")}
	payload := objSchema(fields, "title", "state")
	payload["additionalProperties"] = false
	out := []actool.Tool{
		roTool("research_get_overview", "分页读取当前任务的功能、case、链路和业务变更摘要。优先返回 blocked 项，total/next_offset 明确未读部分。账本结构完整不等于安全覆盖，链中步骤已确认也不等于整条利用链已证明。", objSchema(map[string]any{"kind": strParam("可选 feature/case/chain/service_change"), "offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 50}}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			task, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				Kind          string
				Offset, Limit int
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("invalid input"), nil
			}
			if args.Limit == 0 {
				args.Limit = 20
			}
			if args.Limit > 50 {
				return actool.Errorf("limit exceeds 50"), nil
			}
			items, total, err := s.m.pg.ListResearchItems(ctx, task, args.Kind, args.Offset, args.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			summaries := []map[string]any{}
			for _, item := range items {
				summaries = append(summaries, map[string]any{"id": item.ID, "kind": item.Kind, "key": item.Key, "version": item.Version, "title": item.Payload.Title, "reported_state": item.Payload.State, "blocker": item.Payload.Blocker, "resume_condition": item.Payload.ResumeCondition, "next_action": item.Payload.NextAction, "unknowns": item.Payload.Unknowns, "verification_state": item.VerificationState, "verified_steps": item.VerifiedSteps, "total_steps": item.TotalSteps})
			}
			var next any
			if args.Offset+len(items) < total {
				next = args.Offset + len(items)
			}
			return jsonResult(map[string]any{"task_id": task, "items": summaries, "total": total, "offset": args.Offset, "returned": len(items), "next_offset": next, "coverage_note": "结构与工作状态不是漏洞确认或安全覆盖结论", "native_helper_executable": func() string { path, _ := os.Executable(); return path }(), "native_helpers": []string{"-research-helper=sign", "-research-helper=race-fixture"}})
		}),
		roTool("research_get_item", "读取当前任务指定研究记录的完整业务模型、来源、验证分支、链路或恢复计划。", objSchema(map[string]any{"id": map[string]any{"type": "integer", "minimum": 1}}, "id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			task, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct{ ID int64 }
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("invalid input"), nil
			}
			item, err := s.m.pg.ResearchItem(ctx, task, args.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(item)
		}),
	}
	for _, kind := range []string{"feature", "case", "chain", "service_change"} {
		kind := kind
		schema := objSchema(map[string]any{"key": strParam("任务内稳定 key，沿用原记录，不重复建同一 case"), "version": map[string]any{"type": "integer", "minimum": 0, "description": "新建传 0；修改传最近读取的 version，payload 是完整新内容"}, "payload": payload}, "key", "version", "payload")
		schema["additionalProperties"] = false
		out = append(out, wrTool("research_save_"+kind, "保存当前任务的 "+kind+" 研究记录；不执行网络请求、业务操作或恢复动作，不授予漏洞确认。feature 记录 purpose/normal_flow；case 关联 feature_id/hypothesis/expected；chain 关联既有 case steps，不能声明整链 proven；service_change 记录 action/destination/side_effect/rollback_plan，终态需要实际 command_ids 与 observed。blocked 必填 blocker/resume_condition。", schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			task, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				Key     string
				Version int64
				Payload db.ResearchPayload
			}
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&args) != nil {
				return actool.Errorf("invalid research payload"), nil
			}
			item, err := s.m.pg.SaveResearchItem(ctx, task, kind, args.Key, args.Version, args.Payload)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(item)
		}))
	}
	return append(out, s.researchPendingTools()...)
}
func ConfigureResearchWorkflow(pg *db.DB) error {
	if reporter, err := pg.GetAgentByKey("reporter"); err != nil {
		return err
	} else if reporter != nil {
		if current, err := pg.CurrentPrompt(reporter.ID); err == nil && current == agent.ReporterLegacyPrompt {
			if _, err = pg.ResetPromptToDefault(reporter.ID, agent.ReporterDefaultPrompt); err != nil {
				return err
			}
		}
	}
	// Explicitly retired by the user; remove the built-in catalog entry and its
	// skill visibility without touching saved findings or historical tool logs.
	if _, err := pg.Exec("DELETE FROM tools WHERE key='research_report_templates' AND system"); err != nil {
		return err
	}
	if _, err := pg.Exec("DELETE FROM agent_skill_visibility WHERE skill_name='src-report-template'"); err != nil {
		return err
	}
	definitions := append((&Server{}).researchTools(), (&Server{}).auxiliaryTools()...)
	definitions = append(definitions, (&Server{}).identityTools()...)
	for _, definition := range definitions {
		agents := []string{"mainagent", "planner", "worker", "pentest"}
		if definition.Spec().Name == "auth_list_identities" {
			agents = append(agents, "retester", "reporter")
		}
		if definition.Spec().Name == "auth_request" || definition.Spec().Name == "auth_login_identity" || definition.Spec().Name == "auth_verify_identity" || definition.Spec().Name == "auth_browser" || definition.Spec().Name == "auth_wait_for_human" {
			agents = []string{"mainagent", "worker", "pentest", "retester"}
		}
		if definition.Spec().Name == "research_get_overview" || definition.Spec().Name == "research_get_item" {
			agents = append(agents, "retester", "reporter")
		}
		if definition.Spec().Name == "research_list_pending" || definition.Spec().Name == "research_dispatch_pending" {
			agents = []string{"planner", "mainagent"}
		}
		if definition.Spec().Name == "dnslog_observe" {
			agents = []string{"worker", "pentest"}
		}
		if definition.Spec().Name == "export_finding_docx" {
			agents = []string{"reporter"}
		}
		if definition.Spec().Name == "research_get_report_template" || definition.Spec().Name == "prepare_report_template" {
			agents = []string{"reporter"}
		}
		if definition.Spec().Name == "auth_diff_readonly" {
			agents = append(agents, "auth_logic_tester")
		}
		if definition.Spec().Name == "list_api_inventory" {
			agents = append(agents, "auth_logic_tester", "js_analyst")
		}
		if definition.Spec().Name == "start_reverse_proxy" || definition.Spec().Name == "list_reverse_proxies" || definition.Spec().Name == "stop_reverse_proxy" {
			agents = []string{"mainagent", "worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "js_analyst"}
		}
		bindings, _ := json.Marshal(agents)
		schema, _ := json.Marshal(definition.Spec().Parameters)
		if err := pg.SeedTool(definition.Spec().Name, definition.Spec().Description, schema, bindings); err != nil {
			return err
		}
		if definition.Spec().Name == "export_finding_docx" || definition.Spec().Name == "auth_diff_readonly" || definition.Spec().Name == "list_api_inventory" {
			if err := pg.RefreshToolDefaults(definition.Spec().Name, definition.Spec().Description, schema); err != nil {
				return err
			}
		}
	}
	defaultResearchSkills := map[string][]string{
		"research-workflow":    {"mainagent", "planner", "worker", "pentest"},
		"website-analysis":     {"mainagent", "planner", "worker", "pentest"},
		"sql-injection":        {"worker", "pentest"},
		"capture-workflow":     {"worker", "pentest"},
		"ssrf-observation":     {"worker", "pentest"},
		"vulnerability-report": {"reporter"},
		"engagement-mode":      {"auto", "claude_sdk", "mainagent", "planner", "worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester"},
		"web-reverse":          {"worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "js_analyst"},
	}
	for name, roles := range defaultResearchSkills {
		for _, role := range roles {
			if _, err := pg.Exec("INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) SELECT id,$2,true FROM agents WHERE key=$1 ON CONFLICT DO NOTHING", role, name); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Server) researchAPI(w http.ResponseWriter, r *http.Request) {
	task, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || task <= 0 {
		writeErr(w, 400, "invalid task")
		return
	}
	if r.Method == "GET" {
		if r.PathValue("item") != "" {
			id, _ := strconv.ParseInt(r.PathValue("item"), 10, 64)
			item, err := s.m.pg.ResearchItem(r.Context(), task, id)
			if err != nil {
				writeErr(w, 404, "research item not found")
				return
			}
			writeJSON(w, 200, item)
			return
		}
		offset := atoiDefault(r.URL.Query().Get("offset"), 0)
		limit := atoiDefault(r.URL.Query().Get("limit"), 20)
		items, total, err := s.m.pg.ListResearchItems(r.Context(), task, r.URL.Query().Get("kind"), offset, limit)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": total})
		return
	}
	var args struct {
		Key     string
		Version int64
		Payload db.ResearchPayload
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&args) != nil {
		writeErr(w, 400, "invalid research input")
		return
	}
	item, err := s.m.pg.SaveResearchItem(r.Context(), task, r.PathValue("kind"), args.Key, args.Version, args.Payload)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, item)
}
