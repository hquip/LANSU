package agent

import (
	"context"
	"encoding/json"

	nativeModel "xbai/llm"
	nativePolicy "xbai/permission"
	nativeScope "xbai/scope"
	actool "xbai/tool"
)

// 本文件把「内置工具」从纯代码变成可枚举、可被 DB 覆盖的目录：
//   - BuiltinToolSeeds()：把三个执行 agent 的内置工具集展开成 seed 记录（key +
//     描述 + 参数 schema + 默认绑定的 agent），供服务端开机幂等播种进 tools 表。
//   - ToolResolve 钩子：运行时按 DB 里的 tools 行对已装配的工具做「按 agent 过滤 +
//     覆盖描述/schema + 注入参数默认值」。key/handler 仍在代码层，DB 只改「散文与默认值」。
// handler（Call 行为）永远来自代码——DB 改不了它，只能改模型看到的说明与缺省入参。

// ToolSeed 是一个内置工具的可播种快照：key 即 CoreTool.Name()（与 handler 死绑，
// UI 只读），Desc/Schema 取自代码里的工具定义，Agents 是代码默认把它给了哪些 agent。
type ToolSeed struct {
	Key    string         // = CoreTool.Name()，主键，不可改
	Desc   string         // 顶层描述（可在 UI 覆盖）
	Schema map[string]any // 参数 JSON-Schema（结构只读，description/default 可在 UI 改）
	Agents []string       // 默认绑定的 agent key（worker/planner/mainagent）
}

// builtinToolsByAgent 用一个「只读空壳」ToolSet（nil stores）构造每个执行 agent 的
// 领域工具集。工具构造函数只把闭包塞进 Spec、构造期不解引用 store，所以 nil 安全——
// 这些工具在这里只用来读 Name()/Description()/InputSchema()，绝不 Call。
//
// 刻意【不含】SDK 通用工具 actool.DefaultTools()（Read/Write/Edit/MultiEdit/LS/Glob/
// Grep/Bash）：它们每个 agent 都固定拥有、没有「绑定到谁」的取舍，且说明大多在 Prompt()
// 里（本表只覆盖 Description()，会造成半覆盖误导）。不 seed → 无 DB 行 → ToolResolve
// 原样放行、不覆盖，行为与从前一致。只有 lansu 自己的领域工具入表可管。
func builtinToolsByAgent() map[string][]actool.Tool {
	ts := NewToolSet(nil, "")
	return map[string][]actool.Tool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    append(append(append(ts.WorkerTools(), investigationToolSeeds()...), ts.DAPTools()...), ts.LSPTools()...),
		// goals（目标拆解器）默认绑 set_goals + set_constraints：靠它们把拆出的目标、
		// 抽出的操作约束写进库。与 mainagent 共用同一受管工具，web 端可改描述/schema、按 agent 勾选。
		"goals": {ts.setGoals(), ts.setConstraints()},
		// auto 默认绑漏洞上报 + 资产管理工具，其他域工具可在 UI 按需勾选。
		// 新库由此 seed 写入；老库由 seedAutoDefaultBindings 迁移。
		"auto": {ts.addFinding(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies(), ts.discoverAssets()},
		// asset_mapper 只读资产库，供资产梳理和拓扑解释使用。
		"asset_mapper": {ts.listAssets(), ts.listCompanies()},
		// pentest（独立渗透 agent）默认绑：查资产 / 插资产 / 报漏洞 / 查漏洞 / 查企业 / 漏洞情报 / 知识库 / 世界模型。
		// 新库由此 seed 写入；老库由 seedWorldModelToolBindings 补齐增量绑定。
		"pentest":           {ts.listAssets(), ts.insertAssets(), ts.addFinding(), ts.listFindings(), ts.listCompanies(), ts.recordSourceSink(), ts.recordSourceSinkResult(), ts.batchProbe(), ts.activeDiscovery(), ts.discoverAssets(), ts.searchVulns(), ts.getVuln(), ts.searchRecentCritical(), ts.getPoc(), ts.componentIntel(), ts.kbSearch(), ts.kbGet(), ts.kbMarkUsed(), ts.worldModelSummary()},
		"auth_logic_tester": attackSpecialistDomainTools(ts),
		"injection_tester":  attackSpecialistDomainTools(ts),
		"client_xss_tester": attackSpecialistDomainTools(ts),
		"js_analyst":        specialistDomainTools(ts),
		"component_analyst": append(specialistDomainTools(ts), ts.searchVulns(), ts.getVuln(), ts.searchRecentCritical(), ts.componentIntel(), ts.kbSearch(), ts.kbGet()),
	}
}

func attackSpecialistDomainTools(ts *ToolSet) []actool.Tool {
	return append(
		append([]actool.Tool{}, ts.WorkerTools()...),
		investigationToolSeeds()...,
	)
}

func specialistDomainTools(ts *ToolSet) []actool.Tool {
	allowed := map[string]bool{"record_fact": true, "record_reflection": true, "list_assets": true, "list_findings": true, "node_detail": true, "get_worker_trace": true, "search_all_worker_traces": true}
	tools := []actool.Tool{}
	for _, tool := range append(ts.WorkerTools(), investigationToolSeeds()...) {
		if allowed[tool.Spec().Name] || tool.Spec().Name == "get_investigation_progress" || tool.Spec().Name == "save_investigation_progress" {
			tools = append(tools, tool)
		}
	}
	tools = append(tools, ts.recordSourceSink())
	return tools
}

// defaultUnbound：这些 system 工具会照常入目录（web 端可见、可手动按 agent 勾选），但
// 默认【不绑任何 agent】——ToolResolve 对空绑定的工具对所有 agent 一律丢弃,须显式 opt-in。
// 之所以仍留在某个 agent 的 base 工具集里(如 goal_met 在 PlannerTools):一是让 seed 能
// 构造它拿到 desc/schema,二是用户手动绑回后运行时 base 里有它、ToolResolve 才留得住。
//
// goal_met：绕过逐个 prove_goal、直接从全局宣布【整个任务完成】,权重大且有误判风险,又与
// 「prove_goal 标记最后一个目标 → 自动收官」重复,故默认不给任何 agent,需要时再手动绑。
// dap_session_* / lsp_*：原生 DAP 调试器与 LSP 代码智能工具（白盒审计、动态复现与
// 二进制逆向专用），纯 Web 渗透默认不占上下文，可在「工具管理」按需一键勾选启用。
var defaultUnbound = map[string]bool{
	"goal_met":            true,
	"dap_session_start":   true,
	"dap_session_request": true,
	"dap_session_inspect": true,
	"dap_session_events":  true,
	"dap_session_stop":    true,
	"dap_session_list":    true,
	"lsp_session_start":   true,
	"lsp_session_request": true,
	"lsp_session_stop":    true,
	"lsp_session_list":    true,
	"lsp_request":         true,
}

// BuiltinToolSeeds 把各 agent 的内置工具集去重合并成 seed 列表：同名工具（如 list_assets
// 多个 agent 都有）合成一条，Agents 取并集；defaultUnbound 里的工具则强制绑定为空。
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "asset_mapper", "pentest", "js_analyst", "component_analyst"}

	type acc struct {
		tool   actool.Tool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Spec().Name]
			if !ok {
				a = &acc{tool: t}
				m[t.Spec().Name] = a
				keys = append(keys, t.Spec().Name)
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{} // 入目录、可手动绑，但默认不给任何 agent（存 [] 而非 null，与其它工具一致）
		}
		if k == "audit_source_leak" || k == "analyze_storage_bucket" || k == "analyze_controlplane_exposure" || k == "analyze_cloud_credentials" {
			agents = []string{"auth_logic_tester"}
		}
		out = append(out, ToolSeed{
			Key:    k,
			Desc:   a.tool.Spec().Description,
			Schema: a.tool.Spec().Parameters,
			Agents: agents,
		})
	}
	return out
}

// ToolResolve, if set, post-processes an agent's fully-assembled tool list against
// the DB tools table: it drops tools not bound to this agent (or globally disabled)
// and wraps the rest so the model sees the DB-overridden description/schema and
// 缺省入参 get injected. Tools with no matching DB row (MCP/skill/host tools like
// traffic) pass through untouched. nil = tools unchanged. Wired in server/assembly.go.
var ToolResolve func(ctx context.Context, agentKey string, tools []actool.Tool) []actool.Tool

// DecorateTool wraps t so Description()/InputSchema() report the DB overrides and
// Call() injects scalar parameter defaults (from schema's "default" props) whenever
// the model omitted them. Name/Prompt/permission/scheduler flags delegate to t, so
// the tool's identity and handler are unchanged. Empty desc/schema fall back to t's.
func DecorateTool(t actool.Tool, desc string, schema map[string]any) actool.Tool {
	hasDesc := desc != ""
	if !hasDesc {
		desc = t.Spec().Description
	}
	hasSchema := len(schema) > 0
	if !hasSchema {
		schema = t.Spec().Parameters
	}
	return &overriddenTool{Tool: t, desc: desc, schema: schema, hasDesc: hasDesc, hasSchema: hasSchema}
}

// overriddenTool is a CoreTool decorator: it embeds the original (so all behavioral
// methods — Prompt/IsReadOnly/IsConcurrencySafe/CheckPermissions/Name — delegate)
// and overrides only the model-facing description/schema plus default injection.
type overriddenTool struct {
	actool.Tool
	desc      string
	schema    map[string]any
	hasDesc   bool
	hasSchema bool
}

func (o *overriddenTool) Unwrap() actool.Tool { return o.Tool }

func (o *overriddenTool) Description() string         { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any { return o.schema }

func (o *overriddenTool) ExecuteApplication(ctx context.Context, in json.RawMessage, tc *actool.ExecutionContext) (actool.Result, error) {
	return actool.CallResult(ctx, o.Tool, injectDefaults(in, o.schema), tc)
}

// injectDefaults fills scalar parameter defaults declared in the (possibly edited)
// schema into the input JSON whenever the model omitted the field or left it empty/
// null. Structure (names/types/required) is untouched — only缺省值 are merged in.
func injectDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in // non-object input: don't touch it
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// scalarDefaults extracts properties[k]["default"] for scalar params (string/
// integer/number/boolean). Array/object defaults are skipped: merging them is
// ambiguous and not worth the surprise.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		dv, ok := p["default"]
		if !ok || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	return s == "null" || s == `""`
}
func (o *overriddenTool) Call(ctx context.Context, args string, sc nativeScope.Scope) (string, error) {
	return actool.ExecuteHandler(ctx, args, sc, o.ExecuteApplication)
}
func (t *overriddenTool) Spec() nativeModel.ToolSpec {
	spec := t.Tool.Spec()
	spec.Description = t.Description()
	spec.Parameters = t.InputSchema()
	return spec
}
func (t *overriddenTool) ResolveSpec(ctx context.Context) (nativeModel.ToolSpec, error) {
	if t.hasSchema {
		return t.Spec(), nil
	}
	spec, err := actool.ResolveSpec(ctx, t.Tool)
	if err != nil {
		return nativeModel.ToolSpec{}, err
	}
	if t.hasDesc {
		spec.Description = t.desc
	}
	return spec, nil
}
func (t *overriddenTool) EffectsFor(args string) nativePolicy.Effects {
	return actool.ToolEffects(t.Tool, args)
}
func (t *overriddenTool) IsConcurrencySafe(args string) bool {
	return actool.ConcurrencySafe(t.Tool, args)
}
func (t *overriddenTool) Inspect(ctx context.Context, args string, pc nativePolicy.PolicyContext) nativePolicy.CheckResult {
	return actool.Inspect(ctx, t.Tool, args, pc)
}

func (o *overriddenTool) PrepareArguments(args string) (string, error) {
	return string(injectDefaults(json.RawMessage(args), o.schema)), nil
}

// PreflightArguments applies only trusted scalar defaults, without executing
// a handler, policy callback or any side effect.
func (o *overriddenTool) PreflightArguments(args string) (string, error) {
	return o.PrepareArguments(args)
}
func (o *overriddenTool) AcceptsRawInput() bool { return actool.AcceptsRawInput(o.Tool) }
