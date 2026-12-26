package agent

import (
	"context"
	"strings"
	"time"

	"xbai/config"
	session "xbai/session"
	actool "xbai/tool"
)

// leanExecutionEnabled reports whether the host runtime has enabled Lean Mode
// (skipping ceremonial investigation forms, slimming worker tool schemas to a
// direct inline core set without SearchExtraTools round-trips, compressing the
// system prompt, deepening uninterrupted runs, and throttling background
// sidecar LLM loops).
func leanExecutionEnabled(ctx context.Context) bool {
	cfg, err := session.RuntimeConfiguration(ctx)
	return err == nil && cfg != nil && cfg.LeanMode
}

func sandboxProfileFromContext(ctx context.Context) string {
	cfg, err := session.RuntimeConfiguration(ctx)
	if err != nil || cfg == nil {
		return "strict"
	}
	return config.NormalizedSandboxProfile(cfg.Sandbox.Profile)
}

func isLeanWorkerRole(role string) bool {
	switch strings.TrimSpace(role) {
	case "", "worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester":
		return true
	}
	return false
}

// leanExcludedWorkerTools lists ceremonial, low-frequency, or redundant CRUD
// tools dropped from regular execution workers in Lean Mode so wire schemas
// stay small and the model spends its turns on actual target testing.
var leanExcludedWorkerTools = map[string]bool{
	"get_investigation_progress":    true,
	"save_investigation_progress":   true,
	"TodoWrite":                     true,
	"TodoRead":                      true,
	"research_list_pending":         true,
	"research_dispatch_pending":     true,
	"research_get_overview":         true,
	"research_get_item":             true,
	"research_save_feature":         true,
	"research_save_case":            true,
	"research_save_chain":           true,
	"record_intelligence":           true,
	"update_intelligence":           true,
	"update_loot":                   true,
	"import_api_contract":           true,
	"fingerprint_assets":            true,
	"active_discovery":              true,
	"discover_assets":               true,
	"audit_source_leak":             true,
	"analyze_storage_bucket":        true,
	"analyze_controlplane_exposure": true,
	"analyze_cloud_credentials":     true,
	"search_all_worker_traces":      true,
	"get_worker_trace":              true,
	"node_detail":                   true,
	"read_nodes":                    true,
	"orchestration_state":           true,
	"world_model_summary":           true,
	"publish_capability":            true,
	"invalidate_capability":         true,
	"record_assertion":              true,
	"correct_fact":                  true,
	"search_vulns":                  true,
	"get_vuln":                      true,
	"search_recent_critical":        true,
	"get_poc":                       true,
	"component_intel":               true,
	"kb_search":                     true,
	"kb_get":                        true,
	"kb_mark_used":                  true,
	"verify_claim_fresh_eye":        true,
	"capture_status":                true,
	"RunToolPipeline":               true,
	"Sleep":                         true,
	"IndexAttackSurface":            true,
	"list_api_inventory":            true,
	"Skill":                         true,
}

// leanCoreMCPTools are the high-value MCP tools kept directly inline in Lean
// Mode (other deferred MCP tools are dropped rather than folded behind
// SearchExtraTools/ExecuteExtraTool).
var leanCoreMCPTools = map[string]bool{
	"mcp__browser__browser_navigate":         true,
	"mcp__browser__browser_snapshot":         true,
	"mcp__browser__browser_network_requests": true,
	"mcp__browser__browser_evaluate":         true,
	"mcp__browser__browser_click":            true,
	"mcp__browser__browser_type":             true,
	"mcp__browser__browser_take_screenshot":  true,
	"mcp__apitest__authMatrixTest":           true,
	"mcp__apitest__diffResponses":            true,
	"mcp__apitest__fuzzApiEndpoints":         true,
	"mcp__apitest__httpRaw":                  true,
	"mcp__apitest__extractSecrets":           true,
	"mcp__apitest__probeEndpoints":           true,
	"mcp__apitest__graphqlIntrospect":        true,
	"mcp__apitest__jwtDecode":                true,
}

// filterLeanWorkerTools slims a worker's tool list down to its direct inline
// core set and clears SearchExtraTools/ExecuteExtraTool indirection and heavy
// secondary guidance walls while keeping verified identity/loot context intact.
func filterLeanWorkerTools(tools []actool.Tool, def DeferredInfo) ([]actool.Tool, DeferredInfo) {
	deferredSet := make(map[string]bool, len(def.Deferred))
	for _, n := range def.Deferred {
		deferredSet[n] = true
	}
	kept := make([]actool.Tool, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		name := t.Spec().Name
		if leanExcludedWorkerTools[name] {
			continue
		}
		// Keep inline non-MCP tools and high-leverage core MCP tools; drop
		// bulky deferred specialty MCP tools so SearchExtraTools is unnecessary.
		if strings.HasPrefix(name, "mcp__") && !leanCoreMCPTools[name] {
			continue
		}
		if deferredSet[name] && !leanCoreMCPTools[name] && !IsCoreAlwaysVisibleTool(name) {
			continue
		}
		kept = append(kept, t)
	}
	// Clear SearchExtraTools indirection and secondary prose walls; preserve
	// verified target identity, reusable loot, and finding validation note.
	trimmed := DeferredInfo{
		NativeHooks:         def.NativeHooks,
		IdentityGuidance:    def.IdentityGuidance,
		LootContextGuidance: def.LootContextGuidance,
		FindingGuidance:     def.FindingGuidance,
	}
	return kept, trimmed
}

// filterLeanPlannerTools drops ceremonial research_pending ledger tools from
// the planner in Lean Mode so planning stays focused on deep, high-value intents.
func filterLeanPlannerTools(tools []actool.Tool, def DeferredInfo) ([]actool.Tool, DeferredInfo) {
	return dropToolsByName(tools, def,
		"research_list_pending",
		"research_dispatch_pending",
		"research_get_overview",
		"research_get_item",
	)
}

func workerLeanSystemPrefix(proxyAddr, caCert string, sandboxOn bool, profile string) string {
	var b strings.Builder
	b.WriteString(`你是授权渗透测试执行 Agent，围绕当前意图连续深挖到底，验证后将真实产出写回图谱。

【执行原则】
1. 专注深挖：把真实攻击链一次走透（多步脚本直接在 Bash 编写执行），跨意图高价值线索简注于 record_fact。
2. 严控信噪比：禁止上报 CORS、安全头、点击劫持、孤立跳转、弱验证码、Demo 试玩、前端 .js.map、后端仍 401 的空 WAF 绕过、静态启动器壳 XSS、公开素材目录、未实测登录的 HTML 注释凭据、纯版本推断、Self-XSS 及破坏性 SQL 写库（作跳板只写 record_fact）；聚焦越权/IDOR、未授权读写、认证接管、注入/RCE/反序列化、实证 SSRF、核心 Stored/DOM XSS、资金/状态机逻辑、真实服务端密钥/源码泄露。
3. 证据保真：允许公开注册测试；report_finding 与 record_loot 中的密钥/Token/Cookie/口令/PoC/内网地址一律保留原始明文，禁止打码。

【写回规约】
- insert_assets（新资产）；record_fact（传 intent_id，合并为精炼事实+真实命令/关键输出，标 observed/inferred）；
- report_finding（传 intent_id，仅写已真实复现漏洞及完整 PoC/输出）；record_loot（凭据/会话/密钥）；record_reflection（死路/WAF 阻断）。`)

	if caCert != "" {
		b.WriteString("\n\n【流量】命令已注入记录代理与 CA，优先用 traffic_search/traffic_get 复查已抓流量；SPA 页面先用 browser_navigate 渲染再读真实 XHR。")
	} else if proxyAddr != "" {
		b.WriteString("\n\n【代理】命令已注入出口代理环境变量（HTTP_PROXY/HTTPS_PROXY）。")
	}
	if sandboxOn {
		if profile == "workstation" {
			b.WriteString("\n【工作站】可写容器工作站，工作目录 /workspace（支持流式输出、run_in_background 与 shell_open PTY，依赖装入 /workspace/.local），严禁写宿主机绝对路径。")
		} else {
			b.WriteString("\n【容器沙箱】工作目录 /workspace（支持流式输出、run_in_background 与 shell_open PTY），脚本和产物用相对路径写在 /workspace，严禁写宿主机绝对路径。")
		}
	}
	return b.String()
}

const leanSettleWrapUpPrompt = "运行预算即将耗尽，停止新探测。立即把已确认但尚未写回的发现落库（insert_assets / record_fact / report_finding），然后用一句话总结本意图的关键结论。"

func leanWorkerSettlement(clamped bool) *session.Settlement {
	prompt := leanSettleWrapUpPrompt
	if clamped {
		prompt = "任务整体时间已到，停止新探测。立即把已掌握的关键发现落库（insert_assets / record_fact / report_finding），并用一句话总结本意图结论。"
	}
	return &session.Settlement{
		Prompt:        prompt,
		MaxTurns:      3,
		DisabledTools: []string{"Bash"},
	}
}

func leanPlannerSettlement(clamped bool) *session.Settlement {
	prompt := "本轮规划步数即将用尽（之后仍会被唤醒）。请把已想清楚的高价值方向用一次 add_intent 提交，已达成目标调 prove_goal，未想好勿硬凑；做完直接结束。"
	if clamped {
		prompt = "整个任务时间已到，这是最后收尾轮。禁止再派发新意图，立即据已有发现和事实完成 prove_goal 判定后结束。"
	}
	return &session.Settlement{
		Prompt:   prompt,
		MaxTurns: 3,
	}
}

func leanSpinGuardOptions() SpinGuardOptions {
	return SpinGuardOptions{
		TargetProbeBudget: 80,
		RepeatCallLimit:   3,
		BlindMissStreak:   20,
		ReadOnlyTurnLimit: 6,
		RunMissLimit:      24,
		EvidenceTurnLimit: 40,
		EvidenceTimeLimit: 12 * time.Minute,
		LeanMode:          true,
	}
}

func stripPlannerTodoGuidance(body string) string {
	const oldLine = "用 TodoWrite 把整条链记成待办（每步一条），本轮只派\"前置已满足\"的那步（通常第一步），待它产出 fact 后下次唤醒（提示会带上待办清单）再派下一步并把已满足的标 completed。"
	const newLine = "本轮只派\"前置已满足\"的那步（或用 depends_on 串联前置意图 ID），待它产出 fact 后下次唤醒再推进下一步。"
	return strings.ReplaceAll(body, oldLine, newLine)
}

const plannerLeanGuidance = `

【精简深度优先调度（Lean Mode）】
- 深度聚焦、拒绝摊大饼：每轮优先派发 1–2 条**纵深、端到端可执行**的高价值意图；每条意图仅聚焦 **1–3 台已确认的动态应用主机**（单意图 asset_ids 勿超过 6 个，严禁把几十台 CT 子域或静态壳塞进同一条意图做浅层探活）。
- 优先深挖动态后端：已识别出管理后台、业务 API、认证/签名/上传/集成网关等动态后端时，优先连续分配纵深意图把业务逻辑与服务端面测透，不要被大量 0 覆盖静态壳拉走算力。
- 不做表单仪式：不追逐过程验收表格，直接基于 recent_facts / findings 做实质推进或判定目标达成（prove_goal）。`
