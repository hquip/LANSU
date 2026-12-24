package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"sync"

	"lansu/agent"
	"lansu/capture"
	"lansu/db"
	"lansu/traffic"
	"xbai/hook"
	"xbai/skill"
	actool "xbai/tool"
)

// wireAgentAugment connects the PG agent_visibility table into the agent runtime:
// an agent's visible skills are loaded from the filesystem and packed into one
// Skill meta-tool; its visible stdio MCP servers are spawned and expanded to
// mcp__server__tool. skillDir is the root directory of all skill subdirectories.
// hostTools, if set, returns runtime host tools (currently the traffic tools when
// capture is on) to add to EVERY agent's base list — the DB tools table then
// filters them per-agent binding. Empty/nil → no host tools this run (capture off).
func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.Tool, map[string][]string), owners ...*Server) {
	if len(owners) > 0 && owners[0] != nil {
		owner := owners[0]
		agent.EscalateAfterStepResolver = owner.metacognitiveEscalationStep
	}
	agent.ToolAugment = func(ctx context.Context, agentKey string) ([]actool.Tool, agent.DeferredInfo, func()) {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return nil, agent.DeferredInfo{}, nil
		}
		var extra []actool.Tool

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		var routedNames []string
		preRouteGated := map[string]bool{}
		if names, _ := pg.AgentSkillNames(a.ID); len(names) > 0 {
			if allReg, err := skill.Load(skillDir); err == nil && allReg != nil {
				// On-demand routing: for an execution-agent run (a worker on a task
				// intent), narrow the operator-permitted skills to the ones relevant
				// to the current endpoint and still-uncovered vulnerability domains,
				// Skill routing may subset the permitted set for task execution intents.
				// Track all pre-routing skill-gated MCPs so routing out a skill never
				// accidentally promotes its gated MCP to globally unlocked.
				preRouteReg := allReg.SelectDirectories(names)
				routed := names
				if info := agent.RunInfoFrom(ctx); info.TaskID > 0 && info.IntentID > 0 &&
					db.IsTaskExecutionAgent(a.Key) && len(owners) > 0 && owners[0] != nil {
					routed = routeVisibleSkills(pg, owners[0].m.Assets(), info.TaskID, names)
				}
				reg = allReg.SelectDirectories(routed)
				routedNames = routed
				if len(reg.All()) == 0 && len(routed) != len(names) {
					// Routing eliminated everything (stale/empty signals): fall back
					// to the full permitted set rather than running with no skills.
					reg = preRouteReg
				}
				if len(reg.All()) == 0 {
					reg = nil
				}
				if preRouteReg != nil {
					for _, s := range preRouteReg.All() {
						for _, srv := range skill.MCPNames(s) {
							preRouteGated[srv] = true
						}
					}
				}
			}
		}
		// A server named by any visible skill's `mcps:` is skill-gated: its tools
		// are deferred + locked (not in the global block) until that skill loads.
		gated := map[string]bool{}
		if reg != nil {
			for _, s := range reg.All() {
				for _, srv := range skill.MCPNames(s) {
					gated[srv] = true
				}
			}
		}

		// --- mcp: connect enabled servers that are directly visible to this agent
		// OR skill-gated (named in a visible skill's mcps field). Directly-visible
		// and NOT gated → global (unlocked from session start). Skill-gated →
		// deferred until that skill is invoked (regardless of direct visibility).
		//
		// Fast path: when mcp_tools_cache already holds a server's tool names &
		// descriptions, expose lazyMCPTool proxies with zero startup subprocess
		// spawn; the backing MCP server connects on first SearchExtraTools match,
		// ExecuteExtraTool/Call, or background Warmup when its gating Skill loads.
		// Uncached servers fall back to parallel eager connect and populate cache.
		var closers []io.Closer
		serverTools := map[string][]string{} // server name → its tool names
		lazyByName := map[string]*lazyMCPServer{}
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		{
			mcpIDs, _ := pg.AgentVisible(a.ID, "mcp")
			want := idSet(mcpIDs)
			all, _ := pg.ListMCP()
			type preparedMCP struct {
				row           *db.MCPServer
				directVisible bool
				skillGated    bool
				cached        []db.MCPTool
			}
			var eager []*preparedMCP
			var lazyList []*preparedMCP
			for _, m := range all {
				if agent.MaterialAnalysis(ctx) {
					continue
				}
				if !m.Enabled || agentKey == "auto" || agentKey == db.C2AgentKey || agent.TaskEvidenceReviewID(ctx) > 0 || agent.BusinessNoNetwork(ctx) {
					continue
				}
				directVisible := want[m.ID]
				skillGated := gated[m.Name]
				coreDirectUnlock := directVisible && isDirectlyUnlockedCoreMCP(agentKey, m.Name)
				if preRouteGated[m.Name] && !skillGated && !coreDirectUnlock {
					// Routing excluded every skill that gates this MCP; never promote a
					// skill-gated server to globally unlocked just because its skill was
					// routed out for this intent (except explicitly directVisible core
					// execution MCPs like browser/apitest whose per-tool DB bindings
					// remain strictly enforced by ToolResolve & apiTestToolVisible).
					continue
				}
				if !directVisible && !skillGated {
					continue // neither directly visible nor referenced by a visible skill
				}
				prepared, prepareErr := prepareAPITestContext(ctx, pg, m, agentKey)
				if prepareErr != nil {
					log.Printf("[apitest] context unavailable: %v", prepareErr)
					continue
				}
				m = prepared
				if len(owners) > 0 && owners[0] != nil && agent.RunInfoFrom(ctx).TaskID > 0 {
					proxy, cert := owners[0].taskProxy(strconv.FormatInt(agent.RunInfoFrom(ctx).TaskID, 10))
					if m.Name == browserMCPName {
						copy := *m
						m = &copy
						args := stripProxyArgs(decodeStrSlice(m.Args))
						env := decodeStrMap(m.Env)
						if proxy != "" {
							args = append(args, "--proxy-server", proxy)
						}
						if cert != "" {
							env["NODE_EXTRA_CA_CERTS"] = cert
						}
						m.Args = encodeJSON(args)
						m.Env = encodeJSON(env)
					}
				}
				if m.Name == "apitest" && len(owners) > 0 && owners[0] != nil {
					env := jsonStrMap(m.Env)
					if env == nil {
						env = map[string]string{}
					}
					proxy, cert := owners[0].m.ProxyAddr(), owners[0].m.ProxyCACert()
					if taskID := agent.RunInfoFrom(ctx).TaskID; taskID > 0 {
						proxy, cert = owners[0].taskProxy(strconv.FormatInt(taskID, 10))
					}
					env["LANSU_IDENTITY_PROXY"] = proxy
					env["LANSU_IDENTITY_CA"] = cert
					m.Env, _ = json.Marshal(env)
				}
				cached, _ := pg.MCPToolsDetailed(m.ID)
				entry := &preparedMCP{row: m, directVisible: directVisible, skillGated: skillGated, cached: cached}
				if len(cached) > 0 {
					lazyList = append(lazyList, entry)
				} else {
					eager = append(eager, entry)
				}
			}

			registerMCPTool := func(entry *preparedMCP, t actool.Tool) {
				name := t.Spec().Name
				if !apiTestToolVisible(entry.row, name) {
					return
				}
				// Playwright exposes the screenshot capability as a separate tool. Keep
				// it opt-in so a normal browser MCP session does not unexpectedly send
				// image payloads to the model or consume extra tokens.
				if entry.row.Name == browserMCPName && isBrowserScreenshotTool(name) &&
					(agentKey != "reporter" || !pg.GetBool(settingBrowserScreenshot, false)) {
					return
				}
				if len(owners) > 0 && owners[0] != nil {
					t = wrapIdentityMCPTool(owners[0], agent.RunInfoFrom(ctx).TaskID, t)
				}
				extra = append(extra, t)
				serverTools[entry.row.Name] = append(serverTools[entry.row.Name], name)
				if entry.directVisible && isPromotedInlineMCPTool(agentKey, entry.row.Name, name, mcpToolHasCachedSchema(t)) {
					// Directly-authorized core APITest / Browser tools with full JSON
					// schemas stay inline as first-class tools instead of burying them
					// behind SearchExtraTools/ExecuteExtraTool. Backing MCP servers still
					// stay lazy and dial only on the first actual Call().
					globalSet[name] = true
					return
				}
				allNames = append(allNames, name)
				if entry.directVisible && (!entry.skillGated || isDirectlyUnlockedCoreMCP(agentKey, entry.row.Name)) {
					// directly visible and not gated (or directly-authorized core execution
					// MCP like browser/apitest) → available from session start
					globalNames = append(globalNames, name)
					globalSet[name] = true
				}
				// skill-gated tools stay out of globalNames; unlocked via unlockSkill()
			}

			for _, entry := range lazyList {
				lazySrv := newLazyMCPServer(entry.row, nil)
				if entry.row.ID > 0 {
					srvID := entry.row.ID
					lazySrv.onDiscovered = func(ts []actool.Tool) {
						items := make([]db.MCPTool, 0, len(ts))
						for _, tool := range ts {
							spec := tool.Spec()
							var rawSchema json.RawMessage
							if len(spec.Parameters) > 0 {
								if b, err := json.Marshal(spec.Parameters); err == nil {
									rawSchema = b
								}
							}
							items = append(items, db.MCPTool{Name: spec.Name, Description: spec.Description, Schema: rawSchema})
						}
						if len(items) > 0 {
							_ = pg.SaveMCPTools(srvID, items)
						}
					}
				}
				closers = append(closers, lazySrv)
				lazyByName[entry.row.Name] = lazySrv
				for _, item := range entry.cached {
					registerMCPTool(entry, &lazyMCPTool{srv: lazySrv, name: item.Name, desc: item.Description, params: decodeMCPToolSchema(item.Schema)})
				}
			}

			if len(eager) > 0 {
				type eagerResult struct {
					cl    mcpClient
					tools []actool.Tool
					err   error
					stage string
				}
				results := make([]eagerResult, len(eager))
				var wg sync.WaitGroup
				for i, entry := range eager {
					wg.Add(1)
					go func(idx int, e *preparedMCP) {
						defer wg.Done()
						cl, cerr := connectMCP(ctx, e.row)
						if cerr != nil {
							results[idx] = eagerResult{err: cerr, stage: "连接失败"}
							return
						}
						ts, lerr := cl.Tools(ctx)
						if lerr != nil {
							_ = cl.Close()
							results[idx] = eagerResult{err: lerr, stage: "tools/list 失败"}
							return
						}
						results[idx] = eagerResult{cl: cl, tools: ts}
					}(i, entry)
				}
				wg.Wait()
				for i, entry := range eager {
					res := results[i]
					if res.err != nil {
						log.Printf("[mcp] %s %s: %v", entry.row.Name, res.stage, res.err)
						continue
					}
					closers = append(closers, res.cl)
					cacheItems := make([]db.MCPTool, 0, len(res.tools))
					for _, t := range res.tools {
						spec := t.Spec()
						var rawSchema json.RawMessage
						if len(spec.Parameters) > 0 {
							if b, mErr := json.Marshal(spec.Parameters); mErr == nil {
								rawSchema = b
							}
						}
						cacheItems = append(cacheItems, db.MCPTool{Name: spec.Name, Description: spec.Description, Schema: rawSchema})
						registerMCPTool(entry, t)
					}
					if len(cacheItems) > 0 && entry.row.ID > 0 {
						go func(serverID int64, items []db.MCPTool) {
							_ = pg.SaveMCPTools(serverID, items)
						}(entry.row.ID, cacheItems)
					}
				}
			}
		}

		// Shared call-gate: global MCP tools are unlocked from the start; skill-gated
		// ones are unlocked when their skill loads (or replayed from history — C2).
		unlock := actool.NewUnlockSet(globalNames...)
		unlockSkill := func(skillName string) {
			if reg == nil {
				return
			}
			if s, ok := reg.Lookup(skillName); ok {
				for _, srv := range skill.MCPNames(s) {
					unlock.Add(serverTools[srv]...)
				}
			}
		}

		// Skill meta-tool: on load, unlock the skill's MCPs, kick off non-blocking
		// warmup for any lazy backing servers, and reveal their names (the ones not
		// already in the global block).
		if reg != nil {
			onInvoke := func(s skill.Skill) string {
				unlockSkill(s.Name)
				var reveal []string
				for _, srv := range skill.MCPNames(s) {
					if ls := lazyByName[srv]; ls != nil {
						ls.Warmup()
					}
					for _, n := range serverTools[srv] {
						if !globalSet[n] {
							reveal = append(reveal, n)
						}
					}
				}
				return actool.RenderDeferredToolsBlock(reveal)
			}
			// Attribution for the usage ledger: ToolAugment only gets (ctx, agentKey),
			// so the run's task/session ids ride in on the ctx (agent.RunInfo). Read it
			// once here — this closure is rebuilt per run, so the captured value always
			// belongs to this run.
			extra = append(extra, meterSkillTool(skill.InvocationTool(reg, onInvoke), pg, reg, a.Key, agent.RunInfoFrom(ctx)))
		}

		// host tools (traffic / orchestration / custom) — added to every agent's base;
		// ToolResolve then keeps them only for agents the tool is bound to. Custom
		// tools flagged deferred contribute their names to the deferred wiring so
		// their schema is withheld (SearchExtraTools/ExecuteExtraTool), same as MCP.
		if hostTools != nil {
			ht, deferredBinds := hostTools()
			selected := make([]actool.Tool, 0, len(ht))
			for _, tool := range ht {
				name := tool.Spec().Name
				if strings.HasPrefix(name, "c2_lab_") && (len(owners) == 0 || owners[0] == nil || !owners[0].c2Available()) {
					continue
				}
				if name == "request_task_analysis" || name == "list_task_analysis_materials" || name == "get_task_analysis_result" || name == "get_task_analysis_results" || name == "get_task_delivery" || name == "request_task_step" || name == "get_requested_task_step" {
					info := agent.RunInfoFrom(ctx)
					if len(owners) == 0 || owners[0] == nil || info.TaskID <= 0 || info.IntentID <= 0 || (agentKey != "worker" && agentKey != "pentest") {
						continue
					}
					row, err := pg.AgentTaskRun(info.TaskID)
					if err != nil || row == nil || !row.ExecutorAnalysisEnabled {
						continue
					}
					if (name == "request_task_step" || name == "get_requested_task_step") && !row.WorkflowEnabled {
						continue
					}
				}
				selected = append(selected, tool)
			}
			ht = selected
			extra = append(extra, ht...)
			if len(owners) > 0 && owners[0] != nil && owners[0].m.traffic != nil && !owners[0].m.TrafficEnabled() {
				readExisting := agentKey == "js_analyst" || agentKey == "component_analyst"
				if taskID := captureAgentTaskID(ctx); taskID > 0 {
					if bindings, err := owners[0].m.traffic.CaptureBindings(taskID); err == nil && len(bindings) > 0 {
						readExisting = true
					}
					if role := owners[0].taskExecutionAgent(fmt.Sprint(taskID)); role == "js_analyst" || role == "component_analyst" {
						readExisting = true
					}
				}
				if readExisting {
					extra = append(extra, owners[0].m.traffic.Tools()...)
				}
			}
			for name, boundAgents := range deferredBinds {
				if !contains(boundAgents, a.Key) || agent.IsCoreAlwaysVisibleTool(name) {
					continue // only defer non-core names this agent is actually bound to
				}
				allNames = append(allNames, name)       // schema withheld from the prompt
				globalNames = append(globalNames, name) // advertised in the deferred block
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name) // global deferred → callable from the start
				}
			}
			// Also withhold schemas of low-frequency specialty built-in host tools
			// AND bulky domain tools from ToolSet for generalist agents (saving
			// thousands of schema tokens per turn) while keeping them unlocked and
			// discoverable via SearchExtraTools. Unregistered names are pruned
			// downstream by agent.filterDeferredByTools.
			for _, name := range append(autoDeferredBuiltinHostTools(a.Key, ht), autoDeferredDomainToolNames(a.Key)...) {
				if globalSet[name] {
					continue
				}
				allNames = append(allNames, name)
				globalNames = append(globalNames, name)
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name)
				}
			}
		}

		cleanup := func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		if reg != nil {
			if _, ok := reg.Lookup("asset-intelligence"); ok && (len(serverTools["assetx"]) > 0 || len(serverTools["cehui"]) > 0) {
				def.ReconGuidance = "\n\n【资产信息收集】域名/子域/IP/端口/服务指纹优先加载 Skill(name=asset-intelligence)，先查询 AssetX 自有资产，再用 cehui 的合适引擎补充。结果保留来源和观测时间、写回当前任务资产；索引记录不是实时存活或漏洞证明。未连接、权限不足、分页未结束不能编造完成。拿到响应头/Cookie/正文/favicon 后先用 fingerprint_assets 做确定性指纹，把返回的 memory_tags 传给 query_memory 检索同技术栈经验，并按 suggested_templates 精准验证低噪已知漏洞，别盲扫；LLM 算力留给业务与逻辑漏洞。"
			}
			if _, ok := reg.Lookup("research-workflow"); ok {
				def.ResearchGuidance = "\n\n【研究工作流】任务涉及安全研究或审计时先按需加载 Skill(name=research-workflow)，再读取 research_get_overview 的当前进度；普通对话或软件维护不因此启动探测。使用 research_* 保存功能、case、链路和恢复事项，调度继续使用 add_intent，事实和资产仍用现有工具；不得执行旧 ledger-write 命令，不以记录状态代替漏洞确认或覆盖证明。未知和受阻项如实保留，不为凑漏洞数量扩大任务。"
			}
		}
		// --- auto-inject matching Skill playbook(s) + reusable loot into the
		// agent's DYNAMIC prompt tail (see skill_inject.go). Skills are drawn only
		// from the already-routed permitted set and loot only from the same-task,
		// asset-gated DerivePivotCandidates (labels/rationale, never raw secrets),
		// so this widens no authorization. Best-effort: any failure degrades to no
		// injection. Applies to planner runs and task-execution worker intents. ---
		if info := agent.RunInfoFrom(ctx); info.TaskID > 0 && len(owners) > 0 && owners[0] != nil &&
			(agentKey == "planner" || (db.IsTaskExecutionAgent(a.Key) && info.IntentID > 0)) {
			var assets *db.AssetStore
			if owners[0].m != nil {
				assets = owners[0].m.Assets()
			}
			var rin routeInputs
			if agentKey == "planner" {
				rin = gatherRouteInputs(pg, assets, info.TaskID, routedNames)
			} else {
				// Anchored worker: match ONLY on the intent's own target assets so a
				// playbook relevant to an unrelated task asset is never auto-injected.
				rin = gatherIntentRouteInputs(pg, assets, info.TaskID, info.ExplorationID, info.IntentID, routedNames)
			}
			if reg != nil {
				maxSkills, capBytes := 1, 8000
				if agentKey == "planner" {
					maxSkills, capBytes = 2, 3000
				}
				if block, rendered := renderSkillPlaybookBlock(reg, selectInjectSkills(rin, maxSkills), capBytes); block != "" {
					def.SkillPlaybookGuidance = block
					// Reflect auto-mounted playbooks in skill_usage (so they are not
					// counted as idle). Best-effort; never fail augmentation on this.
					for _, name := range rendered {
						_ = pg.InsertSkillUsage(&db.SkillUsage{
							Skill:         name,
							AgentKey:      agentKey,
							TaskID:        info.TaskID,
							ExplorationID: info.ExplorationID,
							IntentID:      info.IntentID,
							SessionID:     info.SessionID,
							Found:         true,
							AutoInjected:  true,
						})
					}
				}
			}
			// Loot context stays behind the same task-intelligence flag as the loot tools.
			if pg.GetBool(db.SettingTaskIntelligence, false) {
				if cands, err := pg.DerivePivotCandidates(ctx, info.TaskID); err == nil {
					def.LootContextGuidance = renderLootGuidanceBlock(cands, 15, agentKey == "planner")
				}
			}
		}
		if len(owners) > 0 && owners[0] != nil {
			evoTools, evoHooks, evoGuidance := owners[0].augmentEvolution(ctx, agentKey)
			if len(evoTools) > 0 {
				extra = append(extra, evoTools...)
			}
			if evoHooks != nil {
				def.NativeHooks = hook.Compose(def.NativeHooks, evoHooks)
			}
			if evoGuidance != "" {
				def.MemoryGuidance += evoGuidance
			}
		}
		return extra, def, cleanup
	}
}

// autoDeferredBuiltinHostTools withholds schemas of low-frequency specialty
// built-in host tools for generalist agents so they are discovered on demand
// via SearchExtraTools instead of consuming thousands of prompt tokens every turn.
func autoDeferredBuiltinHostTools(agentKey string, tools []actool.Tool) []string {
	switch agentKey {
	case "auto":
		var out []string
		for _, t := range tools {
			switch t.Spec().Name {
			case "create_skill", "update_skill_file",
				"create_custom_tool", "update_custom_tool",
				"create_mcp", "update_mcp",
				"delete_assets_by_host", "list_llm_profiles",
				"capture_status", "spawn_task",
				"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
				"get_task_node_detail", "update_finding_report",
				"get_finding_traffic", "bind_finding_traffic":
				out = append(out, t.Spec().Name)
			}
		}
		return dropCoreAlwaysVisible(out)
	case "chat", "pentest", "worker", "planner", "mainagent",
		"auth_logic_tester", "injection_tester", "client_xss_tester":
	default:
		return nil
	}
	var out []string
	for _, t := range tools {
		name := t.Spec().Name
		switch {
		case strings.HasPrefix(name, "wxapkg_"),
			strings.HasPrefix(name, "android_"),
			strings.HasPrefix(name, "commit_intel_"),
			strings.HasPrefix(name, "archive_"),
			strings.HasPrefix(name, "repeater_"),
			strings.HasPrefix(name, "capture_"),
			strings.HasPrefix(name, "research_"),
			name == "start_reverse_proxy",
			name == "list_reverse_proxies",
			name == "stop_reverse_proxy",
			name == "import_api_contract",
			name == "search_vulns",
			name == "search_recent_critical",
			name == "get_vuln",
			name == "get_poc",
			name == "auth_browser",
			name == "auth_wait_for_human",
			name == "get_worker_trace",
			name == "search_all_worker_traces",
			name == "get_finding_traffic",
			name == "analyze_storage_bucket",
			name == "analyze_cloud_credentials",
			name == "analyze_controlplane_exposure",
			name == "bucket_probe",
			name == "cloud_credential_audit",
			name == "controlplane_audit":
			out = append(out, name)
		case (name == "oast_register" || name == "oast_poll" || name == "dnslog_observe") &&
			agentKey != "injection_tester":
			out = append(out, name)
		}
	}
	return dropCoreAlwaysVisible(out)
}

// autoDeferredDomainToolNames lists low-frequency, large-schema domain tools
// owned by agent.ToolSet (not present in Server.hostTools) that should be
// withheld from inline wire schemas and loaded on demand via SearchExtraTools.
func autoDeferredDomainToolNames(agentKey string) []string {
	switch agentKey {
	case "chat", "pentest", "worker", "planner", "mainagent",
		"auth_logic_tester", "injection_tester", "client_xss_tester":
		return dropCoreAlwaysVisible([]string{
			"import_api_contract",
			"search_vulns",
			"search_recent_critical",
			"get_vuln",
			"get_poc",
			"get_worker_trace",
			"search_all_worker_traces",
			"analyze_storage_bucket",
			"analyze_cloud_credentials",
			"analyze_controlplane_exposure",
		})
	default:
		return nil
	}
}

// dropCoreAlwaysVisible strips high-frequency core tools (agent.CoreAlwaysVisibleTools)
// from a to-be-deferred name list so they always keep an inline wire schema instead of
// being withheld behind SearchExtraTools/ExecuteExtraTool.
func dropCoreAlwaysVisible(names []string) []string {
	out := names[:0]
	for _, n := range names {
		if agent.IsCoreAlwaysVisibleTool(n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// isDirectlyUnlockedCoreMCP reports whether an explicitly admin-enabled
// (directVisible) core execution MCP server should stay unlocked from Turn 0
// for execution roles instead of being hidden behind a Skill(...) pre-step.
// Per-tool DB bindings (ToolResolve) and apiTestToolVisible still enforce
// strict least-privilege authorization.
func isDirectlyUnlockedCoreMCP(agentKey, serverName string) bool {
	if serverName != browserMCPName && serverName != "apitest" {
		return false
	}
	switch agentKey {
	case "worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester":
		return true
	}
	return false
}

// promotedInlineAPITestTools lists high-leverage structured API verification
// tools whose full JSON schemas are already seeded in the DB tools table by
// ConfigureAPITest (so ToolResolve restores full inline schemas without eager
// subprocess spawn). Keeping these inline eliminates the 2-step SearchExtraTools
// + ExecuteExtraTool friction that caused workers to fall back to ad-hoc curl.
var promotedInlineAPITestTools = map[string]bool{
	"mcp__apitest__authMatrixTest":    true,
	"mcp__apitest__diffResponses":     true,
	"mcp__apitest__fuzzApiEndpoints":  true,
	"mcp__apitest__httpRaw":           true,
	"mcp__apitest__extractSecrets":    true,
	"mcp__apitest__probeEndpoints":    true,
	"mcp__apitest__graphqlIntrospect": true,
	"mcp__apitest__jwtDecode":         true,
}

// promotedInlineBrowserTools lists the 4 core Playwright browser actions for
// SPA rendering and XHR capture. They are promoted inline only when their real
// parameter schema has been cached in mcp_tools_cache.schema, preserving zero
// startup Chromium overhead while removing SearchExtraTools indirection.
var promotedInlineBrowserTools = map[string]bool{
	"mcp__browser__browser_navigate":         true,
	"mcp__browser__browser_snapshot":         true,
	"mcp__browser__browser_network_requests": true,
	"mcp__browser__browser_evaluate":         true,
}

func isPromotedInlineMCPTool(agentKey, serverName, toolName string, hasSchema bool) bool {
	if !isDirectlyUnlockedCoreMCP(agentKey, serverName) {
		return false
	}
	switch serverName {
	case "apitest":
		return promotedInlineAPITestTools[toolName]
	case browserMCPName:
		return hasSchema && promotedInlineBrowserTools[toolName]
	default:
		return false
	}
}

func decodeMCPToolSchema(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

func mcpToolHasCachedSchema(t actool.Tool) bool {
	if t == nil {
		return false
	}
	params := t.Spec().Parameters
	if len(params) == 0 {
		return false
	}
	if props, ok := params["properties"].(map[string]any); ok && len(props) > 0 {
		return true
	}
	if _, hasSchema := params["$schema"]; hasSchema {
		return true
	}
	return false
}

func isBrowserScreenshotTool(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.Contains(name, "screenshot") || strings.Contains(name, "take_screenshot")
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes each built-in agent's code-default prompt body into
// agent_prompts on startup — first-insert only (SeedPromptIfEmpty is a no-op once
// any version exists), so the DB becomes the authoritative editable source while
// user edits survive restarts. Runs after seedBuiltins has created the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s 跳过: agent 不存在 (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s 失败: %v", key, err)
		}
	}
}

// wireTools seeds the built-in tool catalog (idempotent, first-insert only so page
// edits survive restart) and wires the DB tools table into the agent runtime: at
// tool-assembly time each built-in tool is filtered by its agent binding / enabled
// flag and, if kept, wrapped so the model sees the DB-overridden description/schema
// and缺省入参 get injected. MCP/skill/host tools have no row and pass through.
func wireTools(pg *db.DB, domainReg map[string]actool.Tool) {
	agent.FindingTrafficBindingEnabled = func() bool { return pg.GetBool(settingAgentTrafficBinding, false) }
	agent.IntelligenceEnabled = func() bool { return pg.GetBool(db.SettingTaskIntelligence, false) }
	agent.LootEnabled = func() bool { return pg.GetBool(db.SettingTaskIntelligence, false) }
	agent.LootPivotDerive = func(ctx context.Context, taskID int64) ([]*db.LootPivotCandidate, error) {
		return pg.DerivePivotCandidates(ctx, taskID)
	}
	agent.LootPivotExisting = func(ctx context.Context, taskID int64) (map[string]bool, error) {
		return pg.ExistingPivotPairs(ctx, taskID)
	}
	agent.LootPivotRecord = func(ctx context.Context, taskID, lootID, assetID, intentNodeID int64, kind, worker string) (bool, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return false, fmt.Errorf("任务战利品攻击链派发已关闭")
		}
		return pg.RecordPivotIntent(ctx, taskID, lootID, assetID, intentNodeID, kind, worker)
	}
	agent.LootRecord = func(ctx context.Context, taskID, nodeID int64, worker string, input db.LootInput) (int64, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return 0, fmt.Errorf("任务战利品自动记录已关闭")
		}
		item, err := pg.RecordLoot(ctx, taskID, nodeID, worker, input)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	agent.LootUpdateStatus = func(ctx context.Context, taskID, id int64, status string) error {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return fmt.Errorf("任务战利品自动记录已关闭")
		}
		return pg.UpdateLootStatus(ctx, taskID, id, status)
	}
	agent.LootList = func(ctx context.Context, f db.LootFilter) (*db.LootPage, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return nil, fmt.Errorf("任务战利品自动记录已关闭")
		}
		return pg.ListLoot(ctx, f)
	}
	agent.SourceSinkEnabled = func() bool { return pg.GetBool(db.SettingTaskIntelligence, false) }
	agent.SourceSinkRecord = func(ctx context.Context, taskID, nodeID int64, worker string, input db.SourceSinkInput) (int64, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return 0, fmt.Errorf("源码审计台账自动记录已关闭")
		}
		item, err := pg.RecordSourceSink(ctx, taskID, nodeID, worker, input)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	agent.SourceSinkProbeDerive = func(ctx context.Context, taskID int64) ([]*db.SourceSinkProbeCandidate, error) {
		return pg.DeriveSourceSinkProbeCandidates(ctx, taskID)
	}
	agent.SourceSinkProbeExisting = func(ctx context.Context, taskID int64) (map[string]bool, error) {
		return pg.ExistingSourceSinkProbes(ctx, taskID)
	}
	agent.SourceSinkProbeRecord = func(ctx context.Context, taskID, sinkID, assetID, intentNodeID int64, sinkType, worker string) (bool, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return false, fmt.Errorf("源码 sink 动态验证派发已关闭")
		}
		return pg.RecordSourceSinkProbe(ctx, taskID, sinkID, assetID, intentNodeID, sinkType, worker)
	}
	agent.SourceSinkResult = func(ctx context.Context, taskID, sinkID int64, status string, findingID *int64) error {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return fmt.Errorf("源码 sink 结论回写已关闭")
		}
		return pg.SetSourceSinkResult(ctx, taskID, sinkID, status, findingID)
	}
	agent.IntelligenceRecord = func(ctx context.Context, taskID, nodeID int64, worker string, input db.IntelligenceInput) (int64, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return 0, fmt.Errorf("任务情报自动记录已关闭")
		}
		item, err := pg.RecordIntelligence(ctx, taskID, nodeID, worker, input)
		if err != nil {
			return 0, err
		}
		if item.Kind == "credential" {
			// The durable database row is the source of truth; this wake-up only
			// reduces latency. The recovery ticker handles missed notifications.
			if agent.CredentialRecorded != nil {
				agent.CredentialRecorded()
			}
		}
		return item.ID, nil
	}
	agent.IntelligenceUpdateStatus = func(ctx context.Context, taskID, id int64, status string) error {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return fmt.Errorf("任务情报自动记录已关闭")
		}
		return pg.UpdateIntelligenceStatus(ctx, taskID, id, status)
	}
	// Seed the built-in domain tools (first-insert only; DO NOTHING preserves edits).
	// No startup prune: rows we didn't seed are left alone so future user-defined
	// custom tools (system=false, added via the UI) survive restarts.
	for _, s := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(s.Schema)
		agents, _ := json.Marshal(s.Agents)
		if err := pg.SeedTool(s.Key, s.Desc, schema, agents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", s.Key, err)
		}
	}
	if !pg.GetBool("intel_loot_update_tools_v1", false) {
		for _, ak := range []string{"worker", "planner", "mainagent", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "retester"} {
			_ = pg.AddAgentToToolBinding(ak, []string{"update_intelligence", "update_loot"})
		}
		_ = pg.SetBool("intel_loot_update_tools_v1", true)
	}
	if !pg.GetBool("intel_loot_list_tool_v1", false) {
		for _, ak := range []string{"worker", "planner", "mainagent", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "retester"} {
			_ = pg.AddAgentToToolBinding(ak, []string{"list_loot"})
		}
		_ = pg.SetBool("intel_loot_list_tool_v1", true)
	}
	// Capture capabilities are opt-in agent bindings. Their full schemas are
	// discovered on demand and active operations retain the engine policy gate.
	for _, spec := range capture.Catalog() {
		schema, _ := json.Marshal(spec.Schema)
		if err := pg.SeedTool(spec.Name, spec.Description, schema, json.RawMessage("[]")); err != nil {
			log.Printf("[capture] seed %s: %v", spec.Name, err)
		}
	}
	// Seed the traffic host tools so they're bindable per-agent like built-ins.
	// Default binding = worker (preserves prior behavior). Their runtime availability
	// is still gated by the global capture switch (hostTools() returns them only when
	// capture is on), so an off-capture binding simply never surfaces the tool.
	trafficAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.Spec().Parameters)
		if err := pg.SeedTool(t.Spec().Name, t.Spec().Description, schema, trafficAgents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", t.Spec().Name, err)
		}
		if t.Spec().Name == "traffic_get" {
			upgradeTrafficReadTool(pg, t)
		}
	}
	// bashInteractiveShellNote is appended to Bash's description ONLY for agents whose
	// interactive_shell is on, so Bash points at shell_open for interactive programs
	// without ever referencing a tool that isn't injected (§14.1/§14.2).
	const bashInteractiveShellNote = "\n\n需要【交互输入】的程序（msfconsole / ssh 交互登录 / mysql、psql、python 等 REPL / 密码或 yes/no 提示 / nc 反弹 shell）不要用 Bash（它没有 stdin、会卡住），改用 shell_open 开交互会话（用完 shell_close）。一次性、非交互命令仍用 Bash。"
	agent.ToolResolve = func(ctx context.Context, agentKey string, tools []actool.Tool) []actool.Tool {
		rows, err := pg.ListTools()
		if err != nil {
			log.Printf("[tools] 读取工具表失败，按代码默认放行: %v", err)
			return tools
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		runInfo := agent.RunInfoFrom(ctx)
		resolve := func(t actool.Tool, row *db.Tool) actool.Tool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Spec().Name]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled || !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list. Covers agents (Auto, custom) whose base only has DefaultTools
		// and therefore never includes ToolSet-backed domain tools. Per-task instances
		// in the base always win: inList is built from the original incoming list so a
		// worker's own upsert_asset is never shadowed by the server-level registry copy.
		if len(domainReg) > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Spec().Name] = true
			}
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, agentKey) || inList[row.Key] {
					continue
				}
				inst, ok := domainReg[row.Key]
				if !ok {
					continue // not a domain tool; custom/host tools are injected via hostTools()
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" tools are not callable — they are
		// environment declarations that tell the model which command-line tools are
		// installed. Collect the ones bound to this agent and append to Bash's description.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		if len(shellHints) > 0 {
			note := "\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n" + strings.Join(shellHints, "\n")
			for i, t := range out {
				if t.Spec().Name == "Bash" {
					out[i] = agent.DecorateTool(t, t.Spec().Description+note, t.Spec().Parameters)
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag (like
		// web_search), NOT by tools-table binding. When on, inject the 5 shell_* tools
		// and COUPLE the Bash description addendum so it points at shell_open — and never
		// dangles when off. See docs/交互式shell设计.md §14.2.
		if !actool.InteractiveShellDisabled() {
			if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.InteractiveShell {
				out = append(out, actool.ShellSessionTools()...)
				for i, t := range out {
					if t.Spec().Name == "Bash" {
						out[i] = agent.DecorateTool(t, t.Spec().Description+bashInteractiveShellNote, t.Spec().Parameters)
						break
					}
				}
			}
		}
		return out
	}
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// buildDomainReg builds a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). Used by ToolResolve to inject
// domain tools into agents (Auto, custom) that don't own a per-task ToolSet.
// nil as → returns nil (no injection, graceful degradation).
//
// The nil ExplorationStore is deliberate — these instances are task-less by
// construction — so every tool here must tolerate it. Asset/company tools do
// (they only need the AssetStore); the exploration-graph tools refuse with a
// clear message via ToolSet.needExploration. Binding one of them to a task-less
// agent in the tools table is therefore a useless tool, not a crash.
func buildDomainReg(as *db.AssetStore) map[string]actool.Tool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetAssetStore(as, as.Companies())
	reg := make(map[string]actool.Tool)
	for _, t := range serverTS.AllDomainTools() {
		reg[t.Spec().Name] = t
	}
	return reg
}

func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
