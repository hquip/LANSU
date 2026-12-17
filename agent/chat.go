package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lansu/db"
	"lansu/guard"
	"lansu/intercept"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	actool "xbai/tool"
	"xbai/transcript"
)

// ChatAgent is the generic, task-independent conversational runner behind the chat
// page. It generalizes MainAgent.Chat: any agent (built-in OR a custom one, by
// key) can be chatted with, multi-turn history resumed from the transcript. It is
// an assistant with session-scoped file tools and isolated process execution.
// Auto is restricted further to typed platform controls. NO pentest graph/task
// context is injected (that stays exclusive to MainAgent).
type ChatAgent struct {
	prov                     llm.RequestProvider
	model                    string
	workDir                  string
	tx                       *transcript.Store
	window                   int
	proxyAddr                string
	proxyAddrFn              func() string
	proxyCACert              string
	webSearch                WebSearchOpts
	guard                    *guard.Guard // optional; nil disables intercept hooks for chat
	nonStreamingFn           func() bool  // resolver: use non-streaming (Complete) path? (nil = streaming)
	adaptiveContextEnabledFn func() bool  // resolver: use native archived context compaction? (nil = off)
	maxTokensFn              func() int   // resolver: per-reply output cap (nil/0 = send no cap)
	emptyTurnRetriesFn       func() int   // resolver: empty/thinking-only turn retries (0=default 2, <0=off)
	sdkConfig                Config
	sdkLimiter               *RequestLimiter
	executor                 func(string) (string, error)
	conversationHooks        func(context.Context, string, session.HookRunner) session.HookRunner
}

func NewChatAgent(prov llm.RequestProvider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	return &ChatAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window}
}

// SetNonStreaming wires a resolver deciding whether chat runs use the
// non-streaming model path (true = non-streaming). nil/unset = streaming.
func (c *ChatAgent) SetNonStreaming(fn func() bool) { c.nonStreamingFn = fn }

func (c *ChatAgent) nonStreaming() bool { return c.nonStreamingFn != nil && c.nonStreamingFn() }

// SetAdaptiveContextEnabled wires a resolver deciding whether chat runs use the experimental
// noa context-compression mechanism. nil/unset = off (built-in compaction). Read
// per run so the settings toggle takes effect without rebuilding the agent.
func (c *ChatAgent) SetAdaptiveContextEnabled(fn func() bool) { c.adaptiveContextEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (c *ChatAgent) SetMaxTokens(fn func() int) { c.maxTokensFn = fn }

func (c *ChatAgent) maxTokens() int {
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn()
}

// SetEmptyTurnRetries wires a resolver for bounded empty/thinking-only normal
// stop retries (0 = default 2, <0 = disabled).
func (c *ChatAgent) SetEmptyTurnRetries(fn func() int) { c.emptyTurnRetriesFn = fn }

func (c *ChatAgent) emptyTurnRetries() int {
	if c.emptyTurnRetriesFn == nil {
		return 0
	}
	return c.emptyTurnRetriesFn()
}

// SetProxy points the chat agent's WebFetch/Bash at the recording proxy plus the
// CA cert it trusts (empty addr = direct). Kept for parity with the other agents.
func (c *ChatAgent) SetProxy(addr, caCert string)      { c.proxyAddr, c.proxyCACert = addr, caCert }
func (c *ChatAgent) SetProxyProvider(fn func() string) { c.proxyAddrFn = fn }

// SetWebSearch selects the web_search backend for the chat agent (off by default).
func (c *ChatAgent) SetWebSearch(o WebSearchOpts) { c.webSearch = o }

// SetGuard attaches a guard (with user-configured intercept rules) to this chat
// agent. Must be called before Chat; safe to call multiple times.
func (c *ChatAgent) SetGuard(g *guard.Guard) { c.guard = g }

func (c *ChatAgent) SetClaudeSDK(cfg Config, limiter *RequestLimiter, resolve func(string) (string, error)) {
	c.sdkConfig, c.sdkLimiter, c.executor = cfg, limiter, resolve
}

func (c *ChatAgent) SetConversationHooks(factory func(context.Context, string, session.HookRunner) session.HookRunner) {
	c.conversationHooks = factory
}

// chatWorkDirSpec returns a working-directory notice appended to every chat
// agent's system prompt. Mirrors artifactSpec but without pentest-specific
// wording ("payload", "抓响应体") that would be odd in a general assistant.
func chatWorkDirSpec(workDir string) string {
	return "\n\n**文件输出规约**：需要写文件时，一律写到工作目录 " + workDir + "（这是默认 CWD，相对路径即落在这里，也可用该绝对路径）——不要写 /tmp 或其他绝对路径。"
}

// autoOrchestrationDiscipline reinforces runtime orchestration rules for Auto
// regardless of whether an existing DB already seeded an older agent_prompts row.
const autoOrchestrationDiscipline = `

【Auto 调度纪律（高优先）】
1. **合并环境前置检查**：需要委派 execution_assistant 做连续的环境/接口前置操作（如检查连通性/VPN + 拉取目标/题目列表 + 启动初始容器）时，**必须合并成单次委派脚本一次完成并返回结构化 JSON**；禁止把每个请求拆成多次串行委派。
2. **正式渗透/打靶走任务引擎，禁止暂停排队任务去绕道**：针对具体目标/题目的漏洞挖掘或夺旗（Flag）测试，使用 start_agent_task 创建任务（支持并发槽与自动排队）；**严禁对已排队或待执行的任务调用 stop_agent_task / pause_task，然后改用 execution_assistant 手工绕道执行**。
3. **不重复建任务（仅限同范围运行中/可续跑任务）**：创建任务前先核对 list_tasks / 已有任务；同一目标且资产范围一致的运行中任务不重复创建。**但历史已结束/超时、或范围更窄/不同的旧任务不得替代当前新需求，更严禁抄袭旧任务的窄范围**。
4. **靶场/Flag 任务明确验收标准**：通过 start_agent_task 创建 Flag/靶场类任务时，写清目标地址、Flag 格式/提交接口与验收标准（如平台返回 correct=true），不要附加冗长的 SRC 报告要求。
5. **沙箱环境契约**：委派给 execution_assistant 的脚本运行在平台配置的隔离沙箱（Docker/WSL 隔离环境下为 Linux Bash，工作目录 /workspace）中；请下发标准的 POSIX bash/curl/python3 命令，不要假定它是 Windows PowerShell 环境。
6. **资产范围二分法（宽泛企业 SRC 自主收集 vs 显式范围严格执行）**：
   - **用户只给企业/厂商/SRC 项目名、未指定具体域名/URL/IP**（如「挖 Google」「挖 Google 的漏洞」「挖某企业 SRC」）：代表**该厂商公开 SRC/VRP 范围内的全部可收资产**，需要由任务引擎**先自主收集资产再挖洞**。直接用 start_agent_task 建任务：传 engagement_mode="src"、scope_mode="autonomous"、execution_agent="pentest"（或 worker），在 scope 中写明面向该厂商公开 SRC/VRP 全部在范围可收资产（排除官方明确 out-of-scope），第一阶段优先通过平台资产库、assetx/cehui 测绘、公开 SRC/VRP 范围核对及低噪被动子域/入口收集落库，再按高价值面分批挖掘；**严禁擅自缩成单一随机域名，更严禁套用历史旧任务的窄子域（例如把“挖 Google”缩成旧任务的 cloud.google.com）**。
   - **用户明确给出了资产范围**（指定域名/子域/URL/IP/CIDR 或指定产品线）：传 scope_mode="explicit"，**严格从用户给定的资产范围出发**建任务、做子域/端点梳理与验收，禁止擅自扩张到范围外域名或混入无关历史资产。
7. **中途变更资产范围不硬掰旧任务**：若用户在对话中途变更了目标或资产范围，而正在运行的任务 scope/goal/acceptance 仍锁定在旧目标，不要仅靠 add_task_hint 勉强纠偏（Planner 会持续按原目标漂移）；应先 stop_agent_task 停掉离题旧任务，再按用户新范围新建干净任务（若用户明确要求不建任务则暂停旧任务并直接说明）。
8. **高价值挖洞纪律与垃圾漏洞禁挖清单（硬约束）**：向 start_agent_task / spawn_task / add_task_hint 撰写目标、验收标准或策略提示时，**严禁**把 CORS 错配、缺失安全响应头（HSTS/CSP/X-Frame-Options/Cookie 属性）、点击劫持、无 OAuth/SSRF 利用链的孤立开放重定向、版本号/Server Banner、OPTIONS/TRACE、TLS 弱算法、Self-XSS、登录/注销 CSRF、公开前端配置等垃圾/低危项写进任务目标或提示（除非用户当次指令明确点名要求测试某项）。只围绕可提交的高价值方向下发目标：越权/IDOR、未授权敏感读写、认证接管（ATO/OAuth/SSO）、SQLi/SSTI/RCE/反序列化、有回显或官方靶场实证的 SSRF、跨用户 Stored/DOM XSS、核心业务逻辑/资金/并发、真实私密凭据或源码泄露。
9. **无人值守长跑与防早停纪律（硬约束）**：
   - 创建大范围企业 SRC 挖洞或无人值守长跑任务（start_agent_task / spawn_task）时，除非用户明确指定了运行时长，**timeout_seconds 一律传 0（不限时）**，不要擅自设 45 分钟或 3 小时导致任务中途被墙钟掐停。
   - **严禁**在 acceptance / goal 里写「若本轮未发现可确认漏洞，也交付覆盖清单收尾」类兜底逃生句，也不要把「每条确认漏洞均绑定流量 / 出独立报告草稿」这类纯格式规范拆成独立验收条件（否则目标分解器会拆出空集目标，导致 0 漏洞即触发 goal_met 提前下班）；核心目标必须锚定实质成果（在范围内持续深挖并证实高价值可提交漏洞）。
   - 无人值守长跑遇到未授权面打完、需测试账号继续深挖登录后功能或遇到阻塞时，任务引擎会通过 notify_operator 与系统通知渠道推送提醒给操作员，同时继续推进其它未登录面，绝不自行假装完成停机。`

// chatSystem renders the DB-managed prompt body for agentKey. Custom agents have
// no per-key in-code default, so DefaultAssistantPrompt is the render fallback.
func chatSystem(agentKey, dataDir, workDir string) string {
	fallback := DefaultAssistantPrompt
	if agentKey == "js_analyst" {
		fallback = jsAnalystDefaultTmpl
	} else if agentKey == "component_analyst" {
		fallback = componentAnalystDefaultTmpl
	}
	system := renderSystem(agentKey, fallback, chatVars{DataDir: dataDir, Now: nowStr()}) + chatWorkDirSpec(workDir)
	if agentKey == "auto" {
		system += autoOrchestrationDiscipline
	}
	if agentKey == "pentest" || agentKey == "auth_logic_tester" || agentKey == "injection_tester" || agentKey == "client_xss_tester" {
		system += lowValueVulnExclusionBlock
	}
	if agentKey == "c2_agent" {
		system += "\n\n当前为本地仿真适配器联调；所有会话与库存均为模拟数据，结果必须保留模拟标记。"
	}
	return system
}

// chatVars carries the runtime variables a custom agent's prompt may reference.
// DataDir (server data root) + Now (server wall-clock, refreshed each turn) are the
// universal ones; any other {{.X}} fails to render and falls back to
// DefaultAssistantPrompt.
type chatVars struct{ DataDir, Now string }

// Chat runs ONE turn of a conversation with the agent identified by agentKey,
// resuming prior history keyed by sessionID. maxTurns is the per-turn agent step
// budget (0 = unlimited). maxDuration is the wall-clock run budget per turn
// (0 = unlimited); the timer resets each time Chat is called, so a new user
// message always starts a fresh countdown. webSearch gates network search for
// THIS agent (the global backend/key still come from the chat agent's config,
// but each agent decides on/off). emit receives each execution step (thinking /
// tool_use / tool_result / text / result), tagged with the agent key as the
// worker lane.
func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	// gate the global web-search opts by this agent's own flag.
	ws := c.webSearch
	if !webSearch || agentKey == "auto" || TaskEvidenceReviewID(ctx) > 0 || BusinessNoNetwork(ctx) {
		ws.Enabled = false
	}

	// Per-session working directory: <workDir>/sessions/<sessionID>/
	// Isolates file writes across conversations, mirroring how workers use i<intentID>/.
	business := BusinessRunFrom(ctx)
	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	// Report tools export relative to the bound task workspace. Give both native
	// and SDK file tools that same root so genuine task images can be inspected
	// and referenced without searching outside the task or copying stale files.
	if business.Mode == "report" && business.TaskID > 0 {
		sessionWorkDir = filepath.Join(c.workDir, "tasks", fmt.Sprint(business.TaskID))
	}
	_ = os.MkdirAll(sessionWorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)

	// General assistants receive workspace tools. Auto receives only its typed
	// platform controls; the claude_sdk controller keeps bounded workspace file
	// tools for inspecting delivered artifacts, without shell or WebFetch.
	base := actool.DefaultTools()
	evidenceReview := TaskEvidenceReviewID(ctx) > 0 || business.Mode == "review"
	if agentKey == "auto" || evidenceReview {
		base = nil
	} else if agentKey == "claude_sdk" {
		base = defaultToolsExcept("Bash")
	}
	// A task-triggered conversation keeps the server-owned task attribution;
	// the chat session only supplies its own independent transcript/workspace ID.
	runInfo := RunInfoFrom(ctx)
	runInfo.SessionID = sessionID
	ctx = WithRunInfo(ctx, runInfo)
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup()
	materialAnalysis := MaterialAnalysis(ctx)
	if materialAnalysis {
		typedRole := agentKey == "js_analyst" || agentKey == "component_analyst"
		allowed := map[string]bool{"Bash": true, "Read": true, "Write": true, "Edit": true, "MultiEdit": true, "LS": true, "Glob": true, "Grep": true, "Skill": true, "publish_material_analysis": typedRole, "inspect_js_material": agentKey == "js_analyst"}
		canPublish, canInspect := false, false
		for _, candidate := range tools {
			canPublish = canPublish || candidate.Spec().Name == "publish_material_analysis"
			canInspect = canInspect || candidate.Spec().Name == "inspect_js_material"
		}
		// Saved-material jobs already have immutable input paths and a typed
		// publisher. Keep the old file-writing path when that publisher is disabled.
		if canPublish && typedRole {
			for _, name := range []string{"Bash", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep"} {
				delete(allowed, name)
			}
			if agentKey == "js_analyst" && canInspect {
				delete(allowed, "Read")
			}
		}
		selected := []actool.Tool{}
		for _, candidate := range tools {
			if allowed[candidate.Spec().Name] {
				selected = append(selected, candidate)
			}
		}
		tools, def = selected, DeferredInfo{}
	}
	if evidenceReview {
		allowed := map[string]bool{"get_task_graph": true, "get_task_node_detail": true, "get_task_worker_trace": true, "list_task_worker_traces": true, "search_task_worker_traces": true, "list_task_findings": true, "traffic_search": true, "traffic_get": true, "capture_status": true, "record_agent_task_review": true, "get_agent_task_review_context": true}
		if agentKey == "retester" {
			allowed = map[string]bool{"get_finding_retest_context": true, "get_finding_validation": true, "read_finding_validation_evidence": true, "record_finding_verification": true, "reprobe_finding_readonly": true}
		}
		selected := []actool.Tool{}
		for _, candidate := range tools {
			if allowed[candidate.Spec().Name] {
				selected = append(selected, candidate)
			}
		}
		tools, def = selected, DeferredInfo{}
	}
	if business.Mode == "report" {
		allowed := map[string]bool{"Read": true, "Write": true, "Edit": true, "LS": true, "Skill": true, "get_task_graph": true, "get_task_node_detail": true, "get_task_worker_trace": true, "list_task_worker_traces": true, "search_task_worker_traces": true, "list_task_findings": true, "get_finding_traffic": true, "traffic_get": true, "traffic_blob": true, "update_finding_report": true, "research_get_report_template": true, "export_finding_docx": true, "research_get_item": true, "research_get_overview": true}
		selected := []actool.Tool{}
		for _, candidate := range tools {
			name := candidate.Spec().Name
			if allowed[name] || strings.HasPrefix(name, "mcp__") {
				selected = append(selected, candidate)
			}
		}
		tools = selected
	}

	systemText := chatSystem(agentKey, c.workDir, sessionWorkDir)
	if materialAnalysis {
		systemText += "\n\n【已保存材料的交付】当前输入文件已经交接，使用实际给出的路径。可用publish_material_analysis时直接提交结构化分析和Markdown，不再探索目录或用Shell生成文件。JS优先inspect_js_material(part=bundle)，完整小包返回后不再读取相同清单/索引/原文；大材料沿现有分页续读。组件用Read直接读取交接清单和功能文件。按实际材料写简洁事实、依据与未知，交付成功后直接总结；缺少关键输入按契约说明缺口，不寻找平台文件。"
	}
	if mode := controllerMode(ctx); mode != "" && (agentKey == "auto" || agentKey == "claude_sdk") {
		systemText += "\n\n【执行模式】" + mode
	}
	system, boundary := deferredSystem(systemText, def)
	// Place per-turn changing DelegationBudgetSnapshot AFTER DynamicBoundary so
	// Auto's static system prompt + tool definitions keep KV-cache hits across turns.
	if snapshot := DelegationBudgetSnapshot(ctx); snapshot != "" && (agentKey == "auto" || agentKey == "claude_sdk") {
		if boundary == 0 {
			boundary = len(system)
		}
		system = append(system, "【本回合委派状态】"+snapshot)
	}
	if !materialAnalysis && !evidenceReview && business.Mode != "report" {
		if dir := EngagementModeChatDirective(DetectEngagementMode(message)); dir != "" {
			if boundary == 0 {
				boundary = len(system)
			}
			system = append(system, dir)
		}
		if scopeDir := ScopeModeChatDirective(DetectScopeMode(message)); scopeDir != "" {
			if boundary == 0 {
				boundary = len(system)
			}
			system = append(system, scopeDir)
		}
	}
	if taskBg := FormatConversationTaskContext(ConversationTaskContext(ctx)); taskBg != "" {
		if boundary == 0 {
			boundary = len(system)
		}
		system = append(system, taskBg)
	}
	proxyAddr := c.proxyAddr
	proxyCA := c.proxyCACert
	if c.proxyAddrFn != nil {
		proxyAddr = c.proxyAddrFn()
	}
	if business.Mode == "active_retest" {
		proxyAddr, proxyCA = business.Proxy, business.ProxyCA
	}
	if BusinessNoNetwork(ctx) {
		proxyAddr, proxyCA = "", ""
	}
	if materialAnalysis {
		proxyAddr = ""
	}
	opts := session.Options{ReadRoots: []string{sessionWorkDir},
		RequireShellSandbox:             true,
		ResetToolBatchRepairsOnProgress: true,
		RepeatableTools: []string{
			"wait_agent_result", "get_agent_result", "get_agent_task", "wait_agent_updates",
			"get_agent_task_step", "get_agent_task_materials", "list_tasks",
			"get_task_graph", "list_task_findings", "list_delegation_agents",
		},
		Provider:                        c.prov,
		SystemPrompt:                    system,
		DynamicBoundary:                 boundary,
		Tools:                           append(tools, deepSeekTools(ws)...),
		PipelineAllowedTools:            []string{"Read", "Grep", "Glob", "LS", "IndexAttackSurface", "traffic_get", "traffic_search", "batch_probe"},
		DeferredTools:                   def.Deferred,
		UnlockSet:                       def.Unlock,
		PermissionMode:                  permission.ModeTrusted,
		EnableWebFetch:                  agentKey != "auto" && agentKey != "claude_sdk",
		WebFetchProxy:                   proxyAddr,
		WebFetchCACert:                  proxyCA,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:    ws.Enabled && ws.Backend != "deepseek",
		WebSearchBackend:   ws.Backend,
		BraveSearchAPIKey:  ws.BraveKey,
		TavilySearchAPIKey: ws.TavilyKey,
		SerperSearchAPIKey: ws.SerperKey,
		WebSearchProxy:     ws.Proxy,
		BashEnv:            proxyEnv(proxyAddr, proxyCA), // Bash 子命令默认走代理+信任 CA
		WorkingDir:         sessionWorkDir,
		MaxTurns:           maxTurns,
		MaxConcurrency:     6,
		MaxDuration:        maxDuration,
		Compaction:         compactionConfig(c.window),
		Todos:              actool.NewTodoStore(),
		// large tool output spills to cmd-output/ under the session dir.
		// 截断上限用 SDK 默认(tool.Capture 的 30000 字符)。
		ToolOutputDir: filepath.Join(sessionWorkDir, "cmd-output"),
		// 命中预算(步数/墙钟)→ SDK 跑收尾:输出总结。Auto/SDK 收尾期禁用会拉起子任务、
		// 独立验收或阻塞等待的工具，避免 2 分钟收尾窗口被工具调用耗尽导致无总结退出。
		Settlement:         chatWrapupSettlement(agentKey),
		NonStreaming:       c.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:          c.maxTokens(),        // 0 = 不发上限,由服务端默认值决定
		EmptyTurnRetries:   c.emptyTurnRetries(), // 0 = 默认 2 次, <0 = 关闭空转恢复
		DefaultHashline:    DefaultHashlineEnabled(),
		StreamRules:        DefaultStreamRules(agentKey),
		MaxStreamRollbacks: 4,
		CacheWarming:       defaultCacheWarmingConfig(c.model),
	}
	auxFast, _ := AuxFastModelFrom(ctx)
	if sel := BuildTurnModelSelector(c.model, TurnThinkingFrom(ctx), auxFast, false); sel != nil {
		opts.SelectTurnModel = sel
	}
	if agentKey == "auto" {
		opts.DisableBackgroundTasks = true
		opts.DisallowedTools = []string{"Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "shell_*", "WebFetch"}
	} else if agentKey == "claude_sdk" {
		opts.DisableBackgroundTasks = true
		opts.DisallowedTools = []string{"Bash", "shell_*", "WebFetch"}
	} else if agentKey == "evolver" {
		opts.DisableBackgroundTasks = true
		opts.EnableWebFetch = false
		opts.EnableWebSearch = false
		opts.DisallowedTools = []string{"Bash", "shell_*", "WebFetch"}
	}
	opts.NativeHooks = hook.Compose(opts.NativeHooks, defaultNoiseReducerHooks())
	if def.NativeHooks != nil {
		opts.NativeHooks = hook.Compose(opts.NativeHooks, def.NativeHooks)
	}
	if agentKey == "c2_agent" {
		if err := configureC2LabOptions(ctx, &opts); err != nil {
			return "", err
		}
	}
	if materialAnalysis {
		cfg, err := session.RuntimeConfiguration(ctx)
		if err != nil {
			return "", err
		}
		if cfg != nil {
			copy := *cfg
			copy.Subagents = false
			switch copy.Sandbox.Backend {
			case "docker", "wsl-docker", "bwrap":
				copy.Sandbox.Network = "none"
			default:
				opts.DisallowedTools = append(opts.DisallowedTools, "Bash")
			}
			opts.Runtime = &copy
		}
		opts.BashEnv = nil
		opts.EnableWebFetch = false
		opts.EnableWebSearch = false
		opts.DisableBackgroundTasks = true
		opts.DisallowedTools = append(opts.DisallowedTools, "shell_*", "WebFetch", "subagent_*", "parallel_subagents")
		opts.SystemPrompt = append(opts.SystemPrompt, "本次为正式任务的离线材料分析子会话，只读取交接文件和技能参考，写入指定产物。不调用任务账本工具，不发目标请求、不启动浏览器、不访问平台内部目录、不再委派。缺材料交回总控，不自行补采集。")
	}
	if evidenceReview {
		reviewRuntime, err := session.RuntimeConfiguration(ctx)
		if err != nil {
			return "", err
		}
		if reviewRuntime != nil {
			copy := *reviewRuntime
			copy.Subagents = false
			opts.Runtime = &copy
		}
		opts.EnableWebFetch = false
		opts.EnableWebSearch = false
		opts.DisableBackgroundTasks = true
		opts.DisallowedTools = []string{"Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "shell_*", "WebFetch", "subagent_*", "parallel_subagents"}
		opts.SystemPrompt = append(opts.SystemPrompt, "本次为正式任务证据验收，仅使用已保存的任务记录和流量。不能运行命令、访问目标、启动浏览器或创建子任务；材料不足时记录 incomplete/blocked。")
	}
	if BusinessNoNetwork(ctx) {
		runtime, err := session.RuntimeConfiguration(ctx)
		if err != nil {
			return "", err
		}
		if runtime != nil {
			copy := *runtime
			copy.Subagents = false
			switch copy.Sandbox.Backend {
			case "docker", "wsl-docker", "bwrap":
				copy.Sandbox.Network = "none"
			}
			opts.Runtime = &copy
		}
		opts.EnableWebFetch = false
		opts.EnableWebSearch = false
		opts.BashEnv = nil
		opts.DisableBackgroundTasks = true
		opts.DisallowedTools = append(opts.DisallowedTools, "Bash", "shell_*", "WebFetch", "subagent_*", "parallel_subagents")
	}
	if c.guard != nil {
		opts.Hooks = c.guard.Hooks()
	}
	if c.conversationHooks != nil {
		opts.Hooks = c.conversationHooks(ctx, sessionID, opts.Hooks)
	}
	if c.tx != nil { // persist raw human↔AI conversation; one accumulating file per thread
		opts.Transcript = c.tx
		opts.SessionID = sessionID
	}
	if ctrl := SessionControlFrom(ctx); ctrl != nil {
		opts.Control = ctrl
		opts.InputControlItemID = TurnControlItemFrom(ctx)
	}
	// 实验功能:开启 xbai 原生范围归档；旧 noa 数据目录仅用于兼容读取。
	enableAdaptiveContext(&opts, c.adaptiveContextEnabledFn, c.workDir, "chat-"+sessionID, contextWarn("chat-"+sessionID))
	ctx = attachSideCapture(ctx, &opts)
	executor := executorOverride(ctx)
	if executor == "" && c.executor != nil {
		var err error
		executor, err = c.executor(agentKey)
		if err != nil {
			return "", err
		}
	}
	if executor == "claude_sdk" {
		return c.chatClaudeSDK(ctx, agentKey, sessionID, message, opts, emit)
	}
	s := session.NewSession(opts)
	defer s.Close()
	// reload prior conversation so the agent has context across turns (each Chat is
	// a fresh session). First turn: no file yet → Resume loads nothing and proceeds.
	if c.tx != nil {
		if err := s.ResumeIfPresent(sessionID); err != nil {
			return "", err
		}
	}
	// re-unlock skill-gated MCPs from prior Skill() calls in the reloaded history so
	// revealed tools stay callable across the fresh session.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}
