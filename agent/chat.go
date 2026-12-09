package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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

// chatSystem renders the DB-managed prompt body for agentKey. Custom agents have
// no per-key in-code default, so DefaultAssistantPrompt is the render fallback.
func chatSystem(agentKey, dataDir, workDir string) string {
	fallback := DefaultAssistantPrompt
	if agentKey == "js_analyst" {
		fallback = jsAnalystDefaultTmpl
	} else if agentKey == "component_analyst" {
		fallback = componentAnalystDefaultTmpl
	}
	system := renderSystem(agentKey, fallback, chatVars{DataDir: dataDir, Now: nowStr()}) + chatWorkDirSpec(workDir) + isolatedExecutionNotice
	if agentKey == "auto" || agentKey == "pentest" {
		system += executionTargetBoundary
	}
	if agentKey == "auto" || agentKey == "claude_sdk" || agentKey == "pentest" {
		system += "\n\n【授权说明与任务范围交接】读取当前会话中用户已经提供的授权说明、目标、范围和限制。用户已明确说明授权及具体目标范围时，在任务说明和交接中准确沿用，不把已说明的目标或范围误报为缺失，不要求用户逐轮重复提交同一信息。创建正式任务时，把这些实际说明保留在start_agent_task的scope与goal，委派时将相关范围和限制一并交接。若缺少执行必需的信息，只询问尚缺的目标、范围、身份或操作条件；有新增信息时重新核对当前缺口，不照搬上一轮答复。授权说明与目标范围分别判断，未明确授权的目标仍在范围之外，不得扩大目标或放宽操作约束。若平台的范围判定或审批仍有阻塞，如实说明实际原因，不得以会话说明代替平台判定或审批。用简洁、客观的语言说明进度、实际阻塞和下一步，避免训诫口吻。"
	}
	if agentKey == "auto" {
		system += "\n\n【任务监督】任务已交给 worker 后，通过任务图和执行记录监督。add_task_hint 仅在 planner 下轮生效，不能宣称运行中的 worker 已收到或执行纠偏。发现越界时及时暂停对应任务，再交接纠偏与恢复条件；不要自行接管目标测试。"
	}
	if agentKey == "c2_agent" {
		system += "\n\n当前为本地仿真适配器联调；所有会话与库存均为模拟数据，结果必须保留模拟标记。"
	}
	if agentKey == "auto" || agentKey == "claude_sdk" {
		system += "\n\n【顶级专门分析角色】js_analyst（JS分析）和component_analyst（组件分析）是独立注册、可直接选择的顶级Agent。Auto 可通过 start_agent_task(execution_agent=对应key) 分配正式分析任务并走独立验收；简单提供文件分析也可在其独立会话进行。分析角色默认使用已有材料，不自动开启新目标请求。"
		system += "\n\n【委派名额】工具返回的 budget 是当前轮的真实状态。16 是未结清委派上限，不是累计创建次数；已结束且 get_agent_result/wait_agent_result 收取成功后释放名额。available>0 时不能因 total_created>=16 停止。额度满时按 awaiting_result_ids 收取，或等待 active_ids；失败的新建请求没有创建子会话，不能说‘创建成功’，也不能把预算阻塞说成目标完成。"
		system += "\n\n【正式任务闭环】用户已经明确授权、提供目标与范围并要求执行评测时，必须优先 start_agent_task 建立真实 task_id；用户无需额外说‘创建任务空间’。execution_agent 选择 worker 或 pentest，设置真实验收条件，默认准备任务专属采集。不能把正式评测交给通用 execution_assistant 聊天会话替代任务。创建后 get_agent_task 跟进到执行停止，request_agent_task_review 独立验收，收取验收委派结果后再 get_agent_task；验收未通过用 continue_agent_task 保留历史纠正，无法继续用 stop_agent_task 记录具体阻塞。创建、排队、工具运行结束都不代表验收通过。简单问答和提供文件的软件维护不创建安全任务。TSecBench 由平台受管调度器提供题目绑定与答案提交，缺少该入口时报告阻塞，不把凭据交给通用助手或用 Shell 绕过。"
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
			if allowed[candidate.Spec().Name] {
				selected = append(selected, candidate)
			}
		}
		tools, def = selected, DeferredInfo{}
	}

	systemText := chatSystem(agentKey, c.workDir, sessionWorkDir)
	if materialAnalysis {
		systemText += "\n\n【已保存材料的交付】当前输入文件已经交接，使用实际给出的路径。可用publish_material_analysis时直接提交结构化分析和Markdown，不再探索目录或用Shell生成文件。JS优先inspect_js_material(part=bundle)，完整小包返回后不再读取相同清单/索引/原文；大材料沿现有分页续读。组件用Read直接读取交接清单和功能文件。按实际材料写简洁事实、依据与未知，交付成功后直接总结；缺少关键输入按契约说明缺口，不寻找平台文件。"
	}
	if mode := controllerMode(ctx); mode != "" && (agentKey == "auto" || agentKey == "claude_sdk") {
		systemText += "\n\n【后续主任务执行模式】" + mode + "。协作模式的目标测试优先用 pentest 建正式任务，由渗透执行者按现场缺口 request_task_analysis 分派JS/组件助手；需要Planner拆多个执行槽时可用worker。结果同时回Auto和原执行者，Auto统筹范围、优先级和验收。single模式不启用执行者分派；旧任务以 executor_analysis_enabled 实际权限为准，不改动旧任务。get_agent_task.materials 与 analysis_delegations 提供真实材料及来源，不重复派发。Auto可按授权补充直接材料分析，但主任务无需每项分析都由Auto中转下达。"
	}
	if snapshot := DelegationBudgetSnapshot(ctx); snapshot != "" && (agentKey == "auto" || agentKey == "claude_sdk") {
		systemText += "\n\n【本回合开始时的后端委派状态】" + snapshot + "\n这是当前新回合开始时的真实快照，优先于历史对话里的 16/16；后续以最新工具返回的 budget 为准。不能仅因历史累计数达到16就拒绝继续。"
	}
	if agentKey == "auto" || agentKey == "claude_sdk" {
		systemText += "\n\n【调度与收尾】执行并发表示可用容量，只为实际独立工作使用多个槽；有前置依赖的工作串行，不复制相同目标来填满槽位。wait_agent_updates有next_actions时按真实交付先收取再推进独立验收，避免执行结束后继续无变化轮询。相同材料版本与相同要求的JS/组件分析会复用一份结果，recipients为各执行意图的独立收取回执；不要因复用仍指向首位请求者而重派。组件分析按功能缺口请求，执行助手按代码/文件工作请求；不强制每个任务使用全部角色。"
	}
	system, boundary := deferredSystem(systemText, def)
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
		RepeatableTools:                 []string{"wait_agent_result", "get_agent_task", "wait_agent_updates"},
		Provider:                        c.prov,
		SystemPrompt:                    system,
		DynamicBoundary:                 boundary,
		Tools:                           append(tools, deepSeekTools(ws)...),
		PipelineAllowedTools:            []string{"Read", "Grep", "Glob", "LS", "IndexAttackSurface", "traffic_get", "traffic_list", "traffic_search", "http_get", "batch_probe", "send_http_request"},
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
		// 命中预算(步数)→ SDK 跑收尾:输出一句总结。Prompt 与收尾轮数按本 agent key 后台可编辑
		// (自定义 agent 各自一份;留空/0 用通用默认:10 轮)。
		Settlement:         wrapupSettlement(agentKey, nil),
		NonStreaming:       c.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:          c.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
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
