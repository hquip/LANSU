package cliapp

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	xbai "xbai/agentcore"
	"xbai/config"
	agentloop "xbai/harness"
	"xbai/modelcatalog"
	policy "xbai/permission"
)

type chatCommandOutcome struct {
	SessionID      string
	Handled        bool
	Exit           bool
	ExpandedPrompt string
}

// isBareExitWord 判断整行是否是不带斜杠的退出词。用户习惯像在 python/node/psql
// 里那样直接敲 exit/quit 离开会话；只认“整行恰好是这个词”能避免误伤真正提到
// 这些词的提示（例如“exit 函数怎么写”）。
func isBareExitWord(line string) bool {
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "exit", "quit", ":q", ":quit", "退出":
		return true
	}
	return false
}

func (a *App) executeChatCommand(ctx context.Context, st *state, f *flags, sessionID, input string) (chatCommandOutcome, error) {
	outcome := chatCommandOutcome{SessionID: sessionID}
	trimmed := strings.TrimSpace(input)
	// 裸 exit/quit（不带斜杠）也当退出——否则会被当成普通提示发给模型，
	// 用户就会看到“输入 exit 却退不出去”。
	if isBareExitWord(trimmed) {
		outcome.Handled = true
		outcome.Exit = true
		return outcome, nil
	}
	if !strings.HasPrefix(trimmed, "/") {
		return outcome, nil
	}
	outcome.Handled = true
	command, argument, ok := parseChatCommand(trimmed)
	if !ok {
		if st != nil && st.prompts != nil {
			reserved := make(map[string]struct{}, len(chatSlashCommands))
			for _, c := range chatSlashCommands {
				reserved[strings.ToLower(strings.TrimPrefix(c.Name, "/"))] = struct{}{}
			}
			_, rendered, matched, tplErr := st.prompts.Expand(trimmed, reserved)
			if matched {
				if tplErr != nil {
					return outcome, a.writeChatCommandError(f.json, "prompt_template_error", tplErr.Error())
				}
				outcome.Handled = false
				outcome.ExpandedPrompt = rendered
				return outcome, nil
			}
		}
		suggestions := chatCommandSuggestions(strings.Fields(trimmed)[0], 3)
		message := "未知交互命令 " + compact(trimmed, 120)
		if len(suggestions) > 0 {
			names := make([]string, len(suggestions))
			for i, suggestion := range suggestions {
				names[i] = suggestion.Name
			}
			message += "；可能是 " + strings.Join(names, "、")
		}
		return outcome, a.writeChatCommandError(f.json, "unknown_command", message)
	}

	switch command.Name {
	case "/exit", "/quit":
		outcome.Exit = true
		return outcome, nil
	case "/help":
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_help", "product": ProductName, "commands": chatHelpCommands()})
		}
		fmt.Fprintln(a.Out, chatHelpText())
		return outcome, nil
	case "/status":
		if f.json {
			return outcome, a.encodeJSON(a.chatStatusPayload(st, sessionID))
		}
		fmt.Fprint(a.Out, formatChatBanner(st, sessionID))
		if status := a.chatRuntimeStatusText(); status != "" {
			fmt.Fprint(a.Out, status)
		}
		return outcome, nil
	case "/session":
		persisted := sessionExists(st, sessionID)
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_session", "product": ProductName, "session_id": sessionID, "persisted": persisted})
		}
		fmt.Fprintf(a.Out, "session: %s\npersisted: %v\n", sessionID, persisted)
		return outcome, nil
	case "/new", "/clear":
		previous := sessionID
		outcome.SessionID = newID("chat")
		f.sessionID = outcome.SessionID
		if f.json {
			return outcome, a.encodeJSON(map[string]any{
				"type": "chat_session_new", "product": ProductName, "session_id": outcome.SessionID,
				"previous_session_id": previous, "trigger": strings.TrimPrefix(command.Name, "/"),
			})
		}
		fmt.Fprintf(a.Out, "已保留会话 %s，并切换到空白会话 %s\n", previous, outcome.SessionID)
		fmt.Fprint(a.Out, formatChatBanner(st, outcome.SessionID))
		return outcome, nil
	case "/resume":
		id := strings.TrimSpace(argument)
		if id == "" {
			rows, listErr := chatSessionRows(st, 20)
			if listErr != nil {
				return outcome, a.writeChatCommandError(f.json, "session_list_failed", listErr.Error())
			}
			if f.json {
				return outcome, a.encodeJSON(map[string]any{"type": "chat_sessions", "product": ProductName, "sessions": rows})
			}
			if len(rows) == 0 {
				fmt.Fprintln(a.Out, "暂无可恢复的会话；先完成一轮任务后再使用 /resume <session-id>")
				return outcome, nil
			}
			fmt.Fprintln(a.Out, "最近会话（使用 /resume <session-id> 恢复）：")
			for _, row := range rows {
				fmt.Fprintf(a.Out, "  %-32s %-10s %s\n", row.ID, row.Status, compact(row.Title, 100))
			}
			return outcome, nil
		}
		if err := xbai.ValidateSessionID(id); err != nil {
			return outcome, a.writeChatCommandError(f.json, "invalid_session", err.Error())
		}
		if !sessionExists(st, id) {
			return outcome, a.writeChatCommandError(f.json, "session_not_found", fmt.Sprintf("会话 %q 不存在", id))
		}
		if _, err := prepareRunResume(st, f, id); err != nil {
			return outcome, a.writeChatCommandError(f.json, "resume_failed", err.Error())
		}
		outcome.SessionID = id
		f.sessionID = id
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_session_resumed", "product": ProductName, "session_id": id})
		}
		fmt.Fprintf(a.Out, "已恢复会话 %s\n", id)
		fmt.Fprint(a.Out, formatChatBanner(st, id))
		return outcome, nil
	case "/compact":
		if !sessionExists(st, sessionID) {
			return outcome, a.writeChatCommandError(f.json, "session_not_persisted", "当前会话还没有可压缩的持久化对话")
		}
		limit := contextBudget(st)
		target := limit / chatCompactTargetDivisor
		if target < 1 {
			target = 1
		}
		compacted, err := xbai.CompactSession(ctx, st.sessionDir, sessionID, target, chatCompactSummarizer(st))
		if err != nil {
			return outcome, a.writeChatCommandError(f.json, "compact_failed", err.Error())
		}
		// The persistent runtime summary is a separate store that later
		// processes read through the resume context block. Refresh it too, but
		// a failure there must not hide that the transcript itself was folded.
		compactedEvents := 0
		summaryErr := ""
		if record, storeErr := xbai.NewContextStore(st.dataDir).AutoCompact(sessionID, 500); storeErr != nil {
			summaryErr = storeErr.Error()
		} else if record != nil && record.State != nil {
			compactedEvents = record.State.CompactedEvents
		}
		a.contextLimitChars = limit
		a.lastContextChars = compacted.AfterChars
		if f.json {
			payload := map[string]any{
				"type":             "chat_compacted",
				"product":          ProductName,
				"session_id":       sessionID,
				"changed":          compacted.Changed,
				"before_chars":     compacted.BeforeChars,
				"after_chars":      compacted.AfterChars,
				"before_messages":  compacted.BeforeMessages,
				"after_messages":   compacted.AfterMessages,
				"target_chars":     target,
				"limit_chars":      limit,
				"compacted_events": compactedEvents,
			}
			if summaryErr != "" {
				payload["runtime_summary_error"] = summaryErr
			}
			return outcome, a.encodeJSON(payload)
		}
		fmt.Fprint(a.Out, formatCompactOutcome(compacted, limit, compactedEvents, summaryErr))
		return outcome, nil
	case "/model":
		if strings.TrimSpace(argument) == "" {
			if f.json {
				return outcome, a.encodeJSON(map[string]any{"type": "chat_model", "product": ProductName, "model": st.cfg.LLM.Model, "provider": st.cfg.LLM.Provider})
			}
			fmt.Fprintf(a.Out, "model: %s/%s\n", st.cfg.LLM.Provider, st.cfg.LLM.Model)
			return outcome, nil
		}
		if !validChatSettingValue(argument, 240) {
			return outcome, a.writeChatCommandError(f.json, "invalid_model", "model 必须是单行、无空白且不超过 240 个字符")
		}
		provider, model := config.ParseModelReference(argument, st.cfg.LLM.Provider)
		if model == "" {
			return outcome, a.writeChatCommandError(f.json, "invalid_model", "model 不能为空")
		}
		oldProvider := st.cfg.LLM.Provider
		f.model = model
		st.cfg.LLM.Model = model
		if provider != config.CanonicalProvider(oldProvider) {
			f.provider = provider
			st.cfg.LLM.Provider = provider
			st.cfg.LLM.BaseURL = config.ProviderDefaultBaseURL(provider)
			st.cfg.LLM.WireAPI = config.ProviderDefaultWireAPI(provider)
			if strings.TrimSpace(f.apiKey) == "" {
				st.cfg.LLM.APIKey = ""
				st.cfg.LLM.AuthToken = ""
			}
			if key, ok := providerAPIKeyFromEnv(provider); ok && strings.TrimSpace(f.apiKey) == "" {
				st.cfg.LLM.APIKey = key
			}
			if token, ok := providerAuthTokenFromEnv(provider); ok && strings.TrimSpace(f.apiKey) == "" {
				st.cfg.LLM.AuthToken = token
			}
		}
		config.ApplyProviderDefaults(&st.cfg.LLM)
		st.cfg.LLM.Enabled = true
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_model_changed", "product": ProductName, "model": model, "provider": st.cfg.LLM.Provider})
		}
		fmt.Fprintf(a.Out, "model: %s/%s\n", st.cfg.LLM.Provider, model)
		return outcome, nil
	case "/profile":
		profile := strings.ToLower(strings.TrimSpace(argument))
		if profile == "" {
			if f.json {
				return outcome, a.encodeJSON(map[string]any{"type": "chat_profile", "product": ProductName, "profile": st.cfg.Runtime.ToolProfile})
			}
			fmt.Fprintf(a.Out, "profile: %s\n", st.cfg.Runtime.ToolProfile)
			return outcome, nil
		}
		if !containsString(xbai.CLIProfiles(), profile) {
			return outcome, a.writeChatCommandError(f.json, "invalid_profile", "profile 必须是 "+strings.Join(xbai.CLIProfiles(), "、"))
		}
		if (f.pentestMode || f.codeAuditMode) && profile != xbai.CLIProfilePentest {
			return outcome, a.writeChatCommandError(f.json, "security_profile_locked", "渗透/代码审计会话的工具面锁定为 pentest，不能在会话内扩权")
		}
		f.profile = profile
		st.cfg.Runtime.ToolProfile = profile
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_profile_changed", "product": ProductName, "profile": profile})
		}
		fmt.Fprintf(a.Out, "profile: %s\n", profile)
		return outcome, nil
	case "/approval":
		mode := strings.ToLower(strings.TrimSpace(argument))
		if mode == "" {
			mode = strings.ToLower(strings.TrimSpace(st.cfg.Runtime.Approval))
			if mode == "" {
				mode = string(policy.ModeAsk)
			}
		} else {
			if _, err := policy.ParseMode(mode); err != nil {
				return outcome, a.writeChatCommandError(f.json, "invalid_approval", "approval 必须是 ask、auto 或 readonly")
			}
			st.cfg.Runtime.Approval = mode
			f.approval = mode
		}
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_approval", "product": ProductName, "approval": mode})
		}
		fmt.Fprintf(a.Out, "approval: %s（Shift+Tab 可循环 ask → auto → readonly）\n", mode)
		return outcome, nil
	case "/providers":
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_providers", "product": ProductName, "pi_builtin_count": config.PiProviderCount(), "providers": config.ProviderDefinitions()})
		}
		fmt.Fprintf(a.Out, "x-bai providers (%d Pi built-ins + Ollama)\n", config.PiProviderCount())
		for _, definition := range config.ProviderDefinitions() {
			endpoint := definition.DefaultBaseURL
			if endpoint == "" {
				endpoint = "custom/credential required"
			}
			fmt.Fprintf(a.Out, "%-28s %-22s %-18s %s\n", definition.ID, definition.Support, endpoint, strings.Join(definition.APIKeyEnv, ","))
		}
		return outcome, nil
	case "/capabilities":
		report := xbai.CapabilityReport(true)
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_capabilities", "product": ProductName, "report": report})
		}
		if summary, ok := report["summary"].(map[string]any); ok {
			fmt.Fprintf(a.Out, "能力组=%v，已实现=%v，部分实现=%v，已知缺口=%v\n", summary["groups"], summary["implemented"], summary["partial"], summary["known_gaps"])
		}
		if remaining, ok := report["remaining"].([]map[string]any); ok {
			for _, group := range remaining {
				fmt.Fprintf(a.Out, "- %v：\n", group["name"])
				if gaps, ok := group["gaps"].([]string); ok {
					for _, gap := range gaps {
						fmt.Fprintf(a.Out, "  · %s\n", gap)
					}
				}
			}
		}
		return outcome, nil
	case "/tools":
		reg := agentloop.NewRegistry()
		profile := st.cfg.Runtime.ToolProfile
		if f.pentestMode || f.codeAuditMode {
			profile = xbai.CLIProfilePentest
		}
		if err := xbai.RegisterCLITools(reg, xbai.CLIRegistrationOptions{
			Profile: profile, WorkspaceRoot: st.root, DataDir: st.dataDir, SessionDir: st.sessionDir,
			ThreadID: sessionID, SecurityAssessment: securityAssessmentFor(f),
		}); err != nil {
			return outcome, a.writeChatCommandError(f.json, "tools_failed", err.Error())
		}
		if f.json {
			rows := make([]map[string]any, 0, reg.Len())
			for _, name := range reg.Names() {
				tool, ok := reg.Get(name)
				if !ok || tool == nil {
					continue
				}
				effects := agentloop.ToolEffects(tool, "{}")
				rows = append(rows, map[string]any{"name": name, "effects": effects, "risk": agentloop.ToolRisk(tool, "{}", effects), "active": tool.Active()})
			}
			return outcome, a.encodeJSON(map[string]any{"type": "chat_tools", "product": ProductName, "profile": profile, "tools": rows})
		}
		fmt.Fprintf(a.Out, "当前工具档位：%s（%d 个工具）\n", profile, reg.Len())
		for _, name := range reg.Names() {
			tool, ok := reg.Get(name)
			if !ok || tool == nil {
				continue
			}
			effects := agentloop.ToolEffects(tool, "{}")
			fmt.Fprintf(a.Out, "  %-36s effects=%-28s risk=%-8s active=%v\n", name, effects.String(), agentloop.ToolRisk(tool, "{}", effects), tool.Active())
		}
		return outcome, nil
	case "/cost":
		model := st.cfg.LLM.Model
		u := a.sessionUsage
		info, hasInfo := modelcatalog.Resolve(model)
		if f.json {
			payload := map[string]any{
				"type": "chat_cost", "product": ProductName,
				"provider": st.cfg.LLM.Provider, "model": model, "runs": a.runCount,
				"usage": map[string]any{
					"input": u.Input, "output": u.Output,
					"cache_read": u.CacheRead, "cache_write": u.CacheWrite, "total": u.Total,
				},
			}
			if hasInfo {
				payload["input_price"] = info.InputPrice
				payload["output_price"] = info.OutputPrice
				if info.CacheReadPrice > 0 {
					payload["cache_read_price"] = info.CacheReadPrice
				}
				if cost := info.CostUSD(u.Input, u.Output, u.CacheRead, u.CacheWrite); cost > 0 {
					payload["est_cost_usd"] = cost
				}
			}
			return outcome, a.encodeJSON(payload)
		}
		fmt.Fprintf(a.Out, "本会话累计用量（%d 次主 Agent 运行）\n", a.runCount)
		fmt.Fprintf(a.Out, "  model:  %s/%s\n", st.cfg.LLM.Provider, model)
		fmt.Fprintf(a.Out, "  tokens: in=%d out=%d cache_read=%d cache_write=%d total=%d\n", u.Input, u.Output, u.CacheRead, u.CacheWrite, u.Total)
		if hasInfo {
			fmt.Fprintf(a.Out, "  单价(每百万 tokens): in=$%.2f out=$%.2f", info.InputPrice, info.OutputPrice)
			if info.CacheReadPrice > 0 {
				fmt.Fprintf(a.Out, " cache_read=$%.2f", info.CacheReadPrice)
			}
			fmt.Fprintln(a.Out)
			if cost := info.CostUSD(u.Input, u.Output, u.CacheRead, u.CacheWrite); cost > 0 {
				fmt.Fprintf(a.Out, "  预计成本: $%.4f\n", cost)
			}
		} else {
			fmt.Fprintf(a.Out, "  (模型 %q 不在离线目录中，无法估算成本)\n", model)
		}
		if len(a.lastMetrics.Tools) > 0 {
			names := make([]string, 0, len(a.lastMetrics.Tools))
			for name := range a.lastMetrics.Tools {
				names = append(names, name)
			}
			sort.Strings(names)
			fmt.Fprintln(a.Out, "  最近一次各工具用量:")
			for _, name := range names {
				ts := a.lastMetrics.Tools[name]
				fmt.Fprintf(a.Out, "    %-24s calls=%d errors=%d blocked=%d millis=%d\n", name, ts.Calls, ts.Errors, ts.Blocked, ts.Millis)
			}
		}
		return outcome, nil
	case "/subagent":
		fields := strings.Fields(strings.ToLower(strings.TrimSpace(argument)))
		if len(fields) > 0 {
			switch fields[0] {
			case "on", "enable":
				if len(fields) != 1 {
					return outcome, a.writeChatCommandError(f.json, "invalid_argument", "用法: /subagent [on|off|depth <n>]")
				}
				f.subagents = true
				f.noSubagents = false
				st.cfg.Runtime.Subagents = true
			case "off", "disable":
				if len(fields) != 1 {
					return outcome, a.writeChatCommandError(f.json, "invalid_argument", "用法: /subagent [on|off|depth <n>]")
				}
				f.noSubagents = true
				f.subagents = false
				st.cfg.Runtime.Subagents = false
			case "depth":
				if len(fields) != 2 {
					return outcome, a.writeChatCommandError(f.json, "missing_argument", "用法: /subagent depth <n>（0-5）")
				}
				depth, convErr := strconv.Atoi(fields[1])
				if convErr != nil || depth < 0 || depth > 5 {
					return outcome, a.writeChatCommandError(f.json, "invalid_argument", "depth 必须是 0 到 5 之间的整数")
				}
				f.subagentDepth = depth
				f.subagentDepthSet = true
				st.cfg.Runtime.SubagentMaxDepth = depth
			default:
				return outcome, a.writeChatCommandError(f.json, "invalid_argument", "用法: /subagent [on|off|depth <n>]")
			}
		}
		if f.json {
			return outcome, a.encodeJSON(map[string]any{
				"type": "chat_subagent", "product": ProductName,
				"enabled": st.cfg.Runtime.Subagents, "max_depth": st.cfg.Runtime.SubagentMaxDepth,
				"telemetry": st.cfg.Runtime.Telemetry,
			})
		}
		fmt.Fprintf(a.Out, "子代理编排: enabled=%v max_depth=%d 遥测=%v\n", st.cfg.Runtime.Subagents, st.cfg.Runtime.SubagentMaxDepth, st.cfg.Runtime.Telemetry)
		fmt.Fprintln(a.Out, "  用法: /subagent on|off 切换开关，/subagent depth <n> 设定最大嵌套深度(0-5)")
		return outcome, nil
	case "/verbose":
		switch strings.ToLower(strings.TrimSpace(argument)) {
		case "", "toggle":
			a.setVerboseSteps(!a.verboseSteps)
		case "on", "enable", "1", "true":
			a.setVerboseSteps(true)
		case "off", "disable", "0", "false":
			a.setVerboseSteps(false)
		default:
			return outcome, a.writeChatCommandError(f.json, "invalid_argument", "用法: /verbose [on|off]")
		}
		if f.json {
			return outcome, a.encodeJSON(map[string]any{"type": "chat_verbose", "product": ProductName, "verbose": a.verboseSteps})
		}
		if a.verboseSteps {
			fmt.Fprintln(a.Out, "过程显示：详细（展开工具参数与完整结果；已全局保存，Ctrl+O 可随时切换）")
		} else {
			fmt.Fprintln(a.Out, "过程显示：精简（工具调用与结果压成一行摘要；已全局保存，Ctrl+O 可随时切换）")
		}
		return outcome, nil
	case "/loop":
		opts, parseErr := parseLoopOptions(argument, st.cfg.Runtime.LoopMaxIterations)
		if parseErr != nil {
			return outcome, a.writeChatCommandError(f.json, "invalid_argument", parseErr.Error()+"；用法: "+command.Usage)
		}
		return outcome, a.runChatLoop(ctx, st, f, sessionID, opts)
	default:
		return outcome, a.writeChatCommandError(f.json, "unsupported_command", "命令尚未实现: "+command.Name)
	}
}

func (a *App) writeChatCommandError(asJSON bool, code, message string) error {
	message = safeBannerValue(message)
	if asJSON {
		return a.encodeJSON(map[string]any{"type": "chat_command_error", "product": ProductName, "code": code, "message": message})
	}
	fmt.Fprintf(a.Out, "! %s\n", message)
	return nil
}

func validChatSettingValue(value string, maxRunes int) bool {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	return strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func nextApprovalMode(current string) string {
	switch strings.ToLower(strings.TrimSpace(current)) {
	case string(policy.ModeAsk):
		return string(policy.ModeAuto)
	case string(policy.ModeAuto):
		return string(policy.ModeReadonly)
	default:
		return string(policy.ModeAsk)
	}
}
