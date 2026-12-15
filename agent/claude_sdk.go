package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"lansu/claudesdk"
	"lansu/db"
	"lansu/intercept"
	"xbai/llm"
	"xbai/permission"
	"xbai/session"
	actool "xbai/tool"
	"xbai/transcript"
)

func (c *ChatAgent) chatClaudeSDK(ctx context.Context, agentKey, sessionID, message string, opts session.Options, emit func(db.Activity)) (string, error) {
	if c.sdkConfig.APIKey == "" {
		return "", fmt.Errorf("Claude Agent SDK model credential is unavailable")
	}
	opts.SessionID = sessionID
	ctx = transcript.WithSessionID(ctx, sessionID)
	ctx, trace := intercept.WithTrace(ctx, message, nil)
	defer trace.Finish()
	if emit != nil {
		emit(db.Activity{Worker: agentKey, Kind: "progress", Summary: "正在准备 Claude Agent SDK 工具环境"})
	}
	host, err := session.NewHostTools(ctx, opts)
	if err != nil {
		return "", err
	}
	defer host.Close()
	cfg := c.sdkConfig
	cfg.MaxTokens = opts.MaxTokens
	runCtx, abortRun := context.WithCancelCause(ctx)
	defer abortRun(nil)
	relayURL, relayToken, closeRelay, err := startClaudeRelay(ctx, cfg, c.sdkLimiter, sessionID, abortRun)
	if err != nil {
		return "", err
	}
	defer closeRelay()
	tools := []claudesdk.Tool{}
	for _, spec := range host.Specs() {
		tools = append(tools, claudesdk.Tool{Name: spec.Name, Alias: claudesdk.Alias(spec.Name), Description: spec.Description, Schema: spec.Parameters, ReadOnly: permission.IsReadOnly(toolEffectsFor(opts.Tools, spec.Name))})
	}
	var mu sync.Mutex
	var buffer strings.Builder
	bufferKind := ""
	lastText := ""
	record := func(activity db.Activity) {
		activity.Worker = agentKey
		if emit != nil {
			emit(activity)
		}
	}
	flush := func() {
		if buffer.Len() > 0 {
			text := buffer.String()
			if bufferKind == "text" {
				lastText = text
			}
			record(db.Activity{Kind: bufferKind, Summary: firstLine(text, 400), Detail: text})
			buffer.Reset()
		}
		bufferKind = ""
	}
	appendText := func(kind, text string) {
		if bufferKind != "" && bufferKind != kind {
			flush()
		}
		bufferKind = kind
		buffer.WriteString(text)
	}
	call := func(callCtx context.Context, name string, args json.RawMessage, id string) (any, error) {
		mu.Lock()
		flush()
		record(db.Activity{Kind: "tool_use", Tool: name, ToolUseID: id, Summary: name + " " + firstLine(string(args), 200), Detail: string(args)})
		mu.Unlock()
		trace.Start(id, name, args)
		result, callErr := host.Call(callCtx, name, args, id)
		text := result.Flatten()
		if callErr != nil {
			text = callErr.Error()
		}
		failed := callErr != nil || result.IsError
		trace.Complete(id, text, failed)
		mu.Lock()
		record(db.Activity{Kind: "tool_result", Tool: name, ToolUseID: id, Summary: firstLine(text, 200), Detail: text, IsError: failed})
		mu.Unlock()
		content := []map[string]any{{"type": "text", "text": text}}
		for _, extra := range result.Messages {
			if extra.Content != "" {
				content = append(content, map[string]any{"type": "text", "text": extra.Content})
			}
		}
		return map[string]any{"isError": failed, "content": content}, nil
	}
	var finalSeen bool
	stopCheck := func(stopCtx context.Context) (bool, string, error) {
		if opts.Hooks == nil {
			return false, "", nil
		}
		mu.Lock()
		currentText := strings.TrimSpace(lastText)
		if bufferKind == "text" && strings.TrimSpace(buffer.String()) != "" {
			currentText = strings.TrimSpace(buffer.String())
		}
		mu.Unlock()
		var msgs []llm.ChatMessage
		if currentText != "" {
			msgs = []llm.ChatMessage{llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock(currentText)})}
		}
		prevent, blocking, message := opts.Hooks.Stop(stopCtx, msgs)
		if prevent {
			return true, "平台要求停止执行", fmt.Errorf("platform stop check prevented completion")
		}
		return len(blocking) > 0, strings.Join(append(blocking, message), "\n"), nil
	}
	systemPrompt := strings.Join(opts.SystemPrompt, "\n\n") + "\n\nUse only LANSU MCP tools. Their working directory is " + opts.WorkingDir + ". Native Claude Code tools are disabled; the SDK's own cwd is private runtime state."
	emitEvent := func(event claudesdk.Event) {
		mu.Lock()
		defer mu.Unlock()
		switch event.Type {
		case "text", "thinking":
			appendText(event.Type, event.Text)
		case "progress":
			flush()
			record(db.Activity{Kind: "progress", Summary: firstLine(event.Text, 400), Detail: event.Text})
		case "result":
			finalSeen = true
			if strings.TrimSpace(event.Text) != "" {
				lastText = event.Text
			}
			if bufferKind == "text" && strings.TrimSpace(buffer.String()) == strings.TrimSpace(event.Text) {
				buffer.Reset()
				bufferKind = ""
			} else {
				flush()
			}
			usage := claudesdk.Usage(event)
			detail := event.Text
			if !event.Success && detail == "" {
				detail = "Claude SDK " + event.Subtype + ": " + strings.Join(event.Errors, "; ")
			}
			record(db.Activity{Kind: "result", Summary: firstLine(detail, 400), Detail: detail, IsError: !event.Success, InputTokens: &usage.Input, OutputTokens: &usage.Output, CacheReadTokens: &usage.CacheRead, CacheWriteTokens: &usage.CacheWrite})
		}
	}
	record(db.Activity{Kind: "progress", Summary: "正在启动 Claude Agent SDK，等待模型响应"})
	result, runErr := claudesdk.Run(runCtx, claudesdk.Options{
		DataDir: c.workDir, SessionID: sessionID, Model: cfg.Model, System: systemPrompt, Message: message,
		RelayURL: relayURL, RelayToken: relayToken, MaxTokens: opts.MaxTokens, MaxTurns: opts.MaxTurns, MaxDuration: opts.MaxDuration, Tools: tools, Call: call,
		Stop: stopCheck,
		Emit: emitEvent,
	})
	if opts.Settlement != nil && strings.TrimSpace(opts.Settlement.Prompt) != "" && runCtx.Err() == nil && result.Type == "result" && result.Subtype == "error_max_turns" {
		mu.Lock()
		flush()
		finalSeen = false
		record(db.Activity{Kind: "progress", Summary: "已达步数上限，正在运行 Claude SDK 收尾阶段"})
		mu.Unlock()
		settleTools := filterSDKTools(tools, opts.Settlement.DisabledTools)
		settleTurns := opts.Settlement.MaxTurns
		if settleTurns <= 0 {
			settleTurns = 3
		}
		settleResult, settleErr := claudesdk.Run(runCtx, claudesdk.Options{
			DataDir: c.workDir, SessionID: sessionID, Model: cfg.Model, System: systemPrompt, Message: opts.Settlement.Prompt,
			RelayURL: relayURL, RelayToken: relayToken, MaxTokens: opts.MaxTokens, MaxTurns: settleTurns, Tools: settleTools, Call: call,
			Stop: stopCheck,
			Emit: emitEvent,
		})
		if settleResult.Type == "result" || settleErr == nil {
			result, runErr = settleResult, settleErr
		}
	}
	if ctx.Err() == nil {
		if cause := context.Cause(runCtx); cause != nil && !errors.Is(cause, context.Canceled) {
			runErr = cause
		}
	}
	mu.Lock()
	flush()
	if !finalSeen {
		detail := "Claude SDK 会话已结束"
		if runErr != nil {
			detail = runErr.Error()
		}
		record(db.Activity{Kind: "result", Summary: firstLine(detail, 400), Detail: detail, IsError: runErr != nil})
	}
	mu.Unlock()
	return result.Text, runErr
}

func filterSDKTools(tools []claudesdk.Tool, disabled []string) []claudesdk.Tool {
	if len(disabled) == 0 {
		return tools
	}
	out := make([]claudesdk.Tool, 0, len(tools))
	for _, t := range tools {
		if permission.MatchesRules(disabled, t.Name) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func toolEffectsFor(tools []actool.Tool, name string) permission.Effects {
	for _, t := range tools {
		if t.Spec().Name == name {
			return actool.ToolEffects(t, "{}")
		}
	}
	return permission.Effects{permission.EffectUnknown}
}
