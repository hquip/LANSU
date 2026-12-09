package cliapp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"unicode"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
)

func (a *App) chat(ctx context.Context, f *flags, initial string) error {
	st, err := a.loadState(f, true)
	if err != nil {
		return err
	}
	a.ensureVerbosePref(f)
	sessionID := strings.TrimSpace(f.sessionID)
	if sessionID == "" {
		sessionID = newID("chat")
	} else if err := xbai.ValidateSessionID(sessionID); err != nil {
		return fmt.Errorf("--session: %w", err)
	}
	f.sessionID = sessionID
	if !f.json {
		fmt.Fprint(a.Out, formatChatBanner(st, sessionID))
	}
	interactiveInput := newInteractiveChatReader(a.In, a.Out)
	interactiveInput.workspaceRoot = st.root
	if historyPath, historyErr := uiHistoryPath(); historyErr == nil {
		interactiveInput.historyPath = historyPath
		interactiveInput.history = loadUIHistory(historyPath)
	}
	interactiveInput.onToggleVerbose = func() bool {
		a.setVerboseSteps(!a.verboseSteps)
		return a.verboseSteps
	}
	interactiveInput.onCycleApproval = func() string {
		if st == nil || st.cfg == nil {
			return ""
		}
		mode := nextApprovalMode(st.cfg.Runtime.Approval)
		st.cfg.Runtime.Approval = mode
		// loadState is called for every model turn; mirror the in-session choice
		// into flags so a later turn does not reload the old config value.
		f.approval = mode
		return mode
	}
	interactiveInput.describeStatus = func() (string, string) {
		// Right side is the pinned status the user should always see: context
		// gauge first (anti-amnesia), then the active model, tool profile,
		// approval mode, and a short session stub. formatInteractiveStatus keeps
		// this side intact and clips the left hint when the row is tight, so the
		// model/session never scroll away like the startup banner did.
		parts := make([]string, 0, 5)
		if gauge := formatContextGauge(a.lastContextChars, a.contextLimitChars); gauge != "" {
			parts = append(parts, gauge)
		}
		if model := chatModelLabel(st); model != "" {
			parts = append(parts, model)
		}
		if st != nil && st.cfg != nil {
			if profile := strings.TrimSpace(st.cfg.Runtime.ToolProfile); profile != "" {
				parts = append(parts, profile)
			}
			if approval := strings.TrimSpace(st.cfg.Runtime.Approval); approval != "" {
				parts = append(parts, approval)
			}
		}
		if sess := shortSessionLabel(sessionID); sess != "" {
			parts = append(parts, "#"+sess)
		}
		return "/help · Shift+Enter 换行 · @文件 · Ctrl+O 详略 · Ctrl+C 中断", strings.Join(parts, " · ")
	}
	useInteractiveInput := !f.json && interactiveInput.available()
	a.interactiveTTY = useInteractiveInput
	if useInteractiveInput {
		// The running-turn footer reuses this live editor to paint the pinned
		// input frame + status bar, so they match the idle prompt exactly.
		a.interactiveReader = interactiveInput
	}
	protectedChatReferences := f.pentestMode || f.codeAuditMode || st != nil && st.cfg != nil && strings.EqualFold(st.cfg.Runtime.ToolProfile, xbai.CLIProfilePentest)
	expandPrompt := func(prompt string) (string, error) {
		expanded, _, expandErr := expandChatFileReferences(st.root, prompt, protectedChatReferences)
		return expanded, expandErr
	}
	// Runtime interrupt is a terminal-only affordance: while an operation is in
	// flight, Ctrl+C (SIGINT) cancels that operation and returns to the input
	// box. The operation context is still derived from ctx, so SIGTERM or a
	// caller cancellation remains visible and cannot be accidentally swallowed.
	// In the raw-mode line editor Ctrl+C arrives as byte 0x03 and is handled by
	// the editor itself; this signal handler is therefore active for model/tool
	// work and long-running slash commands, not for ordinary line editing.
	type chatOperationState struct {
		mu            sync.Mutex
		activeCancel  context.CancelFunc
		activeID      uint64
		interrupted   bool
		nextOperation uint64
		activeWatch   *runKeyWatcher
	}
	var operationState chatOperationState
	// triggerInterrupt cancels whatever operation is currently active, marking it
	// an interactive interruption first. Both the SIGINT handler (Ctrl+C) and the
	// running-turn Esc watcher route through here, so the two interrupt keys share
	// one code path and one set of invariants.
	triggerInterrupt := func() {
		operationState.mu.Lock()
		cancel := operationState.activeCancel
		if cancel != nil {
			operationState.interrupted = true
		}
		operationState.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
	beginOperation := func() (context.Context, context.CancelFunc, uint64) {
		operationCtx, rawCancel := context.WithCancel(ctx)
		operationState.mu.Lock()
		operationState.nextOperation++
		id := operationState.nextOperation
		interrupt := func() {
			operationState.mu.Lock()
			if operationState.activeID == id {
				operationState.interrupted = true
			}
			operationState.mu.Unlock()
			rawCancel()
		}
		operationState.activeID = id
		operationState.activeCancel = interrupt
		operationState.interrupted = false
		operationState.mu.Unlock()
		// Watch for Esc for the life of this operation. Ctrl+C still flows through
		// the SIGINT handler below; this only adds Esc, fires the same
		// triggerInterrupt, and is a no-op off a real console.
		var watch *runKeyWatcher
		if useInteractiveInput {
			watch = startRunKeyWatch(interactiveInput.inFile, triggerInterrupt)
		}
		operationState.mu.Lock()
		operationState.activeWatch = watch
		operationState.mu.Unlock()
		controller := &chatOperationController{input: interactiveInput, interrupt: interrupt, watch: watch}
		operationCtx = context.WithValue(operationCtx, chatOperationContextKey{}, controller)
		return operationCtx, rawCancel, id
	}
	finishOperation := func(id uint64) bool {
		operationState.mu.Lock()
		interrupted := operationState.activeID == id && operationState.interrupted
		var watch *runKeyWatcher
		if operationState.activeID == id {
			watch = operationState.activeWatch
			operationState.activeID = 0
			operationState.activeCancel = nil
			operationState.interrupted = false
			operationState.activeWatch = nil
		}
		operationState.mu.Unlock()
		// Tear the watcher down outside the lock: its onEsc callback also takes
		// operationState.mu, so closing it (which joins the goroutine) under the
		// lock could deadlock.
		if watch != nil {
			watch.close()
		}
		return interrupted
	}
	if useInteractiveInput {
		interruptCh := make(chan os.Signal, 1)
		signal.Notify(interruptCh, os.Interrupt)
		interruptDone := make(chan struct{})
		defer func() {
			close(interruptDone)
			signal.Stop(interruptCh)
		}()
		go func() {
			for {
				select {
				case <-interruptDone:
					return
				case <-interruptCh:
					triggerInterrupt()
				}
			}
		}()
	}
	var pipeReader *bufio.Reader
	if !useInteractiveInput {
		pipeReader = bufio.NewReader(a.In)
	}
	previousApprovalIn := a.approvalIn
	if interactiveInput.in != nil {
		a.approvalIn = interactiveInput.in
	} else if pipeReader != nil {
		a.approvalIn = pipeReader
	}
	defer func() { a.approvalIn = previousApprovalIn }()
	// Run an optional command-line prompt through the same cancellation path as
	// later turns. Previously the signal handler was installed only after this
	// initial run, so Ctrl+C could terminate the whole process unexpectedly.
	if initial != "" {
		initialPrompt, expandErr := expandPrompt(initial)
		if expandErr != nil {
			return expandErr
		}
		runCtx, cancel, operationID := beginOperation()
		runErr := a.run(runCtx, f, initialPrompt, "")
		interrupted := finishOperation(operationID)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if interrupted && useInteractiveInput {
			fmt.Fprintln(a.Out, "\n⋯ 已中断当前任务（会话已保留，可继续输入，或用 /exit 退出）")
		} else if runErr != nil && !errors.Is(runErr, agentloop.ErrMaxSteps) {
			return runErr
		}
	}
	for {
		var rawLine string
		if useInteractiveInput {
			rawLine, err = interactiveInput.ReadLine()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
		} else {
			if !f.json {
				fmt.Fprint(a.Out, "\nx-bai > ")
			}
			var readErr error
			rawLine, readErr = readChatPipeLine(pipeReader)
			if errors.Is(readErr, io.EOF) && rawLine == "" {
				break
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return readErr
			}
		}
		trimmedLine := strings.TrimSpace(rawLine)
		if trimmedLine == "" {
			continue
		}
		operationCtx, operationCancel, operationID := beginOperation()
		commandOutcome, commandErr := a.executeChatCommand(operationCtx, st, f, sessionID, rawLine)
		interrupted := finishOperation(operationID)
		operationCancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if interrupted {
			if useInteractiveInput {
				fmt.Fprintln(a.Out, "\n⋯ 已中断当前任务（会话已保留，可继续输入，或用 /exit 退出）")
				continue
			}
			return context.Canceled
		}
		if commandErr != nil {
			return commandErr
		}
		if commandOutcome.Handled {
			if commandOutcome.SessionID != sessionID {
				// A command switched sessions (/new, /clear, /resume). Re-measure
				// the gauge now so the status line reflects the thread the next
				// turn continues instead of the previous session's fill level.
				a.noteSessionContext(st, commandOutcome.SessionID)
			}
			sessionID = commandOutcome.SessionID
			if commandOutcome.Exit {
				return nil
			}
			continue
		}
		resumeID := ""
		if sessionExists(st, sessionID) {
			resumeID = sessionID
		}
		prompt := rawLine
		if commandOutcome.ExpandedPrompt != "" {
			prompt = commandOutcome.ExpandedPrompt
		}
		if commandOutcome.ExpandedPrompt != "" || !strings.HasPrefix(trimmedLine, "/") {
			var expandErr error
			prompt, expandErr = expandPrompt(prompt)
			if expandErr != nil {
				if useInteractiveInput {
					fmt.Fprintf(a.Out, "! %v\n", expandErr)
					continue
				}
				return expandErr
			}
		}
		runCtx, cancel, operationID := beginOperation()
		// Keep leading/trailing whitespace and embedded newlines in normal
		// prompts (code/log pastes depend on them). Command parsing trims its own
		// input, while the model task should receive the user's exact text.
		runErr := a.run(runCtx, f, prompt, resumeID)
		interrupted = finishOperation(operationID)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if interrupted {
			if useInteractiveInput {
				fmt.Fprintln(a.Out, "\n⋯ 已中断当前任务（会话已保留，可继续输入，或用 /exit 退出）")
				continue
			}
			return context.Canceled
		}
		if runErr != nil {
			if errors.Is(runErr, context.Canceled) {
				// A context cancellation not caused by the interactive signal is
				// owned by the caller and must not turn into a silently looping chat.
				return runErr
			}
			if !errors.Is(runErr, agentloop.ErrMaxSteps) {
				return runErr
			}
		}
	}
	return nil
}

const maxChatPipeLineBytes = 4 << 20

func readChatPipeLine(reader *bufio.Reader) (string, error) {
	if reader == nil {
		return "", io.EOF
	}
	line, err := reader.ReadString('\n')
	if len(line) > maxChatPipeLineBytes {
		return "", fmt.Errorf("chat input line exceeds %d bytes", maxChatPipeLineBytes)
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if len(line) > 0 {
		return line, err
	}
	return line, err
}

func formatChatBanner(st *state, sessionID string) string {
	model, workspace, profile, approval := "未配置", "-", "-", "-"
	if st != nil {
		workspace = safeBannerValue(st.root)
		if st.cfg != nil {
			provider := safeBannerValue(st.cfg.LLM.Provider)
			configuredModel := safeBannerValue(st.cfg.LLM.Model)
			switch {
			case provider != "" && configuredModel != "":
				model = provider + "/" + configuredModel
			case configuredModel != "":
				model = configuredModel
			case provider != "":
				model = provider + "/未配置"
			}
			profile = safeBannerValue(st.cfg.Runtime.ToolProfile)
			approval = safeBannerValue(st.cfg.Runtime.Approval)
		}
	}
	if workspace == "" {
		workspace = "-"
	}
	if profile == "" {
		profile = "-"
	}
	if approval == "" {
		approval = "-"
	}
	sessionID = safeBannerValue(sessionID)
	if sessionID == "" {
		sessionID = "-"
	}
	return fmt.Sprintf("\n╭─ x-bai · 渗透测试与代码审计 CLI\n│ model      %s\n│ workspace  %s\n│ profile    %s · approval %s\n│ session    %s\n╰─ 输入 /help 查看命令 · Shift+Enter/粘贴支持多行 · Ctrl+O 切换过程详略\n", model, workspace, profile, approval, sessionID)
}

// chatModelLabel builds the "provider/model" label for the pinned status bar.
// It applies the same control-character scrubbing as the banner so a hostile
// model or provider name cannot inject escapes into the footer, and returns ""
// when nothing is configured so the caller omits the segment.
func chatModelLabel(st *state) string {
	if st == nil || st.cfg == nil {
		return ""
	}
	provider := strings.TrimSpace(safeBannerValue(st.cfg.LLM.Provider))
	model := strings.TrimSpace(safeBannerValue(st.cfg.LLM.Model))
	switch {
	case provider != "" && model != "":
		return provider + "/" + model
	case model != "":
		return model
	case provider != "":
		return provider
	default:
		return ""
	}
}

// shortSessionLabel condenses a session id for the status bar: control
// characters scrubbed, the conventional "chat-" prefix dropped, and the rest
// clipped to a recognizable stub. Returns "" for an empty id so the caller can
// omit the segment.
func shortSessionLabel(id string) string {
	id = strings.TrimSpace(safeBannerValue(id))
	if id == "" {
		return ""
	}
	stub := strings.TrimPrefix(id, "chat-")
	if stub == "" {
		stub = id
	}
	const maxRunes = 8
	if r := []rune(stub); len(r) > maxRunes {
		stub = string(r[:maxRunes])
	}
	return stub
}

func chatStatusPayload(st *state, sessionID string) map[string]any {
	return (&App{}).chatStatusPayload(st, sessionID)
}

func (a *App) chatStatusPayload(st *state, sessionID string) map[string]any {
	status := map[string]any{
		"type":       "chat_status",
		"product":    ProductName,
		"version":    Version,
		"session_id": safeBannerValue(sessionID),
	}
	if a != nil {
		status["run_count"] = a.runCount
		status["verbose"] = a.verboseSteps
		status["context_used_chars"] = a.lastContextChars
		status["context_limit_chars"] = a.contextLimitChars
		if percent, ok := contextPercent(a.lastContextChars, a.contextLimitChars); ok {
			status["context_percent"] = percent
		}
		status["usage"] = a.sessionUsage
	}
	if st == nil {
		return status
	}
	status["workspace"] = safeBannerValue(st.root)
	if st.cfg != nil {
		status["provider"] = safeBannerValue(st.cfg.LLM.Provider)
		status["model"] = safeBannerValue(st.cfg.LLM.Model)
		status["profile"] = safeBannerValue(st.cfg.Runtime.ToolProfile)
		status["approval"] = safeBannerValue(st.cfg.Runtime.Approval)
	}
	return status
}

func (a *App) chatRuntimeStatusText() string {
	if a == nil {
		return ""
	}
	var b strings.Builder
	if gauge := formatContextGauge(a.lastContextChars, a.contextLimitChars); gauge != "" {
		fmt.Fprintf(&b, "运行状态: %s · runs=%d\n", gauge, a.runCount)
	} else if a.runCount > 0 {
		fmt.Fprintf(&b, "运行状态: runs=%d\n", a.runCount)
	}
	if a.runCount > 0 {
		u := a.sessionUsage
		fmt.Fprintf(&b, "tokens: input=%d output=%d cache_read=%d total=%d\n", u.Input, u.Output, u.CacheRead, u.Total)
	}
	return b.String()
}

func safeBannerValue(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	return compact(value, 240)
}
