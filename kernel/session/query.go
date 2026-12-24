package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
	"xbai/acceptance"
	"xbai/compaction"
	"xbai/config"
	"xbai/dispatch"
	"xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/modelcatalog"
	"xbai/permission"
	"xbai/sandbox"
	"xbai/scope"
	"xbai/tool"
	"xbai/transcript"
)

type invocation struct {
	budgetContinuations, budgetPrevious, budgetDelta int
	toolCancels                                      map[string]context.CancelFunc
	in                                               QueryInput
	deps                                             QueryDeps
	runtime                                          *RuntimeOptions
	send                                             func(Event) bool
	mu                                               sync.Mutex
	history                                          []llm.ChatMessage
	usage, childUsage                                llm.TokenUsage
	metrics                                          *harness.RunMetrics
	turns                                            int
	started                                          time.Time
	settling                                         bool
	phase                                            string
	results                                          map[string]tool.Result
	inputs                                           map[string]string
	seen                                             map[string]bool
	toolNames                                        map[string]string
	diskErr                                          error
	isolation                                        *sandbox.Runner
	children                                         sync.WaitGroup
}

func runQuery(parent context.Context, in QueryInput, deps QueryDeps) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		if deps.CallModel == nil && in.Provider != nil {
			deps.CallModel = in.Provider.Stream
		}
		if deps.CallModelSync == nil && in.Provider != nil {
			deps.CallModelSync = in.Provider.Complete
		}
		cfg := in.Runtime
		var err error
		if cfg == nil {
			cfg, err = RuntimeConfiguration(ctx)
		} else {
			err = cfg.Validate()
		}
		if err != nil {
			yield(Event{Kind: KindResult, Terminal: &Terminal{Reason: ReasonModelError, Err: err, Messages: in.Messages}}, nil)
			return
		}
		id := in.AgentID
		if id == "" {
			id = transcript.NewID()
		}
		ctx = transcript.WithSessionID(ctx, id)
		runtime := dispatch.FromContext(ctx)
		if runtime == nil {
			limits := dispatch.Limits{}
			if cfg != nil {
				limits = cfg.Limits()
			}
			root := ""
			if in.WorkingDir != "" {
				root = filepath.Join(in.WorkingDir, ".xbai", "agents")
			}
			runtime = dispatch.New(limits, root)
			ctx = dispatch.WithRuntime(ctx, runtime)
		}
		owner := ""
		if current := dispatch.Current(ctx); current != nil {
			owner = current.ID
		}
		role := in.ChildRole
		if role == "" {
			role = "application"
		}
		ctx, lease, err := runtime.Enter(ctx, id, owner, in.ChildName, role, in.WorkingDir)
		if err != nil {
			yield(Event{Kind: KindResult, Terminal: &Terminal{Reason: ReasonModelError, Err: err, Messages: in.Messages}}, nil)
			return
		}
		defer lease.End(nil)
		defer runtime.CancelDescendants(id)
		if cfg != nil && cfg.Observe != nil {
			cfg.Observe(ctx, id, runtime)
		}
		var eventMu sync.Mutex
		stopped := false
		send := func(event Event) bool {
			eventMu.Lock()
			defer eventMu.Unlock()
			if stopped {
				return false
			}
			if !yield(event, nil) {
				stopped = true
				cancel()
				return false
			}
			return true
		}
		defer func() { eventMu.Lock(); stopped = true; eventMu.Unlock() }()
		state := &invocation{in: in, deps: deps, runtime: cfg, send: send, history: llm.CloneMessages(llm.ExpandMessages(in.Messages)), started: time.Now(), results: map[string]tool.Result{}, inputs: map[string]string{}, seen: map[string]bool{}, toolCancels: map[string]context.CancelFunc{}, phase: "model"}
		for _, m := range state.history {
			if m.Role == llm.RoleTool {
				state.seen[m.ToolCallID] = true
			}
		}
		if cfg != nil && sandbox.Enabled(cfg.Sandbox) && needsHostIsolation(filterDisallowedTools(in.Tools, in.DisallowedTools)) {
			if !send(Event{Kind: KindProgress, Text: "正在准备隔离工具环境"}) {
				return
			}
			state.isolation, err = sandbox.New(ctx, cfg.Sandbox, in.WorkingDir)
			if err != nil {
				send(Event{Kind: KindResult, Terminal: &Terminal{Reason: ReasonModelError, Err: err, Messages: state.history}})
				return
			}
			defer state.isolation.Close()
		}
		turns := in.MaxTurns
		if turns <= 0 {
			turns = 1 << 28
		}
		if !send(Event{Kind: KindProgress, Text: "正在请求模型，等待首个响应"}) {
			return
		}
		final, runErr := state.run(ctx, turns, nil)
		reason := ReasonCompleted
		switch {
		case errors.Is(runErr, harness.ErrMaxSteps) || errors.Is(runErr, harness.ErrSpinLoop):
			reason = ReasonMaxTurns
		case errors.Is(runErr, errDuration):
			reason = ReasonTimeout
		case errors.Is(runErr, errPrevented):
			reason = ReasonStopHookPrevented
			runErr = nil
		case errors.Is(runErr, harness.ErrStopLoop):
			reason = ReasonStopHookPrevented
		case runErr != nil:
			reason = ReasonModelError
			if ctx.Err() != nil || errors.Is(runErr, harness.ErrAborted) {
				reason = ReasonAbortedStreaming
				state.mu.Lock()
				if state.phase == "tool" {
					reason = ReasonAbortedTools
				}
				state.mu.Unlock()
			} else if compaction.IsContextOverflowError(runErr) {
				reason = ReasonPromptTooLong
			}
		}
		if reason == ReasonMaxTurns || reason == ReasonTimeout {
			// The main loop ended due to budget exhaustion rather than a completed
			// final turn; discard any stale pre-budget text so Terminal.Text only
			// reflects a fresh settlement wrap-up (or stays empty for diagnostic
			// terminal rendering).
			final = ""
		}
		if (reason == ReasonMaxTurns || reason == ReasonTimeout) && in.Settlement != nil && ctx.Err() == nil {
			prompt := in.Settlement.Prompt
			if alternate := in.Settlement.PromptByReason[reason]; alternate != "" {
				prompt = alternate
			}
			if prompt != "" {
				state.settling = true
				state.history = llm.RepairPendingToolTail(state.history)
				state.history = append(state.history, llm.UserText(prompt))
				if in.writer != nil {
					state.diskErr = in.writer.Checkpoint(state.history)
				}
				settlementCtx := ctx
				cancelSettlement := func() {}
				if in.MaxDuration > 0 {
					reserve := min(max(in.MaxDuration/10, 15*time.Second), 2*time.Minute)
					settlementCtx, cancelSettlement = context.WithTimeoutCause(ctx, reserve, errDuration)
				}
				settled, wrapErr := state.run(settlementCtx, max(1, in.Settlement.MaxTurns), in.Settlement.DisabledTools)
				settlementExpired := context.Cause(settlementCtx) == errDuration
				cancelSettlement()
				if settled != "" {
					final = settled
				}
				if wrapErr != nil && !errors.Is(wrapErr, harness.ErrMaxSteps) && !errors.Is(wrapErr, harness.ErrSpinLoop) && !settlementExpired {
					runErr = wrapErr
					reason = ReasonModelError
				} else {
					runErr = nil
				}
			}
		}
		if reason == ReasonMaxTurns || reason == ReasonTimeout {
			runErr = nil
		}
		if runErr != nil || ctx.Err() != nil || reason == ReasonStopHookPrevented || reason == ReasonMaxTurns || reason == ReasonTimeout {
			cancel()
			runtime.CancelDescendants(id)
		}
		state.children.Wait()
		total := state.usage
		state.mu.Lock()
		total = total.Add(state.childUsage)
		state.mu.Unlock()
		if total != state.usage {
			send(Event{Kind: KindUsage, Usage: &total})
		}
		verified := acceptance.Result{}
		if in.acceptance != nil && runErr == nil && reason == ReasonCompleted {
			verified, runErr = acceptance.Check(ctx, in.WorkingDir, final, *in.acceptance, nil)
			if runErr != nil {
				reason = ReasonAcceptanceFailed
			}
		}
		if state.diskErr != nil {
			runErr = state.diskErr
			reason = ReasonModelError
		}
		runtime.Registry.Finish(id, final, verified)
		lease.End(runErr)
		state.mu.Lock()
		var metricsCopy *harness.RunMetrics
		if state.metrics != nil {
			cp := *state.metrics
			cp.Spans = append([]harness.PhaseSpan(nil), state.metrics.Spans...)
			metricsCopy = &cp
		}
		state.mu.Unlock()
		send(Event{Kind: KindResult, Terminal: &Terminal{Reason: reason, Err: runErr, Messages: llm.CloneMessages(state.history), Usage: total, Turns: state.turns, Text: final, Metrics: metricsCopy}})
	}
}
func (s *invocation) policy() permission.PolicyContext {
	mode := s.in.PermissionMode
	if s.in.ReadOnly {
		mode = permission.ModeReadonly
	}
	return permission.PolicyContext{Mode: mode, WorkingDir: s.in.WorkingDir, Allowed: s.in.AllowedTools, Disallowed: s.in.DisallowedTools}
}
func (s *invocation) run(ctx context.Context, maxTurns int, disabled []string) (string, error) {
	registry := tool.NewRegistry()
	blocked := map[string]bool{}
	for _, name := range disabled {
		blocked[name] = true
	}
	allowHostShell := s.runtime != nil && config.NormalizedSandboxProfile(s.runtime.Sandbox.Profile) == "host"
	for _, t := range s.in.Tools {
		name := t.Spec().Name
		if permission.MatchesRules(s.in.DisallowedTools, name) {
			continue
		}
		if s.in.RequireShellSandbox && s.isolation == nil && !allowHostShell && (name == "Bash" || strings.HasPrefix(strings.ToLower(name), "shell_")) {
			continue
		}
		if blocked[name] || name == tool.SearchExtraToolsName || name == tool.ExecuteExtraToolName {
			continue
		}
		if s.isolation != nil && sandbox.HostToolSupported(name) {
			t = isolated{Tool: t, runner: s.isolation, readonly: s.in.ReadOnly, root: s.in.WorkingDir}
		}
		registry.Register(t)
	}
	s.addChildren(registry)
	rules := permission.Rules{Context: s.policy, Ask: s.in.CanUseTool, Inspect: func(ctx context.Context, request permission.ApprovalRequest) permission.CheckResult {
		if t, ok := registry.Get(request.Tool); ok {
			return tool.Inspect(ctx, t, request.Args, s.policy())
		}
		if request.Tool == tool.SearchExtraToolsName || request.Tool == tool.ExecuteExtraToolName {
			return permission.Permit()
		}
		// Permit runner-injected built-in read-only runtime tools that are
		// registered onto Runner's isolated registry copy inside Runner.Run.
		if request.Tool == "read_tool_output" && strings.TrimSpace(s.in.ToolOutputDir) != "" {
			return permission.Permit()
		}
		if config.ArchivedContext(s.in.ContextBackend) {
			switch request.Tool {
			case "compress_context", "read_context_archive", "read_context_message":
				return permission.Permit()
			}
		}
		return permission.Reject("unknown tool")
	}}
	// Re-bind RunToolPipeline and macro tools to the active sandboxed registry
	// and enforce permission.Rules.Approve + PreToolUse on every nested step so
	// pipelines can never bypass container isolation or host approval gates.
	beforeNestedStep := func(stepCtx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error) {
		t, ok := registry.Get(toolName)
		if !ok {
			return nil, fmt.Errorf("tool %q is not available in this session", toolName)
		}
		dec, err := rules.Approve(stepCtx, permission.ApprovalRequest{Tool: toolName, Args: string(args), Effects: tool.ToolEffects(t, string(args))})
		if err != nil {
			return nil, err
		}
		if !dec.Allowed {
			reason := strings.TrimSpace(dec.Reason)
			if reason == "" {
				reason = "denied by permission policy"
			}
			return nil, fmt.Errorf("%s", reason)
		}
		if dec.Arguments != nil {
			args = json.RawMessage(*dec.Arguments)
		}
		if s.in.Hooks != nil {
			blocked, reason, updated := s.in.Hooks.PreToolUse(stepCtx, toolName, args)
			if blocked {
				if strings.TrimSpace(reason) == "" {
					reason = "blocked by PreToolUse hook"
				}
				return nil, fmt.Errorf("%s", reason)
			}
			if len(updated) > 0 {
				args = updated
			}
		}
		return args, nil
	}
	type registryBinder interface {
		BindToolRegistry(reg *tool.Registry, beforeStep func(context.Context, string, json.RawMessage) (json.RawMessage, error))
	}
	type toolUnwrapper interface {
		Unwrap() tool.Tool
	}
	for _, name := range registry.Names() {
		t, ok := registry.Get(name)
		if !ok {
			continue
		}
		for depth, cur := 0, t; cur != nil && depth < 16; depth++ {
			if rb, ok := cur.(registryBinder); ok {
				rb.BindToolRegistry(registry, beforeNestedStep)
			}
			u, ok := cur.(toolUnwrapper)
			if !ok {
				break
			}
			cur = u.Unwrap()
		}
	}
	restrictHostSubprocess := s.in.RequireShellSandbox && s.isolation == nil &&
		strings.TrimSpace(os.Getenv("LANSU_ALLOW_HOST_DEBUGGER")) != "1" &&
		strings.TrimSpace(os.Getenv("XBAI_ALLOW_HOST_DEBUGGER")) != "1"
	execution := &tool.ExecutionContext{ReadRoots: append([]string(nil), s.in.ReadRoots...), WorkingDir: s.in.WorkingDir, AgentID: s.in.AgentID, OutputDir: s.in.ToolOutputDir, MaxOutputChars: s.in.MaxToolOutputChars, Env: append([]string(nil), s.in.BashEnv...), DefaultHashline: s.in.DefaultHashline, RestrictHostSubprocess: restrictHostSubprocess, Tasks: s.in.jobs, Emit: func(progress tool.ProgressInfo) { s.send(Event{Kind: KindProgress, Text: progress.Message}) }}
	ctx = tool.WithExecutionContext(ctx, execution)
	ctx = tool.WithResultSink(ctx, func(call tool.CallInfo, result tool.Result) {
		s.mu.Lock()
		s.results[call.ID] = result
		s.inputs[call.ID] = call.Arguments
		s.mu.Unlock()
	})
	adapter := &modelAdapter{session: s}
	stopWarm := adapter.startCacheWarmer(ctx)
	defer stopWarm()
	var continuedSettlement strings.Builder
	callbacks := &hook.Hooks{Stop: func(ctx context.Context, request hook.StopRequest) hook.StopDecision {
		if s.in.Hooks != nil {
			prevent, blocking, message := s.in.Hooks.Stop(context.WithValue(ctx, settlementPhaseKey{}, s.settling), request.Messages)
			if prevent {
				return hook.StopDecision{Err: errPrevented}
			}
			if len(blocking) > 0 {
				return hook.StopDecision{Continue: true, Context: strings.Join(append(blocking, message), "\n")}
			}
		}
		if !s.settling && s.in.TokenBudget > 0 {
			delta := s.usage.Output - s.budgetPrevious
			stalled := s.budgetContinuations >= 3 && delta < 100 && s.budgetDelta < 100
			if !stalled && s.budgetContinuations < 16 && s.usage.Output < s.in.TokenBudget*9/10 {
				s.budgetContinuations++
				s.budgetPrevious = s.usage.Output
				s.budgetDelta = delta
				return hook.StopDecision{Continue: true, Context: fmt.Sprintf("Used %d of %d output tokens. Continue outstanding work, then provide a final result within that budget.", s.usage.Output, s.in.TokenBudget)}
			}
		}
		return hook.StopDecision{}
	}, AfterToolCall: func(ctx context.Context, call llm.ToolCall, text string) {
		s.mu.Lock()
		input := s.inputs[call.ID]
		result, present := s.results[call.ID]
		cancelTool := s.toolCancels[call.ID]
		delete(s.toolCancels, call.ID)
		delete(s.inputs, call.ID)
		s.mu.Unlock()
		if cancelTool != nil {
			cancelTool()
		}
		if input == "" {
			input = call.Arguments
		}
		if s.in.Hooks != nil {
			raw, _ := json.Marshal(text)
			s.in.Hooks.PostToolUse(ctx, call.Name, []byte(input), raw, (present && result.IsError) || strings.HasPrefix(text, "error:") || strings.HasPrefix(text, "blocked:"))
		}
	}}
	if native := s.in.NativeHooks; native != nil {
		callbacks.BeforeModel = native.BeforeModel
		callbacks.RewriteModelMessages = native.RewriteModelMessages
		callbacks.AfterModel = native.AfterModel
		callbacks.BeforeToolCall = native.BeforeToolCall
		callbacks.RewriteToolResult = native.RewriteToolResult
		callbacks.SessionStart = native.SessionStart
		callbacks.SessionEnd = native.SessionEnd
		callbacks.SubagentStart = native.SubagentStart
		callbacks.SubagentEnd = native.SubagentEnd
		callbacks.BeforeSettle = native.BeforeSettle
		callbacks.UserPromptSubmit = native.UserPromptSubmit
		previousStop := callbacks.Stop
		callbacks.Stop = func(ctx context.Context, request hook.StopRequest) hook.StopDecision {
			decision := previousStop(ctx, request)
			if decision.Err != nil || decision.Continue {
				return decision
			}
			return native.RunStop(ctx, request)
		}
		previousAfter := callbacks.AfterToolCall
		callbacks.AfterToolCall = func(ctx context.Context, call llm.ToolCall, text string) {
			previousAfter(ctx, call, text)
			native.RunAfterTool(ctx, call, text)
		}
	}
	emptyTurnRetries := s.in.EmptyTurnRetries
	if emptyTurnRetries == 0 {
		emptyTurnRetries = 2
	} else if emptyTurnRetries < 0 {
		emptyTurnRetries = 0
	}
	var outputStore *tool.OutputStore
	if strings.TrimSpace(s.in.ToolOutputDir) != "" {
		outputStore = tool.NewOutputStore(filepath.Join(s.in.ToolOutputDir, "saved_outputs"))
	}
	runner := &harness.Runner{ContextBackend: s.in.ContextBackend, ContextRoot: s.in.ContextDirectory, OutputStore: outputStore, Provider: adapter, Tools: registry, Approver: rules, Hooks: callbacks, SessionID: s.in.AgentID, UseSeedMessages: true, SeedMessages: llm.CloneMessages(s.history), MaxSteps: maxTurns, MaxConcurrency: s.in.MaxConcurrency, LLMRetries: -1, OutputRecoveryTurns: 3, EmptyTurnRetries: emptyTurnRetries, InFlightDeadEndTurns: s.in.InFlightDeadEndTurns, MaxInFlightRewinds: s.in.MaxInFlightRewinds, MaxToolResultChars: max(s.in.MaxToolOutputChars, 30000), MaxContextChars: 600000, Cfg: config.LLMConfig{Model: "configured-service", MaxTokens: s.in.MaxTokens}, BeforeTool: func(ctx context.Context, name, args string) (context.Context, error) {
		if s.diskErr != nil {
			return ctx, s.diskErr
		}
		if s.in.UnlockSet != nil {
			for _, deferred := range s.in.DeferredTools {
				if deferred == name && !s.in.UnlockSet.Has(name) {
					return ctx, fmt.Errorf("tool requires its skill to be loaded")
				}
			}
		}
		if !s.settling && s.in.MaxDuration > 0 {
			t, _ := registry.Get(name)
			delegating := false
			if v, ok := tool.UnwrapAs[tool.DelegationTool](t); ok {
				delegating = v.DelegatesTools()
			}
			if !delegating {
				var release context.CancelFunc
				ctx, release = context.WithDeadline(ctx, s.started.Add(s.in.MaxDuration))
				s.mu.Lock()
				s.toolCancels[tool.CallFromContext(ctx).ID] = release
				s.mu.Unlock()
			}
		}
		return ctx, nil
	}, AfterApprovalArguments: func(ctx context.Context, name, args string) (string, error) {
		if s.in.Hooks == nil {
			return args, nil
		}
		blocked, reason, updated := s.in.Hooks.PreToolUse(ctx, name, []byte(args))
		if blocked {
			return "", fmt.Errorf("%s", reason)
		}
		if len(updated) > 0 && string(updated) != args {
			t, ok := registry.Get(name)
			if !ok {
				return "", fmt.Errorf("unknown rewritten tool")
			}
			decision, err := rules.Approve(ctx, permission.ApprovalRequest{Tool: name, Args: string(updated), Effects: tool.ToolEffects(t, string(updated))})
			if err != nil {
				return "", err
			}
			if !decision.Allowed {
				return "", fmt.Errorf("%s", decision.Reason)
			}
			if decision.Arguments != nil {
				return *decision.Arguments, nil
			}
			return string(updated), nil
		}
		return args, nil
	}, ToolMessages: func(id string) []llm.ChatMessage {
		s.mu.Lock()
		msgs := llm.CloneMessages(s.results[id].Messages)
		delete(s.results, id)
		s.mu.Unlock()
		return msgs
	}, FullCheckpoint: func(messages []llm.ChatMessage) {
		if s.settling {
			adapter.settlementText.Reset()
		}
		s.history = llm.CloneMessages(messages)
		if s.in.writer != nil && s.diskErr == nil {
			s.diskErr = s.in.writer.Checkpoint(messages)
		}
		s.mu.Lock()
		if s.toolNames == nil {
			s.toolNames = map[string]string{}
		}
		for _, message := range messages {
			for _, call := range message.ToolUses() {
				if call.ID != "" {
					s.toolNames[call.ID] = call.Name
				}
			}
		}
		s.mu.Unlock()
		for _, message := range messages {
			if message.Role == llm.RoleTool {
				s.result(message.ToolCallID, message.Content, false)
			}
		}
	}, Notifications: func(context.Context) []string {
		if s.in.jobs != nil {
			return s.in.jobs.DrainNotifications()
		}
		return nil
	}, Emit: func(step harness.Step) {
		switch step.Kind {
		case harness.StepDelta:
			if s.settling {
				adapter.settlementText.WriteString(step.Text)
			}
			s.send(Event{Kind: KindText, Text: step.Text})
		case harness.StepRecovery:
			switch step.Outcome {
			case "ttsr_rollback":
				adapter.settlementText.Reset()
				s.send(Event{Kind: KindRollback, Text: step.Text})
			case "steer":
				s.send(Event{Kind: KindSteer, Text: step.Text})
			case "follow_up":
				s.send(Event{Kind: KindFollowUp, Text: step.Text})
			default:
				s.send(Event{Kind: KindProgress, Text: step.Text})
			}
		case harness.StepToolCall:
			s.mu.Lock()
			s.phase = "tool"
			s.mu.Unlock()
			part := llm.Part{Type: llm.BlockToolUse, ID: step.CallID, Name: step.Tool, Input: json.RawMessage(step.Args)}
			s.send(Event{Kind: KindToolUse, ToolUse: &part})
		case harness.StepToolResult:
			s.result(step.CallID, step.Text, step.Outcome == "failed", step.Tool)
		}
	}}
	if !s.settling && s.in.MaxDuration > 0 {
		runner.BeforeModel = func(parent context.Context) (context.Context, context.CancelFunc, error) {
			deadline := s.started.Add(s.in.MaxDuration)
			if !time.Now().Before(deadline) {
				return parent, func() {}, errDuration
			}
			derived, cancel := context.WithDeadlineCause(parent, deadline, errDuration)
			return derived, cancel, nil
		}
	}
	budgets := adapter.RouteBudgetsContext(ctx)
	minRouteWindow := 0
	for _, b := range budgets {
		if b.ContextWindowTokens > 0 && (minRouteWindow == 0 || b.ContextWindowTokens < minRouteWindow) {
			minRouteWindow = b.ContextWindowTokens
		}
	}
	if len(budgets) > 0 && strings.TrimSpace(budgets[0].Model) != "" {
		runner.Cfg.Model = strings.TrimSpace(budgets[0].Model)
	}
	if s.in.Compaction != nil && s.in.Compaction.ContextWindow > 0 {
		if minRouteWindow > 0 && s.in.Compaction.ContextWindow >= minRouteWindow && budgets[0].ContextWindowTokens > 0 {
			runner.ContextWindowTokens = budgets[0].ContextWindowTokens
		} else {
			runner.ContextWindowTokens = s.in.Compaction.ContextWindow
		}
	} else if len(budgets) > 0 && budgets[0].ContextWindowTokens > 0 {
		runner.ContextWindowTokens = budgets[0].ContextWindowTokens
	}
	charWindow := runner.ContextWindowTokens
	if minRouteWindow > 0 && (charWindow == 0 || minRouteWindow < charWindow) {
		charWindow = minRouteWindow
	}
	if charWindow > 0 {
		runner.MaxContextChars = charWindow * 4
	}
	if s.in.Compaction != nil && s.in.Compaction.EnableLLMSummary && !s.settling && !config.ArchivedContext(s.in.ContextBackend) {
		runner.EnableModelSummary(adapter)
	}
	if len(s.in.SystemPrompt) > 0 {
		fixed := make([]llm.ChatMessage, 0, len(s.in.SystemPrompt))
		for _, text := range s.in.SystemPrompt {
			fixed = append(fixed, llm.ChatMessage{Role: "system", Content: text})
		}
		runner.FixedPromptTokens = llm.EstimateMessagesTokens(fixed)
	}
	if s.settling {
		runner.OnOutputContinuation = func(text string) {
			continuedSettlement.WriteString(text)
		}
	}
	runner.ResetToolBatchRepairsOnProgress = s.in.ResetToolBatchRepairsOnProgress
	runner.MaxConsecutiveBlockedTurns = harness.DefaultMaxConsecutiveBlocked
	runner.MaxConsecutiveFailedTurns = harness.DefaultMaxConsecutiveFailed
	runner.MaxConsecutiveStopContinues = harness.DefaultMaxConsecutiveStopLoops
	runner.RepeatableTools = append([]string(nil), s.in.RepeatableTools...)
	runner.StreamRules = append([]harness.StreamRule(nil), s.in.StreamRules...)
	runner.MaxStreamRollbacks = s.in.MaxStreamRollbacks
	runner.Settling = s.settling
	if !s.settling {
		runner.Control = s.in.Control
	}
	if s.in.SelectTurnModel != nil || !s.in.TurnModelOverride.Empty() {
		baseSelector := s.in.SelectTurnModel
		staticOverride := s.in.TurnModelOverride
		runner.SelectTurnModel = func(callCtx context.Context, req harness.TurnModelRequest) harness.TurnModelDecision {
			var dec harness.TurnModelDecision
			if baseSelector != nil {
				dec = baseSelector(callCtx, req)
			}
			if dec.RequestProvider == nil {
				dec.RequestProvider = staticOverride.RequestProvider
			}
			if dec.TargetConfig == nil {
				dec.TargetConfig = staticOverride.TargetConfig
			}
			if dec.Model == "" {
				dec.Model = staticOverride.Model
			}
			if dec.ThinkingType == "" {
				dec.ThinkingType = staticOverride.ThinkingType
			}
			if dec.ReasoningEffort == "" {
				dec.ReasoningEffort = staticOverride.ReasoningEffort
			}
			return dec
		}
	}
	for _, name := range s.in.DeferredTools {
		if !blocked[name] {
			runner.DeferredToolNames = append(runner.DeferredToolNames, name)
		}
	}
	goal := "continue"
	if len(s.history) > 0 {
		goal = s.history[len(s.history)-1].Content
	}
	final, err := runner.Run(ctx, strings.Join(s.in.SystemPrompt, "\n\n"), goal, scope.Scope{})
	m := runner.Metrics()
	s.mu.Lock()
	if s.metrics == nil {
		s.metrics = &m
	} else {
		s.metrics.Steps += m.Steps
		s.metrics.ModelCalls += m.ModelCalls
		s.metrics.ToolCalls += m.ToolCalls
		s.metrics.Compactions += m.Compactions
		s.metrics.StreamRollbacks += m.StreamRollbacks
		s.metrics.SteerInjected += m.SteerInjected
		s.metrics.FollowUpsRun += m.FollowUpsRun
		s.metrics.Usage = s.metrics.Usage.Add(m.Usage)
		s.metrics.Phases.QueueWait += m.Phases.QueueWait
		s.metrics.Phases.QueueWaitMS = s.metrics.Phases.QueueWait.Milliseconds()
		s.metrics.Phases.CompactionTime += m.Phases.CompactionTime
		s.metrics.Phases.CompactionMS = s.metrics.Phases.CompactionTime.Milliseconds()
		s.metrics.Phases.ModelTime += m.Phases.ModelTime
		s.metrics.Phases.ModelMS = s.metrics.Phases.ModelTime.Milliseconds()
		s.metrics.Phases.ModelTTFT += m.Phases.ModelTTFT
		s.metrics.Phases.FirstTokenMS = s.metrics.Phases.ModelTTFT.Milliseconds()
		s.metrics.Phases.ToolTime += m.Phases.ToolTime
		s.metrics.Phases.ToolMS = s.metrics.Phases.ToolTime.Milliseconds()
		s.metrics.Elapsed += m.Elapsed
		s.metrics.Spans = append(s.metrics.Spans, m.Spans...)
		if len(s.metrics.Spans) > 256 {
			s.metrics.Spans = s.metrics.Spans[len(s.metrics.Spans)-256:]
		}
		if s.metrics.Tools == nil {
			s.metrics.Tools = map[string]harness.ToolStat{}
		}
		for name, st := range m.Tools {
			prev := s.metrics.Tools[name]
			prev.Calls += st.Calls
			prev.Errors += st.Errors
			prev.Blocked += st.Blocked
			prev.Millis += st.Millis
			s.metrics.Tools[name] = prev
		}
		if m.LastBudget != nil {
			cp := *m.LastBudget
			s.metrics.LastBudget = &cp
		}
	}
	s.mu.Unlock()
	if s.settling && final == "" && context.Cause(ctx) == errDuration {
		partial := adapter.settlementText.String()
		final = strings.TrimSpace(continuedSettlement.String() + partial)
		if strings.TrimSpace(partial) != "" {
			s.history = append(s.history, llm.ChatMessage{Role: llm.RoleAssistant, Content: partial})
			if s.in.writer != nil && s.diskErr == nil {
				s.diskErr = s.in.writer.Checkpoint(s.history)
			}
		}
	}
	return final, err
}
func (s *invocation) result(id, text string, failed bool, names ...string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	if s.seen[id] {
		s.mu.Unlock()
		return
	}
	s.seen[id] = true
	result, ok := s.results[id]
	name := s.toolNames[id]
	if len(names) > 0 && names[0] != "" {
		name = names[0]
	}
	s.mu.Unlock()
	if ok {
		text = result.Flatten()
		failed = result.IsError
	}
	part := llm.ToolResultText(id, text, failed || strings.HasPrefix(text, "blocked:") || strings.HasPrefix(text, "error:"))
	part.Name = name
	s.send(Event{Kind: KindToolResult, ToolResult: &part})
}

type modelAdapter struct {
	session        *invocation
	previous, view []llm.ChatMessage
	settlementText strings.Builder
	reacting       bool
	escalated      bool
	eofRetries     int
	maxTokens      int
	warmMu         sync.Mutex
	warmer         *llm.CacheWarmer
	lastWarmReq    *llm.CompletionRequest
}

func (p *modelAdapter) startCacheWarmer(ctx context.Context) func() {
	if p == nil || p.session == nil || p.session.in.CacheWarming == nil {
		return func() {}
	}
	cfg := *p.session.in.CacheWarming
	if cfg.Warm == nil {
		cfg.Warm = func(warmCtx context.Context) error {
			p.warmMu.Lock()
			snap := p.lastWarmReq
			p.warmMu.Unlock()
			if snap == nil || p.session.deps.CallModelSync == nil {
				return nil
			}
			// On Anthropic thinking-enabled sessions, sending Thinking="disabled"
			// alters the prompt cache key and triggers a cold cache write instead of
			// refreshing TTL. Skip background warming in that mode.
			if strings.EqualFold(strings.TrimSpace(snap.Thinking), "enabled") {
				return nil
			}
			pingReq := *snap
			pingReq.System = append([]string(nil), snap.System...)
			pingReq.Messages = llm.CloneMessages(snap.Messages)
			pingReq.Tools = append([]llm.ToolSpec(nil), snap.Tools...)
			pingReq.MaxTokens = 1
			pingReq.Thinking = "disabled"
			pingCtx, cancel := context.WithTimeout(llm.WithBackgroundWarmup(warmCtx), 15*time.Second)
			defer cancel()
			_, _, _, err := p.session.deps.CallModelSync(pingCtx, pingReq)
			return err
		}
	}
	warmer := llm.NewCacheWarmer(cfg)
	p.warmMu.Lock()
	p.warmer = warmer
	p.warmMu.Unlock()
	return warmer.StartBackground(ctx, 2)
}

func (p *modelAdapter) recordWarmTurn(req llm.CompletionRequest, usage llm.TokenUsage) {
	if p == nil {
		return
	}
	p.warmMu.Lock()
	warmer := p.warmer
	if warmer != nil {
		snap := req
		snap.System = append([]string(nil), req.System...)
		snap.Messages = llm.CloneMessages(req.Messages)
		snap.Tools = append([]llm.ToolSpec(nil), req.Tools...)
		p.lastWarmReq = &snap
	}
	p.warmMu.Unlock()
	if warmer != nil {
		prefixTokens := usage.TotalInput()
		if prefixTokens <= 0 {
			prefixTokens = llm.EstimateMessagesTokens(req.Messages)
		}
		warmer.RecordModelTurn(prefixTokens)
	}
}

func (p *modelAdapter) RouteBudgets() []llm.RouteBudget {
	return p.RouteBudgetsContext(context.Background())
}

func (p *modelAdapter) RouteBudgetsContext(ctx context.Context) []llm.RouteBudget {
	if p == nil || p.session == nil || p.session.in.Provider == nil {
		return nil
	}
	return llm.ResolveRouteBudgets(ctx, p.session.in.Provider)
}

func (p *modelAdapter) checkFinalBudget(ctx context.Context, req llm.CompletionRequest, ov llm.TurnOverride, staticRem, dynRem string) error {
	var budgets []llm.RouteBudget
	if ov.RequestProvider != nil {
		budgets = llm.ResolveRouteBudgets(ctx, ov.RequestProvider)
	}
	if len(budgets) == 0 && ov.TargetConfig != nil && ov.TargetConfig.ContextWindowTokens > 0 {
		budgets = []llm.RouteBudget{{
			Model:               strings.TrimSpace(ov.TargetConfig.Model),
			ContextWindowTokens: ov.TargetConfig.ContextWindowTokens,
			MaxTokens:           ov.TargetConfig.MaxTokens,
		}}
	}
	if len(budgets) == 0 && strings.TrimSpace(req.Model) != "" {
		if info, ok := modelcatalog.Resolve(req.Model); ok && info.ContextWindow > 0 {
			budgets = []llm.RouteBudget{{
				Model:               info.ID,
				ContextWindowTokens: info.ContextWindow,
				MaxTokens:           req.MaxTokens,
			}}
		}
	}
	if len(budgets) == 0 {
		budgets = p.RouteBudgetsContext(ctx)
	}
	if len(budgets) == 0 && p.session != nil && p.session.in.Compaction != nil && p.session.in.Compaction.ContextWindow > 0 {
		budgets = []llm.RouteBudget{{
			Model:               strings.TrimSpace(req.Model),
			ContextWindowTokens: p.session.in.Compaction.ContextWindow,
			MaxTokens:           req.MaxTokens,
		}}
	}
	if len(budgets) == 0 {
		return nil
	}
	sysMsgs := make([]llm.ChatMessage, 0, len(req.System))
	for _, s := range req.System {
		sysMsgs = append(sysMsgs, llm.ChatMessage{Role: "system", Content: s})
	}
	sysTok := llm.EstimateMessagesTokens(sysMsgs)
	remTok := llm.EstimateTokens(staticRem) + llm.EstimateTokens(dynRem)
	// Subtract host reminder tokens from total message tokens so the breakdown
	// attributes host reminders distinctly without double-counting them.
	allMsgTok := llm.EstimateMessagesTokens(req.Messages)
	msgTok := max(0, allMsgTok-remTok)
	toolTok := harness.SchemaTokens(req.Tools)
	var serving any = ov.RequestProvider
	if ov.RequestProvider == nil && p.session != nil {
		serving = p.session.in.Provider
	}
	routeCaps := llm.UsesRouteMaxTokens(serving)
	for _, b := range budgets {
		if b.ContextWindowTokens <= 0 {
			continue
		}
		out := reservedOutputTokens(b, req, routeCaps)
		bd := harness.ComputeContextBudget(b.Model, b.ContextWindowTokens, out, sysTok, msgTok, toolTok, remTok)
		if bd.ThresholdTokens > 0 && bd.EstimatedTotal > bd.ThresholdTokens {
			return llm.FinalModelFailure(&harness.ContextBudgetError{Breakdown: bd})
		}
	}
	return nil
}

// reservedOutputTokens is the max_tokens the serving route will actually send:
// request providers send req.MaxTokens (including max_tokens escalation), while
// adapters over a routed Provider send each route's own configured cap.
func reservedOutputTokens(b llm.RouteBudget, req llm.CompletionRequest, routeCaps bool) int {
	out := req.MaxTokens
	if routeCaps || out <= 0 {
		out = b.MaxTokens
	}
	if out <= 0 {
		out = req.MaxTokens
	}
	return out
}

func resolveMigrationTargetConfig(ov llm.TurnOverride, req llm.CompletionRequest) config.LLMConfig {
	var cfg config.LLMConfig
	if ov.TargetConfig != nil {
		cfg = *ov.TargetConfig
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = strings.TrimSpace(req.Model)
	}
	if strings.TrimSpace(cfg.ThinkingType) == "" {
		cfg.ThinkingType = strings.TrimSpace(req.Thinking)
	}
	if info, ok := modelcatalog.Resolve(cfg.Model); ok {
		if strings.TrimSpace(cfg.Provider) == "" {
			cfg.Provider = info.Provider
		}
		if cfg.ContextWindowTokens <= 0 {
			cfg.ContextWindowTokens = info.ContextWindow
		}
		if !info.SupportsVision() && ov.DisableVision == nil {
			cfg.DisableVision = true
		}
	}
	if ov.DisableVision != nil {
		cfg.DisableVision = *ov.DisableVision
	}
	if strings.TrimSpace(cfg.WireAPI) == "" {
		switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
		case "anthropic", "claude":
			cfg.WireAPI = "anthropic_messages"
		case "gemini", "google":
			cfg.WireAPI = "gemini"
		case "openai", "deepseek", "openrouter", "groq":
			cfg.WireAPI = "chat_completions"
		}
	}
	return cfg
}
func (p *modelAdapter) Complete(ctx context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
	return p.complete(ctx, messages, tools, nil)
}
func (p *modelAdapter) CompleteStream(ctx context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec, emit func(llm.StreamDelta)) (*llm.Turn, error) {
	return p.complete(ctx, messages, tools, emit)
}
func (p *modelAdapter) complete(ctx context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec, emit func(llm.StreamDelta)) (*llm.Turn, error) {
	s := p.session
	p.settlementText.Reset()
	if s.diskErr != nil {
		return nil, llm.FinalModelFailure(s.diskErr)
	}
	if !s.settling && s.in.MaxDuration > 0 {
		deadline := s.started.Add(s.in.MaxDuration)
		if !time.Now().Before(deadline) {
			return nil, llm.FinalModelFailure(errDuration)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadlineCause(ctx, deadline, errDuration)
		defer cancel()
	}
	s.mu.Lock()
	s.phase = "model"
	s.mu.Unlock()
	full := llm.CloneMessages(messages)
	prefix := len(p.previous) <= len(full) && reflect.DeepEqual(p.previous, full[:min(len(p.previous), len(full))])
	if p.view != nil && prefix {
		p.view = append(p.view, llm.CloneMessages(full[len(p.previous):])...)
	} else {
		p.view = full
	}
	p.previous = llm.CloneMessages(full)
	view := p.view
	if s.in.Compactor != nil {
		view = s.in.Compactor.Pre(ctx, view, s.usage.TotalInput())
		p.view = view
		if custom, ok := s.in.Compactor.(ContextView); ok {
			view = custom.View(ctx, view)
		}
	}
	request := llm.CompletionRequest{System: append([]string(nil), s.in.SystemPrompt...), DynamicBoundary: s.in.DynamicBoundary, Messages: llm.MessagesForAPI(view), Tools: tools, MaxTokens: s.in.MaxTokens, Temperature: s.in.Temperature}
	ov := llm.TurnOverrideFrom(ctx)
	var overrideProv llm.RequestProvider
	if !ov.Empty() {
		overrideProv = ov.RequestProvider
		request.Model = ov.Model
		request.Thinking = ov.ThinkingType
		request.ReasoningEffort = ov.ReasoningEffort
	}
	if p.maxTokens > request.MaxTokens {
		request.MaxTokens = p.maxTokens
	}
	staticRem := staticReminder(s.in.Options, s.isolation != nil, s.started)
	request.Messages = append([]llm.ChatMessage{llm.UserText(staticRem)}, request.Messages...)
	dynRem := dynamicReminder(s.in.Options)
	if dynRem != "" {
		if n := len(request.Messages); n > 0 && request.Messages[n-1].Role == llm.RoleUser {
			request.Messages[n-1].Content = strings.TrimSpace(request.Messages[n-1].Content + "\n\n[runtime reminder]\n" + dynRem)
		} else {
			request.Messages = append(request.Messages, llm.UserText("[runtime reminder]\n"+dynRem))
		}
	}
	if err := p.checkFinalBudget(ctx, request, ov, staticRem, dynRem); err != nil {
		return nil, err
	}
	if overrideProv != nil {
		targetCfg := resolveMigrationTargetConfig(ov, request)
		request.Messages = llm.MigrateMessages(request.Messages, targetCfg)
	}
	var message llm.ChatMessage
	var stop string
	var usage llm.TokenUsage
	var servedModel string
	var incompleteReason string
	var err error
	if s.in.NonStreaming {
		callSync := s.deps.CallModelSync
		if overrideProv != nil {
			callSync = overrideProv.Complete
		}
		if callSync == nil {
			return nil, llm.FinalModelFailure(fmt.Errorf("model service unavailable"))
		}
		message, stop, usage, err = callSync(ctx, request)
		if emit != nil && message.Content != "" {
			emit(llm.StreamDelta{Content: message.Content})
		}
		for _, part := range llm.Parts(message) {
			if part.Type == llm.BlockThinking {
				s.send(Event{Kind: KindThinking, Text: part.Thinking})
			}
		}
	} else {
		callStream := s.deps.CallModel
		if overrideProv != nil {
			callStream = overrideProv.Stream
		}
		if callStream == nil {
			return nil, llm.FinalModelFailure(fmt.Errorf("model service unavailable"))
		}
		accumulator := llm.NewAccumulator()
		emittedOutput := false
		for event, failure := range callStream(ctx, request) {
			if failure != nil {
				err = failure
				break
			}
			accumulator.Add(event)
			if event.Type == llm.SETextDelta && emit != nil {
				if event.Text != "" {
					emittedOutput = true
				}
				emit(llm.StreamDelta{Content: event.Text})
				if ctx.Err() != nil {
					err = ctx.Err()
					break
				}
			}
			if event.Type == llm.SEToolArgsStreamDelta && emit != nil {
				if event.Text != "" {
					emittedOutput = true
				}
				emit(llm.StreamDelta{ToolName: event.ToolName, ToolArgsDelta: event.Text})
				if ctx.Err() != nil {
					err = ctx.Err()
					break
				}
			}
			if event.Type == llm.SEThinkingDelta {
				if event.Text != "" {
					emittedOutput = true
				}
				s.send(Event{Kind: KindThinking, Text: event.Text})
				if emit != nil && event.Text != "" {
					emit(llm.StreamDelta{Thinking: event.Text})
					if ctx.Err() != nil {
						err = ctx.Err()
						break
					}
				}
			}
		}
		message = accumulator.Message()
		stop = accumulator.StopReason
		usage = accumulator.Usage
		servedModel = strings.TrimSpace(accumulator.Model())
		incompleteReason = accumulator.IncompleteReason()
		if err == nil && stop == "" && !emittedOutput && p.eofRetries < 2 && ctx.Err() == nil {
			p.eofRetries++
			s.usage = s.usage.Add(usage)
			if s.in.writer != nil && s.diskErr == nil {
				s.diskErr = s.in.writer.Usage(usage)
			}
			timer := time.NewTimer(time.Duration(p.eofRetries) * 350 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				if context.Cause(ctx) == errDuration {
					return nil, llm.FinalModelFailure(errDuration)
				}
				return nil, llm.FinalModelFailure(ctx.Err())
			case <-timer.C:
			}
			return p.complete(ctx, messages, tools, emit)
		}
	}
	if context.Cause(ctx) == errDuration {
		err = errDuration
	}
	p.eofRetries = 0
	s.turns++
	s.usage = s.usage.Add(usage)
	total := s.usage
	s.send(Event{Kind: KindUsage, Usage: &total})
	if s.in.writer != nil && s.diskErr == nil {
		s.diskErr = s.in.writer.Usage(usage)
	}
	if err != nil {
		if !p.reacting && ctx.Err() == nil && s.in.Compactor != nil && s.in.Compactor.IsOverflow(err) {
			p.reacting = true
			defer func() { p.reacting = false }()
			if next, ok := s.in.Compactor.Reactive(ctx, p.view); ok {
				p.view = next
				return p.complete(ctx, messages, tools, emit)
			}
		}
		return nil, llm.FinalModelFailure(err)
	}
	if overrideProv == nil {
		p.recordWarmTurn(request, usage)
	}
	if stop == "max_tokens" && s.in.EscalateMaxTokens && !p.escalated && request.MaxTokens < 64000 {
		p.escalated = true
		p.maxTokens = 64000
		return p.complete(ctx, messages, tools, emit)
	}
	if servedModel == "" {
		if budgets := p.RouteBudgets(); len(budgets) == 1 {
			servedModel = strings.TrimSpace(budgets[0].Model)
		}
	}
	turn := &llm.Turn{Model: servedModel, State: message.State, Content: message.Content, ToolCalls: message.ToolCalls, Protocol: message.Protocol, Usage: map[string]any{"input_tokens": usage.Input, "output_tokens": usage.Output, "cache_read_input_tokens": usage.CacheRead, "cache_creation_input_tokens": usage.CacheWrite}}
	switch stop {
	case "end_turn", "stop", "stop_sequence", "completed":
		turn.FinishReason = "stop"
	case "tool_use", "tool_calls":
		turn.FinishReason = "tool_calls"
	case "max_tokens", "length":
		turn.FinishReason = "max_tokens"
	case "":
		turn.Incomplete = true
		if incompleteReason != "" {
			turn.IncompleteReason = incompleteReason
		} else {
			turn.IncompleteReason = "stream_eof"
		}
	default:
		turn.FinishReason = stop
	}
	return turn, nil
}

type isolated struct {
	tool.Tool
	runner   *sandbox.Runner
	readonly bool
	root     string
}

func (t isolated) Spec() llm.ToolSpec {
	spec := t.Tool.Spec()
	if spec.Name == "Bash" {
		spec.Description = tool.BashDescription(true)
	}
	return spec
}

func (t isolated) EffectsFor(args string) permission.Effects { return tool.ToolEffects(t.Tool, args) }
func (t isolated) IsConcurrencySafe(args string) bool        { return tool.ConcurrencySafe(t.Tool, args) }
func (t isolated) Inspect(ctx context.Context, args string, pc permission.PolicyContext) permission.CheckResult {
	return tool.Inspect(ctx, t.Tool, args, pc)
}
func (t isolated) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	translated, err := isolationArguments(args, t.root)
	if err != nil {
		return "", err
	}
	return t.runner.CallHost(ctx, t.Spec().Name, translated, t.readonly)
}

// Translate only structured file paths; shell source is executed as supplied in
// the isolated workspace and never rewritten as host-side code.
func isolationArguments(args, root string) (string, error) {
	var object map[string]any
	if err := json.Unmarshal([]byte(args), &object); err != nil {
		return "", err
	}
	for _, key := range []string{"path", "file_path"} {
		name, ok := object[key].(string)
		if !ok || !filepath.IsAbs(name) {
			continue
		}
		if name == "/workspace" || strings.HasPrefix(name, "/workspace/") {
			continue
		}
		relative, err := filepath.Rel(root, name)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("isolated path is outside workspace")
		}
		object[key] = "/workspace/" + filepath.ToSlash(relative)
	}
	raw, err := json.Marshal(object)
	return string(raw), err
}
