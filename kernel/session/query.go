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
		case errors.Is(runErr, harness.ErrMaxSteps):
			reason = ReasonMaxTurns
		case errors.Is(runErr, errDuration):
			reason = ReasonTimeout
		case errors.Is(runErr, errPrevented):
			reason = ReasonStopHookPrevented
			runErr = nil
		case runErr != nil:
			reason = ReasonModelError
			if ctx.Err() != nil {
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
		if (reason == ReasonMaxTurns || reason == ReasonTimeout) && in.Settlement != nil && ctx.Err() == nil {
			prompt := in.Settlement.Prompt
			if alternate := in.Settlement.PromptByReason[reason]; alternate != "" {
				prompt = alternate
			}
			if prompt != "" {
				state.settling = true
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
				if wrapErr != nil && !errors.Is(wrapErr, harness.ErrMaxSteps) && !settlementExpired {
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
		if runErr != nil || ctx.Err() != nil {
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
		send(Event{Kind: KindResult, Terminal: &Terminal{Reason: reason, Err: runErr, Messages: llm.CloneMessages(state.history), Usage: total, Turns: state.turns, Text: final}})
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
	for _, t := range s.in.Tools {
		name := t.Spec().Name
		if permission.MatchesRules(s.in.DisallowedTools, name) {
			continue
		}
		if s.in.RequireShellSandbox && s.isolation == nil && (name == "Bash" || strings.HasPrefix(strings.ToLower(name), "shell_")) {
			continue
		}
		if blocked[name] || name == tool.SearchExtraToolsName || name == tool.ExecuteExtraToolName {
			continue
		}
		if s.isolation != nil && strings.HasPrefix(strings.ToLower(name), "shell_") {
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
		return permission.Reject("unknown tool")
	}}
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
		callbacks.AfterModel = native.AfterModel
		callbacks.BeforeToolCall = native.BeforeToolCall
		callbacks.SessionStart = native.SessionStart
		callbacks.SessionEnd = native.SessionEnd
		callbacks.SubagentStart = native.SubagentStart
		callbacks.SubagentEnd = native.SubagentEnd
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
	runner := &harness.Runner{ContextBackend: s.in.ContextBackend, ContextRoot: s.in.ContextDirectory, Provider: adapter, Tools: registry, Approver: rules, Hooks: callbacks, SessionID: s.in.AgentID, UseSeedMessages: true, SeedMessages: llm.CloneMessages(s.history), MaxSteps: maxTurns, MaxConcurrency: s.in.MaxConcurrency, LLMRetries: -1, OutputRecoveryTurns: 3, MaxToolResultChars: max(s.in.MaxToolOutputChars, 30000), MaxContextChars: 600000, Cfg: config.LLMConfig{Model: "configured-service", MaxTokens: s.in.MaxTokens}, BeforeTool: func(ctx context.Context, name, args string) (context.Context, error) {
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
			if v, ok := t.(tool.DelegationTool); ok {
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
		defer s.mu.Unlock()
		return llm.CloneMessages(s.results[id].Messages)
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
			if step.Outcome == "ttsr_rollback" {
				adapter.settlementText.Reset()
				s.send(Event{Kind: KindRollback, Text: step.Text})
			} else {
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
	if s.in.Compaction != nil && s.in.Compaction.ContextWindow > 0 {
		runner.MaxContextChars = s.in.Compaction.ContextWindow * 3
	}
	if s.settling {
		runner.OnOutputContinuation = func(text string) {
			continuedSettlement.WriteString(text)
		}
	}
	runner.ResetToolBatchRepairsOnProgress = s.in.ResetToolBatchRepairsOnProgress
	runner.RepeatableTools = append([]string(nil), s.in.RepeatableTools...)
	runner.StreamRules = append([]harness.StreamRule(nil), s.in.StreamRules...)
	runner.MaxStreamRollbacks = s.in.MaxStreamRollbacks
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
	if p.maxTokens > request.MaxTokens {
		request.MaxTokens = p.maxTokens
	}
	request.Messages = append([]llm.ChatMessage{llm.UserText(reminder(s.in.Options, s.isolation != nil))}, request.Messages...)
	var message llm.ChatMessage
	var stop string
	var usage llm.TokenUsage
	var err error
	if s.in.NonStreaming {
		if s.deps.CallModelSync == nil {
			return nil, llm.FinalModelFailure(fmt.Errorf("model service unavailable"))
		}
		message, stop, usage, err = s.deps.CallModelSync(ctx, request)
		if emit != nil && message.Content != "" {
			emit(llm.StreamDelta{Content: message.Content})
		}
		for _, part := range llm.Parts(message) {
			if part.Type == llm.BlockThinking {
				s.send(Event{Kind: KindThinking, Text: part.Thinking})
			}
		}
	} else {
		if s.deps.CallModel == nil {
			return nil, llm.FinalModelFailure(fmt.Errorf("model service unavailable"))
		}
		accumulator := llm.NewAccumulator()
		emittedText := false
		for event, failure := range s.deps.CallModel(ctx, request) {
			if failure != nil {
				err = failure
				break
			}
			accumulator.Add(event)
			if event.Type == llm.SETextDelta && emit != nil {
				if event.Text != "" {
					emittedText = true
				}
				emit(llm.StreamDelta{Content: event.Text})
				if ctx.Err() != nil {
					err = ctx.Err()
					break
				}
			}
			if event.Type == llm.SEToolArgsStreamDelta && emit != nil {
				emit(llm.StreamDelta{ToolName: event.ToolName, ToolArgsDelta: event.Text})
				if ctx.Err() != nil {
					err = ctx.Err()
					break
				}
			}
			if event.Type == llm.SEThinkingDelta {
				s.send(Event{Kind: KindThinking, Text: event.Text})
			}
		}
		message = accumulator.Message()
		stop = accumulator.StopReason
		usage = accumulator.Usage
		if err == nil && stop == "" && !emittedText && p.eofRetries < 2 && ctx.Err() == nil {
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
	if stop == "max_tokens" && s.in.EscalateMaxTokens && !p.escalated && request.MaxTokens < 64000 {
		p.escalated = true
		p.maxTokens = 64000
		return p.complete(ctx, messages, tools, emit)
	}
	turn := &llm.Turn{State: message.State, Content: message.Content, ToolCalls: message.ToolCalls, Protocol: message.Protocol, Usage: map[string]any{"input_tokens": usage.Input, "output_tokens": usage.Output, "cache_read_input_tokens": usage.CacheRead, "cache_creation_input_tokens": usage.CacheWrite}}
	switch stop {
	case "end_turn", "stop", "stop_sequence", "completed":
		turn.FinishReason = "stop"
	case "tool_use", "tool_calls":
		turn.FinishReason = "tool_calls"
	case "max_tokens", "length":
		turn.FinishReason = "max_tokens"
	case "":
		turn.Incomplete = true
		turn.IncompleteReason = "stream_eof"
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
