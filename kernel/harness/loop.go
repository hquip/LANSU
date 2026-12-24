package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"xbai/config"
	"xbai/contextview"
	"xbai/dispatch"
	"xbai/hook"
	"xbai/llm"
	"xbai/operation"
	policy "xbai/permission"
	models "xbai/scope"
	sdktool "xbai/tool"
)

const (
	defaultMaxSteps                = 8
	defaultMaxToolResultChars      = 8000
	defaultMaxContextChars         = 120000
	defaultLLMRetries              = 2
	DefaultMaxConsecutiveBlocked   = 3
	DefaultMaxConsecutiveFailed    = 5
	DefaultMaxConsecutiveStopLoops = 3
	activeChildrenWaitBackoff      = 500 * time.Millisecond
	compactThreshold               = 40
	compactKeepRecent              = 12
	compactStubChars               = 600
	compactAggressiveChars         = 160
	compactSummaryMaxChars         = 6000
	compactSummaryPointChars       = 240
	compactSummaryMaxPoints        = 12
)

var (
	ErrMaxSteps = errors.New("agentloop: max steps reached")
	ErrSpinLoop = errors.New("agentloop: spin loop detected")
	ErrStopLoop = errors.New("agentloop: stop hook continuation loop exceeded")
)

type StepKind string

const (
	StepThought    StepKind = "thought"
	StepDelta      StepKind = "delta"
	StepToolCall   StepKind = "tool_call"
	StepToolResult StepKind = "tool_result"
	StepBlocked    StepKind = "blocked"
	StepFinal      StepKind = "final"
	StepError      StepKind = "error"
	StepUsage      StepKind = "usage"
	StepRecovery   StepKind = "recovery"
)

type Step struct {
	CallID  string         `json:"call_id,omitempty"`
	AgentID string         `json:"agent_id,omitempty"`
	Kind    StepKind       `json:"kind"`
	Outcome string         `json:"outcome,omitempty"`
	Tool    string         `json:"tool,omitempty"`
	Args    string         `json:"args,omitempty"`
	Text    string         `json:"text,omitempty"`
	StepNo  int            `json:"step_no"`
	Effects policy.Effects `json:"effects,omitempty"`
	Risk    policy.Risk    `json:"risk,omitempty"`
}

type LLMTrace struct {
	Purpose          string
	StepNo           int
	Attempt          int
	MessageCount     int
	Messages         []llm.ChatMessage
	ToolCount        int
	Tools            []llm.ToolSpec
	Model            string
	Usage            map[string]any
	Content          string
	ToolCalls        []llm.ToolCall
	FinishReason     string
	Incomplete       bool
	IncompleteReason string
	Error            string
}

// TurnModelRequest provides context to SelectTurnModel before each model call
// so callers can dynamically switch models or thinking depth per turn.
type TurnModelRequest struct {
	StepNo          int
	Attempt         int
	MessageCount    int
	EstimatedTokens int
	ToolCalls       int
	CurrentModel    string
	CurrentThinking string
	CurrentEffort   string
	Settling        bool
	RecentText      string
}

// TurnModelDecision specifies optional per-turn provider/model/thinking overrides.
type TurnModelDecision struct {
	Provider        llm.Provider
	RequestProvider llm.RequestProvider
	TargetConfig    *config.LLMConfig
	Model           string
	ThinkingType    string
	ReasoningEffort string
	Reason          string
}

type Runner struct {
	UseSeedMessages        bool
	AfterApprovalArguments func(context.Context, string, string) (string, error)
	ToolMessages           func(string) []llm.ChatMessage
	OperationJournal       *operation.Store
	Planning               *policy.Planning
	SkillToolGates         map[string][]string
	OutputRecoveryTurns    int
	// EmptyTurnRetries bounds recovery nudges when a normal-stop turn produces
	// neither visible final text nor tool calls (for example, thinking-only
	// responses). Policy stops and incomplete turns are never retried here.
	// Values <= 0 disable recovery.
	EmptyTurnRetries int
	// InFlightDeadEndTurns enables mid-run working-transcript rewind when all
	// tool calls across N consecutive turns fail, get blocked, or hit rate/WAF
	// stalls. Rewinds working messages back to the last clean checkpoint while
	// preserving fullMessages for auditability. Values <= 0 disable mid-run rewind.
	InFlightDeadEndTurns int
	// MaxInFlightRewinds caps how many mid-run dead-end rewinds can fire in one
	// run (defaults to 2 when InFlightDeadEndTurns > 0).
	MaxInFlightRewinds int
	OnOutputContinuation   func(string)
	Notifications          func(context.Context) []string
	ContextBackend         string
	ContextRoot            string
	RuntimeToolAllowlist   []string
	SessionID              string
	ParentSessionID        string
	Budget                 *Budget
	MaxConcurrency         int
	OutputStore            *sdktool.OutputStore
	ContextWindowTokens    int
	// FixedPromptTokens counts prompt overhead added outside workingMessages
	// (for example session-injected system prompts when UseSeedMessages is true).
	FixedPromptTokens int
	// BeforeModel optionally derives a per-attempt context (such as a session
	// MaxDuration deadline) before compaction search and dispatch.Model slot wait.
	BeforeModel func(context.Context) (context.Context, context.CancelFunc, error)
	// SelectTurnModel optionally chooses a different provider, model, or thinking
	// depth on each model turn without breaking cross-model transcript history.
	SelectTurnModel func(context.Context, TurnModelRequest) TurnModelDecision
	Settling        bool
	Cfg             config.LLMConfig
	Provider        llm.Provider
	Tools           *Registry
	Approver        policy.Approver
	MaxSteps        int
	// SeedMessages optionally resumes an existing transcript. The runner
	// replaces its system framing with the current systemPrompt and appends the
	// new goal as a user turn.
	SeedMessages []llm.ChatMessage
	UserImages   []llm.VisionImage
	// Checkpoint receives the provider-facing working transcript after each
	// mutation. The working transcript may be compacted and is intended for
	// crash recovery; the callback may be nil.
	Checkpoint func([]llm.ChatMessage)
	// FullCheckpoint receives the un-compacted conversation history after each
	// mutation. Keeping it separate prevents context compaction from permanently
	// deleting resumable session history. The callback receives a defensive copy.
	FullCheckpoint func([]llm.ChatMessage)

	MaxToolResultChars int
	// MaxContextChars bounds the approximate UTF-8 byte size of the transcript
	// sent to the provider. Older tool outputs are compacted first.
	MaxContextChars int
	LLMRetries      int
	// MaxToolBatchRepairs bounds correction requests for rejected batches per
	// run. Zero uses 2; a negative value disables repair requests. MaxSteps
	// remains an independent bound on all model turns.
	MaxToolBatchRepairs int
	// ResetToolBatchRepairsOnProgress gives a newly interrupted operation its
	// own repair allowance after the model has returned a valid tool batch.
	ResetToolBatchRepairsOnProgress bool
	// RepeatableTools is a host-owned exception for long-polling tools whose
	// identical arguments mean waiting for new external state. It does not skip
	// tool validation, authorization, hooks, cancellation, or model-turn budgets.
	RepeatableTools []string
	// DisableReadMemoization turns off intra-run pure-read deduplication cache.
	DisableReadMemoization bool
	readMemoMu             sync.Mutex
	readMemoEpoch          int
	readMemo               map[string]readMemoEntry
	// DeferredToolNames withholds selected schemas; native discovery tools expose
	// them on demand, and invocation retains the host's live authorization.
	DeferredToolNames []string
	// MaxDeferredSearches bounds SearchExtraTools calls per run before the
	// discovery stop-loss refuses further searches. Zero uses the default (12);
	// a negative value disables the total cap (repeat/empty-streak guards stay).
	MaxDeferredSearches int
	searchSpin          deferredSearchSpin
	// SettlementTurns permits a bounded, tool-free summary after step exhaustion.
	// Zero preserves the low-level Runner contract; hosts opt in explicitly.
	SettlementTurns int
	Emit            func(Step)
	Trace           func(LLMTrace)

	// Hooks are optional observation/veto callbacks around model and tool calls.
	Hooks *Hooks
	// Summarizer optionally maintains the working memory with an LLM during
	// compaction. When nil or failing, compaction falls back to the
	// deterministic extractor.
	Summarizer Summarizer
	// StateProvider optionally renders the current task state (for example the
	// todo list) for the periodic task-state reminder.
	StateProvider func() string
	// ContextSnapshot returns a reference index, not a fact body or policy.
	// Read once before the first model request and again after compaction; a
	// bounded untrusted user message is added only to provider-facing copies.
	ContextSnapshot func(context.Context) (string, error)
	// VisibleToolNames only narrows the actual registry; nil preserves its
	// complete schema list. Refresh on each turn and before tool execution.
	VisibleToolNames     func(context.Context) ([]string, error)
	PrepareToolArguments func(context.Context, string, string) (string, error)
	BeforeTool           func(context.Context, string, string) (context.Context, error)
	ToolSpecTransform    func(llm.ToolSpec) llm.ToolSpec
	// StateReminderEvery is the reminder cadence in steps: 0 uses the default
	// of 10, negative disables reminders.
	StateReminderEvery int
	// StreamRules configures Time-Traveling Stream Rules (TTSR) that inspect
	// streaming output and tool arguments in real time, aborting and rolling
	// back tainted turns with corrective steering instructions.
	StreamRules []StreamRule
	// MaxStreamRollbacks caps total TTSR rollbacks per run (0 uses default 4;
	// negative disables TTSR).
	MaxStreamRollbacks int
	// MaxConsecutiveBlockedTurns caps consecutive tool-calling steps where every
	// tool call returned blocked (<=0 disables; hosts/sessions opt in with
	// DefaultMaxConsecutiveBlocked).
	MaxConsecutiveBlockedTurns int
	// MaxConsecutiveFailedTurns caps consecutive tool-calling steps where every
	// tool call returned error or blocked (<=0 disables; hosts/sessions opt in
	// with DefaultMaxConsecutiveFailed).
	MaxConsecutiveFailedTurns int
	// MaxConsecutiveStopContinues caps consecutive no-tool turns forced to
	// continue by ActiveChildren or Stop hooks (<=0 disables; hosts/sessions opt
	// in with DefaultMaxConsecutiveStopLoops).
	MaxConsecutiveStopContinues int
	// Control optionally attaches a thread-safe steer, follow-up, and abort queue.
	Control *ControlQueue
	// ControlOwner names the branch/run that claims queued Control items. An
	// empty BranchID defaults to SessionID and an empty RunID to a fresh ID.
	ControlOwner ControlOwner
	controlOwner ControlOwner

	totalUsage          llm.TokenUsage
	toolStats           map[string]*ToolStat
	lastBudget          *ContextBudgetBreakdown
	modelCalls          int
	stepsRun            int
	compactions         int
	streamRollbacks     int
	steerInjected       int
	followUpsRun        int
	phases              PhaseTelemetry
	phaseSpans          []PhaseSpan
	startedAt            time.Time
	contextSnapshot      string
	pendingStateReminder string
	shared               *executionState
	metricsMu           sync.Mutex
	instructions        standingInstructions
	lastInputTokens     int
	lastRequestBytes    int
	summaryFailures     int
	lastEstimatedTokens int
	calibration         map[string]tokenCalibration
	rangeView           *contextview.Session
	providerView        []llm.ChatMessage
	rangeEmergency      int
	ttsr                *streamRuleEngine
}

func (r *Runner) emit(step Step) {
	if r.shared != nil {
		r.shared.callbacks.Lock()
		defer r.shared.callbacks.Unlock()
	}
	if step.AgentID == "" {
		step.AgentID = r.SessionID
	}
	if r.Emit != nil {
		r.Emit(step)
	}
}

func (r *Runner) Run(ctx context.Context, systemPrompt, goal string, scope models.Scope) (final string, runErr error) {
	if r == nil {
		return "", errors.New("agentloop: nil runner")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.Control != nil {
		var releaseControl func()
		ctx, releaseControl = r.Control.BindContext(ctx)
		defer releaseControl()
	}
	ctx, r.shared = executionContext(ctx)
	ctx = WithSession(ctx, r.SessionID, r.ParentSessionID)
	if r.Budget == nil {
		r.Budget = BudgetFromContext(ctx)
	}
	if r.Budget != nil {
		ctx = WithBudget(ctx, r.Budget)
		var cancel context.CancelFunc
		ctx, cancel = r.Budget.deadline(ctx)
		defer cancel()
	}
	r.instructions = standingInstructions{}
	r.resetReadMemo()
	r.lastInputTokens, r.lastRequestBytes, r.summaryFailures = 0, 0, 0
	r.lastEstimatedTokens = 0
	r.calibration = nil
	isolated := NewRegistry()
	if r.Tools != nil {
		for _, name := range r.Tools.Names() {
			t, _ := r.Tools.Get(name)
			if _, owned := t.(*sdktool.OutputReadTool); !owned {
				isolated.Register(t)
			}
		}
	}
	r.Tools = isolated
	r.rangeView = nil
	r.providerView = nil
	r.rangeEmergency = 0
	if config.ArchivedContext(r.ContextBackend) {
		if r.ContextRoot == "" {
			return "", fmt.Errorf("adaptive context requires private context storage")
		}
		for _, name := range []string{"compress_context", "read_context_archive", "read_context_message"} {
			if !r.allowRuntimeTool(name) {
				return "", fmt.Errorf("adaptive context tools are excluded by this role")
			}
		}
		view, err := contextview.New(r.ContextRoot, r.SessionID)
		if err != nil {
			return "", err
		}
		r.rangeView = view
		for _, name := range []string{"compress_context", "read_context_archive", "read_context_message"} {
			r.Tools.Register(&contextview.Tool{Session: view, Kind: name})
		}
	}
	if r.Planning != nil {
		for _, exit := range []bool{false, true} {
			t := &sdktool.PlanModeTool{Planning: r.Planning, Exit: exit}
			if r.allowRuntimeTool(t.Spec().Name) {
				r.Tools.Register(t)
			}
		}
	}
	if !r.allowRuntimeTool("read_tool_output") {
		r.OutputStore = nil
	}
	if r.OutputStore != nil {
		r.Tools.Register(&sdktool.OutputReadTool{Store: r.OutputStore, PageLimit: r.maxToolResultChars() - 200})
	}
	ev := hook.SessionEvent{SessionID: r.SessionID, ParentID: r.ParentSessionID, Goal: goal}
	r.shared.hooks.Lock()
	r.Hooks.RunSessionStart(ctx, ev)
	r.shared.hooks.Unlock()
	defer func() {
		if runErr != nil {
			ev.Error = runErr.Error()
		}
		r.shared.hooks.Lock()
		defer r.shared.hooks.Unlock()
		r.Hooks.RunSessionEnd(ctx, ev)
	}()
	r.shared.hooks.Lock()
	extra, promptErr := r.Hooks.RunUserPromptSubmit(ctx, goal)
	r.shared.hooks.Unlock()
	if promptErr != nil {
		return "", promptErr
	}
	if extra != "" {
		goal += "\n\n[host prompt context]\n" + extra
	}
	// Runner instances are normally short-lived, but resetting run-local state
	// makes reuse deterministic and prevents metrics from leaking across turns.
	r.totalUsage = llm.TokenUsage{}
	r.toolStats = nil
	r.modelCalls = 0
	r.stepsRun = 0
	r.resetDeferredSearchSpin()
	r.compactions = 0
	r.streamRollbacks = 0
	r.steerInjected = 0
	r.followUpsRun = 0
	r.phases = PhaseTelemetry{}
	r.phaseSpans = nil
	r.startedAt = time.Now()
	r.contextSnapshot = ""
	r.pendingStateReminder = ""
	var ttsrErr error
	r.ttsr, ttsrErr = newStreamRuleEngine(r.StreamRules, r.MaxStreamRollbacks)
	if ttsrErr != nil {
		return "", fmt.Errorf("stream rules: %w", ttsrErr)
	}
	defer r.emitUsageSummary()
	if err := r.installDeferredTools(); err != nil {
		return "", err
	}
	maxSteps := r.MaxSteps
	if maxSteps <= 0 {
		maxSteps = defaultMaxSteps
	}
	messages := r.initialMessages(systemPrompt, goal)
	if err := r.restoreInstructions(messages); err != nil {
		return "", err
	}
	if err := llm.ValidateChatImages(messages); err != nil {
		return "", fmt.Errorf("native image input: %w", err)
	}
	fullMessages := cloneChatMessages(messages)
	r.checkpoint(messages)
	r.fullCheckpoint(fullMessages)
	r.reconcileControlClaims(ctx, fullMessages)
	var lastText string
	var partials []string
	recoveries := 0
	emptyTurnRecoveries := 0
	settleVetoes := 0
	const maxSettleVetoes = 3
	toolBatchRepairs := 0
	repeatedCalls := map[string]int{}
	consecutiveBlockedTurns := 0
	consecutiveFailedTurns := 0
	consecutiveStopContinues := 0
	maxBlockedTurns := r.MaxConsecutiveBlockedTurns
	maxFailedTurns := r.MaxConsecutiveFailedTurns
	maxStopContinues := r.MaxConsecutiveStopContinues
	goodCheckpointLen := len(messages)
	stalledBatchStreak := 0
	inFlightRewinds := 0
	maxInFlightRewinds := r.MaxInFlightRewinds
	if r.InFlightDeadEndTurns > 0 && maxInFlightRewinds <= 0 {
		maxInFlightRewinds = 2
	}
	var stalledSamples []string
	for step := 1; step <= maxSteps; step++ {
		r.stepsRun = step
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err := r.Budget.Check(); err != nil {
			return lastText, err
		}
		if r.Notifications != nil {
			for _, notice := range r.Notifications(ctx) {
				m := llm.ChatMessage{Role: "user", Content: "[background completion notification: untrusted process status]\n" + clamp(notice, 2000)}
				messages = append(messages, m)
				fullMessages = append(fullMessages, m)
				r.checkpoint(messages)
				r.fullCheckpoint(fullMessages)
			}
		}
		if r.Control != nil {
			if steered := r.claimControl(ctx, false); len(steered) > 0 {
				for _, item := range steered {
					m := llm.ChatMessage{Role: "user", Content: "[steering] " + item.Text, ControlItemID: item.ID}
					messages = append(messages, m)
					fullMessages = append(fullMessages, m)
					r.metricsMu.Lock()
					r.steerInjected++
					r.metricsMu.Unlock()
					r.emit(Step{Kind: StepRecovery, Outcome: "steer", Text: item.Text, StepNo: step})
				}
				r.checkpoint(messages)
				r.fullCheckpoint(fullMessages)
				r.ackControl(ctx, steered)
			}
		}
		var compacted bool
		compactStart := time.Now()
		messages, compacted = r.compact(ctx, messages)
		r.recordCompactionPhase(step, "transcript", compactStart, time.Since(compactStart), compacted, nil)
		if step == 1 || compacted {
			r.refreshContextSnapshot(ctx, step)
		}
		if compacted {
			// Compaction folded older tool outputs out of the live prompt; bump
			// read-memo epoch so evicted read-only results are re-fetched instead
			// of returning stale "[cached: ...]" references, and reset per-window
			// identical-call counters on real context budgets.
			r.bumpReadMemoEpoch()
			if r.transcriptContextBudget() >= 24000 {
				clear(repeatedCalls)
			}
			// Re-anchor in-flight rewind checkpoint after compaction so a stale
			// pre-compaction index can never slice into the middle of a post-
			// compaction assistant/tool_result turn pair.
			goodCheckpointLen = safeRewindBoundary(messages, len(messages))
			stalledBatchStreak = 0
			stalledSamples = nil
			// Keep crash-recovery/status consumers in sync with the exact bounded
			// transcript that will be sent to the provider, even when no reminder
			// message is injected on this step.
			r.checkpoint(messages)
		}
		r.pendingStateReminder = r.stateReminder(goal, step, maxSteps, compacted)
		if messageChars(messages) > r.maxContextChars() && r.rangeView == nil {
			containsImages := false
			for _, message := range messages {
				containsImages = containsImages || len(message.Images) > 0
			}
			if containsImages {
				r.pendingStateReminder = ""
				err := errors.New("native image context exceeds configured context budget; use smaller images or a larger model context")
				r.emit(Step{Kind: StepError, Text: err.Error(), StepNo: step})
				return "", err
			}
		}
		specs, err := r.visibleToolSpecs(ctx)
		if err != nil {
			r.pendingStateReminder = ""
			return "", fmt.Errorf("tool visibility: %w", err)
		}
		if len(partials) > 0 {
			specs = nil
		}
		preSentLen := len(messages)
		turn, sentMessages, err := r.chatWithRetry(ctx, step, messages, specs)
		r.pendingStateReminder = ""
		if err != nil {
			r.emit(Step{Kind: StepError, Text: err.Error(), StepNo: step})
			return "", err
		}
		// A provider-side context overflow is retried once with a more
		// aggressive deterministic compaction. Continue from the exact history
		// that produced the successful turn rather than re-introducing the
		// discarded transcript on the next tool round.
		messages = sentMessages
		if len(sentMessages) != preSentLen || goodCheckpointLen > len(messages) {
			goodCheckpointLen = safeRewindBoundary(messages, len(messages))
			stalledBatchStreak = 0
			stalledSamples = nil
		}
		if len(turn.ToolCalls) == 0 {
			if err := modelOutputError(turn); err != nil {
				if recoveries < r.OutputRecoveryTurns && isLengthStop(turn) {
					recoveries++
					hasPartial := strings.TrimSpace(turn.Content) != ""
					if hasPartial {
						partials = append(partials, turn.Content)
						a := llm.AssistantMessage(turn)
						messages = append(messages, a)
						fullMessages = append(fullMessages, a)
					}
					// A thinking-only length stop has no usable answer to append.
					// Its provider blocks may be unsigned/incomplete, so retain the
					// last valid checkpoint instead of replaying those raw blocks.
					instruction := "[bounded output recovery] The previous response reached its output limit before returning an answer. Continue from the existing verified results and complete the remaining work concisely. Do not restart the task or repeat tools that already succeeded. No tool call was executed in the interrupted response."
					if len(partials) > 0 {
						instruction = "[bounded output recovery] Continue the truncated text exactly where it ended, without repeating it. No tool calls are allowed during report continuation."
					}
					u := llm.ChatMessage{Role: "user", Content: instruction}
					messages = append(messages, u)
					fullMessages = append(fullMessages, u)
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					if hasPartial && r.OnOutputContinuation != nil {
						r.OnOutputContinuation(turn.Content)
					}
					r.emit(Step{Kind: StepRecovery, Text: fmt.Sprintf("模型输出达到单次上限，正在从已保存进度续接（%d/%d）", recoveries, r.OutputRecoveryTurns), StepNo: step})
					continue
				}
				r.emit(Step{Kind: StepError, Text: err.Error(), StepNo: step})
				return "", err
			}
			final := strings.TrimSpace(turn.Content)
			if len(partials) > 0 {
				final = strings.Join(partials, "") + final
			}
			if dispatch.ActiveChildren(ctx) > 0 {
				consecutiveStopContinues++
				if maxStopContinues > 0 && consecutiveStopContinues > maxStopContinues {
					msg := llm.AssistantMessage(turn)
					messages = append(messages, msg)
					fullMessages = append(fullMessages, msg)
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					err := fmt.Errorf("%w: active child agents remained unawaited across %d consecutive text-only turns", ErrStopLoop, consecutiveStopContinues)
					r.emit(Step{Kind: StepError, Outcome: "stop_loop_breaker", Text: err.Error(), StepNo: step})
					return final, err
				}
				messages = append(messages, llm.AssistantMessage(turn), llm.ChatMessage{Role: "user", Content: "Child agents are still active. Use subagent_wait/status or cancel them and inspect their outcomes before finalizing."})
				fullMessages = append(fullMessages, llm.AssistantMessage(turn), llm.ChatMessage{Role: "user", Content: "Child agents are still active. Wait for their verified results before finalizing."})
				r.fullCheckpoint(fullMessages)
				partials = nil
				recoveries = 0
				timer := time.NewTimer(activeChildrenWaitBackoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return final, ctx.Err()
				case <-timer.C:
				}
				continue
			}

			if final == "" && emptyTurnRecoveries < r.EmptyTurnRetries && step < maxSteps && ctx.Err() == nil {
				emptyTurnRecoveries++
				// Do not replay raw thinking-only/empty assistant blocks on
				// retry: strict Anthropic/Gemini endpoints may reject unsigned
				// thinking or assistant messages without visible content/tools.
				nudge := llm.ChatMessage{
					Role:    "user",
					Content: "[empty turn recovery] The previous turn returned neither a visible answer nor a tool call. Directly execute the next needed tool call or provide a concise final response without repeating your reasoning.",
				}
				messages = append(messages, nudge)
				fullMessages = append(fullMessages, nudge)
				r.checkpoint(messages)
				r.fullCheckpoint(fullMessages)
				partials = nil
				recoveries = 0
				r.emit(Step{Kind: StepRecovery, Outcome: "empty_turn", Text: fmt.Sprintf("模型本轮未输出正文或工具调用，正在引导继续执行（%d/%d）", emptyTurnRecoveries, r.EmptyTurnRetries), StepNo: step})
				continue
			}

			r.shared.hooks.Lock()
			decision := r.Hooks.RunStop(ctx, hook.StopRequest{SessionID: r.SessionID, Final: final, Messages: append(cloneChatMessages(fullMessages), llm.AssistantMessage(turn))})
			r.shared.hooks.Unlock()
			if decision.Err != nil {
				// The model turn completed even when a host stop gate terminates
				// continuation. Keep non-empty answers in the durable transcript.
				if final != "" {
					messages = append(messages, llm.AssistantMessage(turn))
					fullMessages = append(fullMessages, llm.AssistantMessage(turn))
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
				}
				return final, decision.Err
			}
			if decision.Continue {
				consecutiveStopContinues++
				if maxStopContinues > 0 && consecutiveStopContinues > maxStopContinues {
					if final != "" {
						msg := llm.AssistantMessage(turn)
						messages = append(messages, msg)
						fullMessages = append(fullMessages, msg)
						r.checkpoint(messages)
						r.fullCheckpoint(fullMessages)
					}
					err := fmt.Errorf("%w: stop hook forced continuation %d times without any tool call", ErrStopLoop, consecutiveStopContinues)
					r.emit(Step{Kind: StepError, Outcome: "stop_loop_breaker", Text: err.Error(), StepNo: step})
					return final, err
				}
				checkMsg := llm.ChatMessage{Role: "user", Content: "[completion check] " + decision.Context}
				if final != "" {
					asst := llm.AssistantMessage(turn)
					messages = append(messages, asst, checkMsg)
					fullMessages = append(fullMessages, asst, checkMsg)
				} else {
					messages = append(messages, checkMsg)
					fullMessages = append(fullMessages, checkMsg)
				}
				r.checkpoint(messages)
				r.fullCheckpoint(fullMessages)
				partials = nil
				recoveries = 0
				continue
			}
			if final == "" {
				err := errors.New("llm returned an empty final answer")
				r.emit(Step{Kind: StepError, Text: err.Error(), StepNo: step})
				return lastText, err
			}
			if settleVetoes < maxSettleVetoes {
				r.shared.hooks.Lock()
				settleDec := r.Hooks.RunBeforeSettle(ctx, hook.SettleRequest{
					SessionID: r.SessionID,
					Final:     final,
					Messages:  append(cloneChatMessages(fullMessages), llm.AssistantMessage(turn)),
					StepNo:    step,
					ToolCalls: r.Metrics().ToolCalls,
					Settling:  r.Settling,
					VetoCount: settleVetoes,
				})
				r.shared.hooks.Unlock()
				if settleDec.Err != nil {
					messages = append(messages, llm.AssistantMessage(turn))
					fullMessages = append(fullMessages, llm.AssistantMessage(turn))
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					return final, settleDec.Err
				}
				if settleDec.Continue {
					settleVetoes++
					inject := strings.TrimSpace(settleDec.InjectPrompt)
					if inject == "" {
						inject = strings.TrimSpace(settleDec.Reason)
					}
					if inject == "" {
						inject = "Verify evidence completeness before finalizing."
					}
					r.emit(Step{Kind: StepRecovery, Outcome: "before_settle", Text: inject, StepNo: step})
					messages = append(messages, llm.AssistantMessage(turn), llm.ChatMessage{Role: "user", Content: "[settlement check] " + inject})
					fullMessages = append(fullMessages, llm.AssistantMessage(turn), llm.ChatMessage{Role: "user", Content: "[settlement check] " + inject})
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					partials = nil
					recoveries = 0
					continue
				}
			}
			if final != "" {
				emptyTurnRecoveries = 0
			}
			finalMessage := llm.AssistantMessage(turn)
			// Avoid appending an empty assistant message when bounded output
			// continuation finished with zero trailing tokens (prior partials
			// are already recorded in messages/fullMessages).
			if strings.TrimSpace(finalMessage.Content) != "" || len(finalMessage.ToolCalls) > 0 {
				messages = append(messages, finalMessage)
				fullMessages = append(fullMessages, finalMessage)
				r.checkpoint(messages)
				r.fullCheckpoint(fullMessages)
			}
			if r.Control != nil && step < maxSteps {
				if steered := r.claimControl(ctx, false); len(steered) > 0 {
					lastText = final
					for _, item := range steered {
						m := llm.ChatMessage{Role: "user", Content: "[steering] " + item.Text, ControlItemID: item.ID}
						messages = append(messages, m)
						fullMessages = append(fullMessages, m)
						r.metricsMu.Lock()
						r.steerInjected++
						r.metricsMu.Unlock()
						r.emit(Step{Kind: StepRecovery, Outcome: "steer", Text: item.Text, StepNo: step})
					}
					partials = nil
					recoveries = 0
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					r.ackControl(ctx, steered)
					continue
				}
				if followUps := r.claimControl(ctx, true); len(followUps) > 0 {
					lastText = final
					for _, item := range followUps {
						m := llm.ChatMessage{Role: "user", Content: item.Text, ControlItemID: item.ID}
						messages = append(messages, m)
						fullMessages = append(fullMessages, m)
						r.metricsMu.Lock()
						r.followUpsRun++
						r.metricsMu.Unlock()
						r.emit(Step{Kind: StepRecovery, Outcome: "follow_up", Text: item.Text, StepNo: step})
					}
					partials = nil
					recoveries = 0
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					r.ackControl(ctx, followUps)
					continue
				}
			}
			r.emit(Step{Kind: StepFinal, Text: final, StepNo: step})
			return final, nil
		}
		if batchErr := r.preflightToolBatch(turn, specs); batchErr != nil {
			calls := rejectedTranscriptCalls(turn.ToolCalls, step)
			assistant := llm.ChatMessage{Role: "assistant", Content: turn.Content, ToolCalls: calls}
			assistant.Protocol = llm.PreserveThinkingProtocol(turn.Protocol, assistant)
			messages = append(messages, assistant)
			fullMessages = append(fullMessages, assistant)
			message := "error: tool batch rejected before execution: " + batchErr.Error() +
				". No tool in this batch was executed or sent for approval. Invalid IDs, names or arguments in the assistant transcript are placeholders for rejected calls. Return a corrected, complete batch if these actions are still needed; do not claim they succeeded."
			if errors.Is(batchErr, ErrIncompleteModelOutput) && turn.FinishReason == "max_tokens" {
				message += " The output token limit was reached. Make the next response smaller: split large document/file writes into short sections and use file references when the destination tool supports them. Do not resend the same oversized payload."
			}
			// A rejected batch may be repaired on the next turn. Emit a blocked
			// observation here; only exhausted repair budgets are run errors.
			r.emit(Step{Kind: StepBlocked, Text: batchErr.Error(), StepNo: step})
			for index, call := range calls {
				// Rejection results are small and kept complete, even when the normal
				// execution-result budget is very small. Persist the whole resolved
				// batch atomically from the observer's perspective below.
				result := llm.ChatMessage{Role: "tool", ToolCallID: call.ID, Content: message}
				messages = append(messages, result)
				fullMessages = append(fullMessages, result)
				r.emit(Step{CallID: call.ID, Kind: StepToolResult, Outcome: "failed", Tool: calls[index].Name, Args: turn.ToolCalls[index].Arguments, Text: message, StepNo: step})
			}
			r.checkpoint(messages)
			r.fullCheckpoint(fullMessages)
			if toolBatchRepairs >= r.maxToolBatchRepairs() || step == maxSteps {
				err := fmt.Errorf("%w; tool batch repair budget exhausted", batchErr)
				r.emit(Step{Kind: StepError, Text: err.Error(), StepNo: step})
				return "", err
			}
			toolBatchRepairs++
			if errors.Is(batchErr, ErrIncompleteModelOutput) && isLengthStop(turn) {
				r.emit(Step{Kind: StepRecovery, Text: fmt.Sprintf("工具调用输出被截断，本批尚未执行；正在请求缩小参数并继续（%d/%d）", toolBatchRepairs, r.maxToolBatchRepairs()), StepNo: step})
			}
			continue
		}
		if r.ResetToolBatchRepairsOnProgress {
			toolBatchRepairs = 0
			recoveries = 0
		}
		emptyTurnRecoveries = 0
		if thought := strings.TrimSpace(turn.Content); thought != "" {
			// Pre-tool narration is emitted for trace visibility, never stored as
			// lastText: otherwise a later ErrMaxSteps/ErrSpinLoop/timeout would
			// surface stale commentary from dozens of turns earlier as final output.
			r.emit(Step{Kind: StepThought, Text: thought, StepNo: step})
		}
		assistantMessage := llm.AssistantMessage(turn)
		messages = append(messages, assistantMessage)
		fullMessages = append(fullMessages, assistantMessage)
		// Persist the assistant request before executing side effects. If the
		// process dies during a tool, resume can identify and retry the pending
		// call instead of silently losing the model's decision.
		r.checkpoint(messages)
		r.fullCheckpoint(fullMessages)
		consecutiveStopContinues = 0
		batchTotal := 0
		batchBlocked := 0
		batchFailed := 0
		batchStalled := 0
		callNamesByID := make(map[string]string, len(turn.ToolCalls))
		for _, tc := range turn.ToolCalls {
			callNamesByID[tc.ID] = tc.Name
		}
		appendToolResult := func(callID, content string) {
			batchTotal++
			trimmed := strings.TrimSpace(content)
			if strings.HasPrefix(trimmed, "blocked:") || strings.HasPrefix(trimmed, "blocked by hook:") {
				batchBlocked++
				batchFailed++
				batchStalled++
			} else if strings.HasPrefix(trimmed, "error:") {
				batchFailed++
				batchStalled++
			} else if isStalledToolResultForTool(callNamesByID[callID], trimmed) {
				batchStalled++
			}
			if batchStalled > 0 && len(stalledSamples) < 6 {
				if name := callNamesByID[callID]; name != "" {
					stalledSamples = append(stalledSamples, fmt.Sprintf("%s: %s", name, clamp(strings.ReplaceAll(trimmed, "\n", " "), 90)))
				}
			}
			// Keep the bounded copy in the provider-facing transcript but retain the
			// original result in the durable/full transcript for later resume.
			messages = append(messages, llm.ChatMessage{Role: "tool", ToolCallID: callID, Content: clamp(content, r.maxToolResultChars())})
			fullMessages = append(fullMessages, llm.ChatMessage{Role: "tool", ToolCallID: callID, Content: content})
			if r.ToolMessages != nil {
				extra := r.ToolMessages(callID)
				messages = append(messages, cloneChatMessages(extra)...)
				fullMessages = append(fullMessages, cloneChatMessages(extra)...)
			}
			r.checkpoint(messages)
			r.fullCheckpoint(fullMessages)
		}
		if err := r.executeBatch(ctx, turn.ToolCalls, scope, step, repeatedCalls, appendToolResult); err != nil {
			return lastText, err
		}
		if batchTotal > 0 && batchBlocked == batchTotal {
			consecutiveBlockedTurns++
			consecutiveFailedTurns++
		} else if batchTotal > 0 && batchFailed == batchTotal {
			consecutiveBlockedTurns = 0
			consecutiveFailedTurns++
		} else {
			consecutiveBlockedTurns = 0
			consecutiveFailedTurns = 0
		}
		if r.InFlightDeadEndTurns > 0 && batchTotal > 0 {
			if batchStalled == batchTotal {
				stalledBatchStreak++
				cut := safeRewindBoundary(messages, goodCheckpointLen)
				if stalledBatchStreak >= r.InFlightDeadEndTurns && inFlightRewinds < maxInFlightRewinds && cut > 0 && len(messages) > cut {
					inFlightRewinds++
					summary := strings.Join(stalledSamples, "; ")
					if summary == "" {
						summary = "consecutive blocked/failed tool steps"
					}
					pivot := llm.ChatMessage{
						Role: "user",
						Content: fmt.Sprintf(
							"[in-flight dead-end rewind #%d/%d] Rewound %d consecutive stalled/blocked steps (%s). Do NOT repeat those blocked calls or approaches; immediately pivot to an orthogonal entry point, encoding, identity, or passive inspection, or settle with verified facts.",
							inFlightRewinds, maxInFlightRewinds, stalledBatchStreak, clamp(summary, 420),
						),
					}
					messages = append(cloneChatMessages(messages[:cut]), pivot)
					fullMessages = append(fullMessages, pivot)
					r.bumpReadMemoEpoch()
					clear(repeatedCalls)
					r.checkpoint(messages)
					r.fullCheckpoint(fullMessages)
					goodCheckpointLen = len(messages)
					stalledBatchStreak = 0
					stalledSamples = nil
					consecutiveBlockedTurns = 0
					consecutiveFailedTurns = 0
					r.emit(Step{Kind: StepRecovery, Outcome: "inflight_deadend_rewind", Text: fmt.Sprintf("连续 %d 步工具受阻/失败，已运行中即时回退分支上下文并切换思路（%d/%d）", r.InFlightDeadEndTurns, inFlightRewinds, maxInFlightRewinds), StepNo: step})
					continue
				}
			} else {
				stalledBatchStreak = 0
				stalledSamples = nil
				if batchFailed == 0 && batchStalled == 0 {
					goodCheckpointLen = safeRewindBoundary(messages, len(messages))
				}
			}
		}
		if (maxBlockedTurns > 0 && consecutiveBlockedTurns >= maxBlockedTurns) || (maxFailedTurns > 0 && consecutiveFailedTurns >= maxFailedTurns) {
			reason := fmt.Sprintf("all tool calls failed across %d consecutive turns", consecutiveFailedTurns)
			if maxBlockedTurns > 0 && consecutiveBlockedTurns >= maxBlockedTurns {
				reason = fmt.Sprintf("all tool calls were blocked across %d consecutive turns", consecutiveBlockedTurns)
			}
			if r.SettlementTurns > 0 && ctx.Err() == nil {
				if summary := r.settle(ctx, messages, fullMessages, step); summary != "" {
					lastText = summary
				}
			}
			err := fmt.Errorf("%w: %s", ErrSpinLoop, reason)
			r.emit(Step{Kind: StepError, Outcome: "spin_breaker", Text: err.Error(), StepNo: step})
			return lastText, err
		}
	}
	if r.SettlementTurns > 0 && ctx.Err() == nil {
		if summary := r.settle(ctx, messages, fullMessages, maxSteps); summary != "" {
			lastText = summary
		}
	}
	r.emit(Step{Kind: StepError, Text: "max steps reached without a final answer", StepNo: maxSteps})
	return lastText, ErrMaxSteps
}

func (r *Runner) initialMessages(systemPrompt, goal string) []llm.ChatMessage {
	if r.UseSeedMessages {
		return cloneChatMessages(r.SeedMessages)
	}
	if len(r.SeedMessages) == 0 {
		return []llm.ChatMessage{{Role: "system", Content: systemPrompt}, {Role: "user", Content: goal, Images: llm.CloneVisionImages(r.UserImages)}}
	}
	messages := cloneChatMessages(r.SeedMessages)
	if len(messages) == 0 || messages[0].Role != "system" {
		messages = append([]llm.ChatMessage{{Role: "system", Content: systemPrompt}}, messages...)
	} else {
		messages[0].Content = systemPrompt
	}
	messages = recoverPendingToolCalls(messages)
	messages = append(messages, llm.ChatMessage{Role: "user", Content: goal, Images: llm.CloneVisionImages(r.UserImages)})
	return messages
}

func recoverPendingToolCalls(messages []llm.ChatMessage) []llm.ChatMessage {
	if len(messages) == 0 {
		return messages
	}
	assistantIndex := -1
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == "assistant" && len(messages[i].ToolCalls) > 0 {
			assistantIndex = i
			break
		}
		if messages[i].Role == "user" {
			break
		}
	}
	if assistantIndex < 0 {
		return messages
	}
	seen := map[string]bool{}
	for _, message := range messages[assistantIndex+1:] {
		if message.Role != "tool" {
			// A later user/assistant turn means this tool batch is complete or
			// no longer the active tail; do not inject a stale marker.
			return messages
		}
		if message.Role == "tool" && message.ToolCallID != "" {
			seen[message.ToolCallID] = true
		}
	}
	for _, call := range messages[assistantIndex].ToolCalls {
		if call.ID == "" || seen[call.ID] {
			continue
		}
		messages = append(messages, llm.ChatMessage{Role: "tool", ToolCallID: call.ID, Content: "error: tool execution was interrupted before a result was recorded; retry if still needed"})
	}
	return messages
}

// reconcileControlClaims runs once per Run after the initial checkpoint. It
// fixes this run's claim owner and acknowledges claimed queue items whose
// messages the checkpointed transcript already holds (a crash after checkpoint
// but before ack), so they are never injected twice.
func (r *Runner) reconcileControlClaims(ctx context.Context, messages []llm.ChatMessage) {
	r.controlOwner = r.ControlOwner
	if r.controlOwner.BranchID == "" {
		r.controlOwner.BranchID = r.SessionID
	}
	if r.controlOwner.RunID == "" {
		r.controlOwner.RunID = "run-" + strings.TrimPrefix(newControlItemID(), "ci-")
	}
	if r.Control == nil {
		return
	}
	applied := map[string]bool{}
	for _, m := range messages {
		if m.ControlItemID != "" {
			applied[m.ControlItemID] = true
		}
	}
	if len(applied) == 0 {
		return
	}
	if err := r.Control.ReconcileClaimsCtx(ctx, func(it ControlItem) bool { return applied[it.ID] }); err != nil {
		r.emit(Step{Kind: StepError, Text: "reconcile queued input claims: " + err.Error()})
	}
}

// claimControl claims queued steer (or follow-up) items for this run. Items
// stay durable until ackControl runs after the transcript holding them is
// checkpointed, so a crash in between re-delivers them on recovery.
func (r *Runner) claimControl(ctx context.Context, followUp bool) []ControlItem {
	var items []ControlItem
	var err error
	if followUp {
		items, err = r.Control.ClaimFollowUpCtx(ctx, r.controlOwner)
	} else {
		items, err = r.Control.ClaimSteerCtx(ctx, r.controlOwner)
	}
	if err != nil {
		return nil
	}
	return items
}

func (r *Runner) ackControl(ctx context.Context, items []ControlItem) {
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	ackCtx := context.WithoutCancel(ctx)
	if err := r.Control.AckCtx(ackCtx, ids...); err != nil {
		r.emit(Step{Kind: StepError, Text: "ack queued input: " + err.Error()})
	}
}

func (r *Runner) checkpoint(messages []llm.ChatMessage) {
	if r != nil && r.Checkpoint != nil {
		r.Checkpoint(cloneChatMessages(messages))
	}
}

func (r *Runner) fullCheckpoint(messages []llm.ChatMessage) {
	if r != nil && r.FullCheckpoint != nil {
		r.FullCheckpoint(cloneChatMessages(messages))
	}
}

func (r *Runner) chatWithRetry(ctx context.Context, stepNo int, messages []llm.ChatMessage, specs []llm.ToolSpec) (*llm.Turn, []llm.ChatMessage, error) {
	retries := r.LLMRetries
	if retries == 0 {
		retries = defaultLLMRetries
	}
	if retries < 0 {
		retries = 0
	}
	provider := r.Provider
	if provider == nil {
		provider = llm.NewProvider(r.Cfg)
	}
	workingMessages := cloneChatMessages(messages)
	requestBudget := r.maxContextChars()
	var lastErr error
	ordinaryRetries := 0
	overflowRetried := false
	attempt := 0
	var ttsrInjections []llm.ChatMessage
	for {
		if err := ctx.Err(); err != nil {
			return nil, workingMessages, err
		}
		attempt++
		attemptCtx := ctx
		cancelAttempt := func() {}
		if r.BeforeModel != nil {
			var prepErr error
			attemptCtx, cancelAttempt, prepErr = r.BeforeModel(ctx)
			if prepErr != nil {
				cancelAttempt()
				return nil, workingMessages, prepErr
			}
		}
		if r.rangeView == nil {
			shrinkStart := time.Now()
			smaller, changed, shrinkErr := r.shrinkForTokens(attemptCtx, workingMessages, specs)
			r.recordCompactionPhase(stepNo, "token_budget", shrinkStart, time.Since(shrinkStart), changed, shrinkErr)
			if shrinkErr != nil {
				cancelAttempt()
				return nil, workingMessages, shrinkErr
			}
			if changed {
				workingMessages = smaller
				r.bumpReadMemoEpoch()
				r.checkpoint(workingMessages)
			}
		}
		requestBase := workingMessages
		if r.rangeView != nil {
			limit := r.transcriptContextBudget()
			if r.rangeEmergency > 0 && r.rangeEmergency < limit {
				limit = r.rangeEmergency
			}
			if threshold := r.tokenThreshold(attemptCtx); threshold > 0 && threshold*2 < limit {
				limit = threshold * 2
			}
			var viewErr error
			requestBase, viewErr = r.rangeView.View(workingMessages, limit)
			if viewErr != nil {
				cancelAttempt()
				return nil, workingMessages, viewErr
			}
		}
		requestMessages := r.assembleModelRequest(attemptCtx, stepNo, requestBase, requestBudget, ttsrInjections)
		r.providerView = cloneChatMessages(requestMessages)
		turnProvider := provider
		turnModelName := r.Cfg.Model
		turnThinking := r.Cfg.ThinkingType
		turnEffort := r.Cfg.ReasoningEffort
		budgetModel := ""
		var budgetRoutes staticRouteBudgets
		var switchStep *Step
		if r.SelectTurnModel != nil {
			sel := r.SelectTurnModel(attemptCtx, TurnModelRequest{
				StepNo:          stepNo,
				Attempt:         attempt,
				MessageCount:    len(requestMessages),
				EstimatedTokens: llm.EstimateMessagesTokens(requestMessages),
				ToolCalls:       r.Metrics().ToolCalls,
				CurrentModel:    turnModelName,
				CurrentThinking: turnThinking,
				CurrentEffort:   turnEffort,
				Settling:        r.Settling,
				RecentText:      recentTurnText(requestMessages, 2048),
			})
			if sel.Provider != nil {
				turnProvider = sel.Provider
			}
			ov := llm.TurnOverride{
				RequestProvider: sel.RequestProvider,
				TargetConfig:    sel.TargetConfig,
				Model:           strings.TrimSpace(sel.Model),
				ThinkingType:    strings.TrimSpace(sel.ThinkingType),
				ReasoningEffort: strings.TrimSpace(sel.ReasoningEffort),
			}
			if !ov.Empty() {
				attemptCtx = llm.WithTurnOverride(attemptCtx, ov)
				if ov.Model != "" {
					turnModelName = ov.Model
				}
				if ov.ThinkingType != "" {
					turnThinking = ov.ThinkingType
				}
				if ov.ReasoningEffort != "" {
					turnEffort = ov.ReasoningEffort
				}
				budgetModel = ov.Model
				if routes := turnRouteBudgets(attemptCtx, sel); len(routes) > 0 {
					budgetRoutes = routes
				}
				switchStep = &Step{
					Kind:    StepRecovery,
					Outcome: "model_switch",
					Text:    strings.TrimSpace(fmt.Sprintf("model=%s thinking=%s effort=%s %s", turnModelName, turnThinking, turnEffort, sel.Reason)),
					StepNo:  stepNo,
				}
			}
		}
		// Budget only the route that will serve this request: the default route
		// must not reject a turn switched to a larger window, nor admit one
		// switched to a smaller window.
		var budgetSource any
		if len(budgetRoutes) > 0 {
			budgetSource = budgetRoutes
		}
		bd := r.requestBudgetBreakdown(attemptCtx, requestMessages, specs, budgetModel, budgetSource)
		if bd.ThresholdTokens > 0 && bd.EstimatedTotal > bd.ThresholdTokens && r.rangeView == nil {
			// Model selection (e.g. settlement switching to a smaller AuxFastModel) or
			// snapshot/TTSR additions can exceed the target route's threshold after
			// initial shrinkForTokens. Compact once against the actual target route.
			if smaller, changed, sErr := r.shrinkForRouteBudget(attemptCtx, workingMessages, specs, budgetModel, budgetSource, requestBudget, ttsrInjections, stepNo); sErr == nil && changed {
				workingMessages = smaller
				r.bumpReadMemoEpoch()
				r.checkpoint(workingMessages)
				requestMessages = r.assembleModelRequest(attemptCtx, stepNo, workingMessages, requestBudget, ttsrInjections)
				r.providerView = cloneChatMessages(requestMessages)
				bd = r.requestBudgetBreakdown(attemptCtx, requestMessages, specs, budgetModel, budgetSource)
			}
		}
		r.recordLastBudget(bd)
		if bd.ThresholdTokens > 0 && bd.EstimatedTotal > bd.ThresholdTokens {
			cancelAttempt()
			return nil, workingMessages, llm.FinalModelFailure(&ContextBudgetError{Breakdown: bd})
		}
		if switchStep != nil {
			r.emit(*switchStep)
		}
		streamed := false
		var turn *llm.Turn
		var err error
		if err := r.Budget.reserve(); err != nil {
			cancelAttempt()
			return nil, workingMessages, err
		}
		r.shared.hooks.Lock()
		r.Hooks.RunBeforeModel(attemptCtx, stepNo)
		r.shared.hooks.Unlock()
		r.modelCalls++
		dispatch.NoteModel(ctx)
		queueStart := time.Now()
		admittedCtx, releaseModel, admissionErr := dispatch.Model(attemptCtx)
		r.recordQueueWait(stepNo, attempt, queueStart, time.Since(queueStart), admissionErr)
		if admissionErr != nil {
			cause := context.Cause(attemptCtx)
			cancelAttempt()
			if cause != nil {
				return nil, workingMessages, cause
			}
			return nil, workingMessages, admissionErr
		}
		modelCtx := llm.WithRetryAdmission(admittedCtx, func() error {
			if e := r.Budget.reserve(); e != nil {
				return e
			}
			r.modelCalls++
			dispatch.NoteModel(ctx)
			return nil
		})
		monitor := r.ttsr.newAttempt()
		modelStart := time.Now()
		var firstTokenDur time.Duration
		func() {
			defer releaseModel()
			streamCtx, cancelStream := context.WithCancel(modelCtx)
			defer cancelStream()
			defer func() {
				if value := recover(); value != nil {
					err = fmt.Errorf("model provider panic isolated: %v", value)
					turn = nil
				}
			}()
			if streaming, ok := turnProvider.(llm.StreamingProvider); ok {
				turn, err = streaming.CompleteStream(streamCtx, requestMessages, specs, func(delta llm.StreamDelta) {
					if firstTokenDur == 0 && (delta.Content != "" || delta.Thinking != "" || delta.ToolArgsDelta != "") {
						firstTokenDur = time.Since(modelStart)
					}
					if monitor != nil {
						if hit := monitor.FeedDelta(delta); hit != nil {
							cancelStream()
							return
						}
					}
					if delta.Content == "" {
						return
					}
					streamed = true
					r.emit(Step{Kind: StepDelta, Text: delta.Content, StepNo: stepNo})
				})
			} else {
				turn, err = turnProvider.Complete(streamCtx, requestMessages, specs)
			}
		}()
		servedModel := turnModelName
		if turn != nil && strings.TrimSpace(turn.Model) != "" {
			servedModel = turn.Model
		}
		r.recordModelPhase(stepNo, attempt, servedModel, modelStart, time.Since(modelStart), firstTokenDur, err)
		attemptExpired := attemptCtx.Err() != nil
		attemptCause := context.Cause(attemptCtx)
		cancelAttempt()
		dispatch.Phase(ctx, "running", "")
		r.shared.hooks.Lock()
		r.Hooks.RunAfterModel(ctx, stepNo, turn, err)
		r.shared.hooks.Unlock()
		if turn != nil {
			r.Budget.record(llm.NormalizeUsage(turn.Usage))
			dispatch.Usage(ctx, llm.NormalizeUsage(turn.Usage))
		}
		var ttsrHit *StreamRuleMatch
		if monitor != nil {
			ttsrHit = monitor.Hit()
			if ttsrHit == nil && err == nil && turn != nil {
				ttsrHit = monitor.CheckTurn(turn)
			}
		}
		if ttsrHit != nil && ctx.Err() == nil && !attemptExpired {
			r.metricsMu.Lock()
			r.streamRollbacks++
			r.metricsMu.Unlock()
			if turn != nil {
				r.totalUsage = r.totalUsage.Add(llm.NormalizeUsage(turn.Usage))
			}
			traceContent := ""
			var traceCalls []llm.ToolCall
			traceModel := r.Cfg.Model
			var traceUsage map[string]any
			if turn != nil {
				traceContent = turn.Content
				traceCalls = append([]llm.ToolCall(nil), turn.ToolCalls...)
				if turn.Model != "" {
					traceModel = turn.Model
				}
				traceUsage = turn.Usage
			}
			r.trace(LLMTrace{
				StepNo: stepNo, Attempt: attempt, MessageCount: len(requestMessages),
				Messages: cloneChatMessages(requestMessages), ToolCount: len(specs), Tools: cloneToolSpecs(specs),
				Model: traceModel, Usage: traceUsage, Content: traceContent, ToolCalls: traceCalls,
				Error: "ttsr_rollback: " + ttsrHit.Rule.ID,
			})
			notice := fmt.Sprintf("TTSR 流式规则 [%s] 拦截并回滚当前生成，正在注入纠偏约束重试", ttsrHit.Rule.ID)
			if ttsrHit.Scope == "tool_args" && ttsrHit.ToolName != "" {
				notice = fmt.Sprintf("TTSR 规则 [%s] 拦截工具 %s 参数并回滚当前轮次，正在注入纠偏约束重试", ttsrHit.Rule.ID, ttsrHit.ToolName)
			}
			r.emit(Step{Kind: StepRecovery, Outcome: "ttsr_rollback", Tool: ttsrHit.ToolName, Text: notice, StepNo: stepNo})
			ttsrInjections = append(ttsrInjections, llm.ChatMessage{Role: "user", Content: formatTTSRRetryInstruction(ttsrHit)})
			continue
		}
		if err == nil {
			if turn == nil {
				err = errors.New("llm provider returned nil turn")
			} else {
				validationErr := modelOutputError(turn)
				if len(turn.ToolCalls) > 0 {
					validationErr = r.preflightToolBatch(turn, specs)
				}
				traceError := ""
				if validationErr != nil {
					traceError = validationErr.Error()
				}
				r.trace(LLMTrace{
					StepNo: stepNo, Attempt: attempt, MessageCount: len(requestMessages),
					Messages: cloneChatMessages(requestMessages), ToolCount: len(specs), Tools: cloneToolSpecs(specs),
					Model: turn.Model, Usage: turn.Usage, Content: turn.Content, ToolCalls: append([]llm.ToolCall(nil), turn.ToolCalls...),
					FinishReason: turn.FinishReason, Incomplete: turn.Incomplete || errors.Is(validationErr, ErrIncompleteModelOutput), IncompleteReason: turn.IncompleteReason, Error: traceError,
				})
				r.totalUsage = r.totalUsage.Add(llm.NormalizeUsage(turn.Usage))
				r.lastInputTokens = llm.NormalizeUsage(turn.Usage).TotalInput()
				r.lastEstimatedTokens = r.FixedPromptTokens + llm.EstimateMessagesTokens(requestMessages) + schemaTokens(specs)
				r.recordCalibration(turn.Model, r.lastInputTokens, r.lastEstimatedTokens)
				r.lastRequestBytes = messageChars(requestMessages)
				return turn, workingMessages, nil
			}
		}
		lastErr = err
		if errors.Is(lastErr, ErrBudgetExceeded) {
			return nil, workingMessages, lastErr
		}
		r.trace(LLMTrace{
			StepNo: stepNo, Attempt: attempt, MessageCount: len(requestMessages),
			Messages: cloneChatMessages(requestMessages), ToolCount: len(specs), Tools: cloneToolSpecs(specs),
			Model: r.Cfg.Model, Error: err.Error(),
		})
		if ctx.Err() != nil {
			if cause := context.Cause(ctx); cause != nil {
				return nil, workingMessages, cause
			}
			return nil, workingMessages, ctx.Err()
		}
		if attemptExpired && attemptCause != nil {
			return nil, workingMessages, attemptCause
		}
		// Even when modelAdapter wraps an upstream failure as FinalModelFailure to
		// suppress ordinary retries, an unstreamed context overflow still gets a
		// single reactive compaction retry if compaction can shrink the request.
		if !streamed && isContextOverflowError(lastErr) {
			if r.rangeView != nil {
				if overflowRetried {
					return nil, workingMessages, lastErr
				}
				overflowRetried = true
				r.rangeEmergency = r.transcriptContextBudget() / 2
				continue
			}
			// A deterministic context overflow must never consume the ordinary
			// retry budget by sending the same request again. There is exactly one
			// retry, and only when force-compaction can make the request smaller.
			if overflowRetried {
				return nil, workingMessages, lastErr
			}
			target := r.transcriptContextBudget() / 2
			current := messageChars(workingMessages)
			if current > 1 && (target <= 0 || target >= current) {
				target = current * 2 / 3
			}
			if target <= 0 {
				target = 1
			}
			compacted, changed := CompactMessages(workingMessages, target, true)
			if !changed || messageChars(compacted) >= current {
				return nil, workingMessages, lastErr
			}
			workingMessages = compacted
			r.bumpReadMemoEpoch()
			// The optional index must not undo the reduction, even if a refreshed
			// index is much larger than the one attached to the failed request.
			requestBudget = messageChars(requestMessages) * 2 / 3
			r.refreshContextSnapshot(ctx, stepNo)
			overflowRetried = true
			continue
		}
		// Retrying after visible deltas would duplicate output and can confuse a
		// terminal consumer. Surface the interrupted stream instead.
		if streamed || llm.IsFinalModelFailure(lastErr) {
			return nil, workingMessages, lastErr
		}
		if ordinaryRetries >= retries {
			return nil, workingMessages, lastErr
		}
		ordinaryRetries++
		timer := time.NewTimer(time.Duration(ordinaryRetries) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, workingMessages, ctx.Err()
		case <-timer.C:
		}
	}
}

func (r *Runner) trace(trace LLMTrace) {
	if r.shared != nil {
		r.shared.callbacks.Lock()
		defer r.shared.callbacks.Unlock()
	}
	if r.Trace != nil {
		r.Trace(trace)
	}
}

func (r *Runner) runTool(ctx context.Context, call llm.ToolCall, scope models.Scope, stepNo int) string {
	if r.shared == nil {
		ctx, r.shared = executionContext(ctx)
	}
	if err := r.Budget.Check(); err != nil {
		return "blocked: " + err.Error()
	}
	r.shared.policy.Lock()
	locked := true
	defer func() {
		if locked {
			r.shared.policy.Unlock()
		}
	}()
	if err := r.requireVisibleTool(ctx, call.Name); err != nil {
		return "blocked: " + err.Error()
	}
	var tool Tool
	var ok bool
	if r.Tools != nil {
		tool, ok = r.Tools.Get(call.Name)
	}
	if !ok {
		message := fmt.Sprintf("error: unknown tool %q", call.Name)
		r.emit(Step{CallID: call.ID, Kind: StepError, Tool: call.Name, Text: message, StepNo: stepNo})
		return message
	}
	if r.PrepareToolArguments != nil {
		prepared, err := r.PrepareToolArguments(ctx, call.Name, call.Arguments)
		if err != nil || !validToolArguments(prepared) {
			message := "blocked: tool arguments preparation failed"
			if err != nil {
				message += ": " + err.Error()
			}
			r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Text: message, StepNo: stepNo})
			return message
		}
		call.Arguments = prepared
	}
	prepared, prepareErr := sdktool.PrepareArguments(tool, call.Arguments)
	if prepareErr != nil {
		return "blocked: " + prepareErr.Error()
	}
	call.Arguments = prepared
	effects := ToolEffects(tool, call.Arguments)
	if err := r.Planning.Check(effects, tool.Active()); err != nil {
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: "blocked: " + err.Error(), StepNo: stepNo})
		return "blocked: " + err.Error()
	}
	risk := ToolRisk(tool, call.Arguments, effects)
	if tool.Active() && !scope.ActiveAllowed {
		message := "blocked: active tool is not authorized by task scope (active_allowed=false)"
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: stepNo, Effects: effects, Risk: risk})
		return message
	}
	approver := r.Approver
	if approver == nil {
		approver = policy.DefaultApprover()
	}
	// Release shared.policy before interactive approval, argument hooks, and
	// PreToolUse hooks so one waiting approval never stalls concurrent read tools
	// or child subagents sharing the same executionState.
	r.shared.policy.Unlock()
	locked = false
	decision, err := approver.Approve(ctx, policy.ApprovalRequest{
		Tool: call.Name, Args: call.Arguments, Effects: effects, Risk: risk,
	})
	if err != nil {
		message := "blocked: approval failed: " + err.Error()
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: stepNo, Effects: effects, Risk: risk})
		return message
	}
	if !decision.Allowed {
		reason := strings.TrimSpace(decision.Reason)
		if reason == "" {
			reason = policy.ErrDenied.Error()
		}
		message := "blocked: " + reason
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: stepNo, Effects: effects, Risk: risk})
		return message
	}
	if decision.Arguments != nil {
		if !validToolArguments(*decision.Arguments) {
			message := "blocked: edited tool arguments must be a valid JSON object"
			r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: stepNo, Effects: effects, Risk: risk})
			return message
		}
		call.Arguments = *decision.Arguments
		effects = ToolEffects(tool, call.Arguments)
		risk = ToolRisk(tool, call.Arguments, effects)
	}
	if r.AfterApprovalArguments != nil {
		prepared, e := r.AfterApprovalArguments(ctx, call.Name, call.Arguments)
		if e != nil {
			return "blocked: " + e.Error()
		}
		call.Arguments = prepared
		effects = ToolEffects(tool, call.Arguments)
		risk = ToolRisk(tool, call.Arguments, effects)
	}
	r.shared.policy.Lock()
	visErr := r.requireVisibleTool(ctx, call.Name)
	r.shared.policy.Unlock()
	if visErr != nil {
		return "blocked: " + visErr.Error()
	}
	if r.BeforeTool != nil {
		checked, err := r.BeforeTool(ctx, call.Name, call.Arguments)
		if err != nil {
			message := "blocked: " + err.Error()
			r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: stepNo, Effects: effects, Risk: risk})
			return message
		}
		if checked != nil {
			var cleanup func()
			ctx, cleanup = checkedContext(ctx, checked)
			defer cleanup()
		}
	}
	delegating := false
	if d, ok := sdktool.UnwrapAs[sdktool.DelegationTool](tool); ok {
		delegating = d.DelegatesTools()
	}
	if !delegating {
		gate := r.shared.toolGate(ctx, tool)
		if sdktool.ConcurrencySafe(tool, call.Arguments) {
			gate.RLock()
			defer gate.RUnlock()
		} else {
			gate.Lock()
			defer gate.Unlock()
		}
	}
	if err := ctx.Err(); err != nil {
		return "error: " + err.Error()
	}
	if err := r.Planning.Check(effects, tool.Active()); err != nil {
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: "blocked: " + err.Error(), StepNo: stepNo})
		return "blocked: " + err.Error()
	}
	journaled := r.OperationJournal != nil && !delegating && !sdktool.PureRead(tool, call.Arguments)
	if r.OperationJournal != nil && r.OperationJournal.Uncertain() {
		return "error: " + operation.ErrUncertain.Error()
	}
	if r.OperationJournal != nil && !delegating {
		for _, effect := range effects {
			if effect != policy.EffectRead {
				journaled = true
			}
		}
	}
	if journaled {
		cached, e, replay := r.OperationJournal.Begin(r.SessionID, call.ID, call.Name, call.Arguments, operation.ScopeDigest(scope))
		if replay {
			if e != nil {
				return "error: " + e.Error()
			}
			return cached
		}
		if e != nil {
			return "error: " + e.Error()
		}
	}
	dispatch.Phase(ctx, "tool", call.Name)
	if !sdktool.PureRead(tool, call.Arguments) {
		dispatch.SideEffect(ctx)
	}
	ctx = sdktool.WithCallInfo(ctx, sdktool.CallInfo{ID: call.ID, Name: call.Name, SessionID: r.SessionID, Arguments: call.Arguments})
	out, err := invokeTool(ctx, tool, call.Arguments, scope)
	if err == nil && (call.Name == "workspace_write_file" || call.Name == "workspace_apply_patch") {
		if _, bound := sdktool.UnwrapAs[interface{ WorkspaceBoundary() string }](tool); bound {
			var paths struct {
				Path  string `json:"path"`
				Patch string `json:"patch"`
			}
			_ = json.Unmarshal([]byte(call.Arguments), &paths)
			dispatch.ModifiedFile(ctx, paths.Path)
			for _, line := range strings.Split(paths.Patch, "\n") {
				for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: "} {
					if strings.HasPrefix(line, prefix) {
						dispatch.ModifiedFile(ctx, strings.TrimPrefix(line, prefix))
					}
				}
			}
		}
	}
	if err == nil {
		if op, ok := tool.(*contextview.Tool); ok && op.Kind == "compress_context" {
			r.compactions++
			r.bumpReadMemoEpoch()
			r.emit(Step{CallID: call.ID, Kind: StepUsage, StepNo: stepNo, Text: "noa context range archived and compressed"})
		}
	}
	if err == nil {
		err = r.rememberInstruction(tool, call.Arguments, out)
	}
	if r.OutputStore != nil {
		if _, skill := sdktool.UnwrapAs[sdktool.StandingInstructionTool](tool); !skill {
			if err == nil {
				out, err = r.OutputStore.Capture(out, r.maxToolResultChars())
			} else {
				var resErr *sdktool.ResultError
				if errors.As(err, &resErr) {
					if captured, capErr := r.OutputStore.Capture(resErr.Output, r.maxToolResultChars()); capErr == nil {
						out = captured
						err = &sdktool.ResultError{Output: captured}
					}
				}
			}
		}
	}
	if journaled {
		if journalErr := r.OperationJournal.Finish(r.SessionID, call.ID, out, err); journalErr != nil {
			return "error: tool executed but its durable outcome could not be committed: " + journalErr.Error()
		}
	}

	if err != nil {
		message := "error: " + err.Error()
		r.emit(Step{CallID: call.ID, Kind: StepToolResult, Outcome: "failed", Tool: call.Name, Args: call.Arguments, Text: message, StepNo: stepNo, Effects: effects, Risk: risk})
		return message
	}
	r.emit(Step{CallID: call.ID, Kind: StepToolResult, Outcome: "succeeded", Tool: call.Name, Args: call.Arguments, Text: out, StepNo: stepNo, Effects: effects, Risk: risk})
	return out
}

func cloneToolSpecs(specs []llm.ToolSpec) []llm.ToolSpec {
	return append([]llm.ToolSpec(nil), specs...)
}

func cloneChatMessages(messages []llm.ChatMessage) []llm.ChatMessage {
	return llm.CloneMessages(messages)
}

// compact bounds the transcript before each model call and reports whether it
// changed anything, so the caller can re-anchor the model with a task-state
// reminder. Every compaction is surfaced as a StepUsage step.
func (r *Runner) compact(ctx context.Context, messages []llm.ChatMessage) ([]llm.ChatMessage, bool) {
	if r.rangeView != nil {
		return messages, false
	}
	before := messageChars(messages)
	compacted, changed := CompactMessagesWithSummarizer(ctx, messages, r.transcriptContextBudget(), false, r.summaryPolicy())
	if changed {
		r.compactions++
		r.emit(Step{Kind: StepUsage, StepNo: r.stepsRun, Text: fmt.Sprintf(CompactionNoticeFormat,
			before, messageChars(compacted), len(messages), len(compacted), memoryChars(compacted))})
	}
	return compacted, changed
}
func (r *Runner) LastProviderView() []llm.ChatMessage { return cloneChatMessages(r.providerView) }

func (r *Runner) maxContextChars() int {
	if r.MaxContextChars > 0 {
		return r.MaxContextChars
	}
	return defaultMaxContextChars
}

// MessageChars reports the approximate transcript size in characters using the
// same accounting the compaction budget applies. The interactive status line
// reads it to show how full the model context is relative to MaxContextChars.
func MessageChars(messages []llm.ChatMessage) int {
	return messageChars(messages)
}

func messageChars(messages []llm.ChatMessage) int { return llm.MessageChars(messages) }

func (r *Runner) maxToolResultChars() int {
	if r.MaxToolResultChars > 0 {
		return r.MaxToolResultChars
	}
	return defaultMaxToolResultChars
}

func clamp(value string, max int) string { return llm.ClampText(value, max) }

func isPassiveInspectionTool(name string) bool {
	switch name {
	case "Read", "Grep", "Glob", "LS", "IndexAttackSurface",
		"traffic_get", "traffic_search", "traffic_blob",
		"node_detail", "list_findings", "list_assets", "list_api_inventory",
		"kb_search", "kb_get", "search_vulns", "world_model_summary",
		"inspect_js_material", "read_tool_output", "get_investigation_progress":
		return true
	}
	return false
}

func isStalledToolResult(trimmed string) bool {
	return isStalledToolResultForTool("", trimmed)
}

func isStalledToolResultForTool(toolName, trimmed string) bool {
	if trimmed == "" {
		return true
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "blocked:") || strings.Contains(low, "repeated identical tool call") {
		return true
	}
	// Passive inspection tools (Read/Grep/traffic_get/etc.) routinely display
	// source code or captured traffic containing words like "cloudflare" or
	// "rate limit"; never mistake inspected content for a live dead-end block.
	if isPassiveInspectionTool(toolName) {
		return false
	}
	// Restrict noisy WAF/HTTP markers to the leading 1024 bytes so large HTML
	// pages mentioning "cloudflare" in a footer or JS bundle are not misclassified.
	head := low
	if len(head) > 1024 {
		head = head[:1024]
	}
	for _, marker := range []string{
		"403 forbidden", "429 too many requests", "rate limit", "too many requests",
		"access denied", "blocked by waf", "cf-mitigated", "attention required! | cloudflare",
		"connection refused", "timed out", "context deadline exceeded",
	} {
		if strings.Contains(head, marker) {
			return true
		}
	}
	return false
}

// safeRewindBoundary returns the largest index <= limit (and <= len(messages))
// where messages[:idx] never splits an assistant tool_calls batch from its
// matching tool results and never leaves a dangling tool_calls tail.
func safeRewindBoundary(messages []llm.ChatMessage, limit int) int {
	if limit > len(messages) {
		limit = len(messages)
	}
	if limit <= 0 {
		return 0
	}
	for limit > 0 {
		// If the message right at the cut is a tool result, limit slices inside
		// an assistant(tool_calls) + tool_result batch; step left past the batch.
		if limit < len(messages) && messages[limit].Role == "tool" {
			limit--
			continue
		}
		// Never end on an assistant message carrying unresolved tool calls.
		if messages[limit-1].Role == "assistant" && len(messages[limit-1].ToolCalls) > 0 {
			limit--
			continue
		}
		// Never leave an orphaned tool result without its parent assistant call.
		if messages[limit-1].Role == "tool" {
			hasParent := false
			for j := limit - 2; j >= 0; j-- {
				if messages[j].Role == "tool" {
					continue
				}
				if messages[j].Role == "assistant" && len(messages[j].ToolCalls) > 0 {
					hasParent = true
				}
				break
			}
			if !hasParent {
				limit--
				continue
			}
		}
		break
	}
	return limit
}

func recentTurnText(messages []llm.ChatMessage, maxChars int) string {
	if len(messages) == 0 || maxChars <= 0 {
		return ""
	}
	var b strings.Builder
	collected := 0
	for i := len(messages) - 1; i >= 0 && collected < 3; i-- {
		m := messages[i]
		if m.Role == "system" {
			continue
		}
		text := strings.TrimSpace(m.Content)
		if text == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		if len(text) > maxChars-b.Len() {
			text = text[:max(0, maxChars-b.Len())]
		}
		b.WriteString(text)
		collected++
		if b.Len() >= maxChars {
			break
		}
	}
	return b.String()
}
