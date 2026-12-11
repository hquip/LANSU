package llm

import (
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"sync"
	"time"
)

// FauxCall captures one recorded invocation made against a FauxProvider.
type FauxCall struct {
	Index    int
	Stream   bool
	System   []string
	Messages []ChatMessage
	Tools    []ToolSpec
	Request  *CompletionRequest
	At       time.Time
}

// FauxStep scripts one deterministic provider response or failure mode for
// reproducing stalls, timeouts, mid-stream drops, and cancellations without
// hitting an external model gateway.
type FauxStep struct {
	Model          string
	Text           string
	Deltas         []string
	Thinking       string
	Signature      string
	ToolCalls      []ToolCall
	FinishReason   string // defaults to "tool_calls" when ToolCalls non-empty, else "stop"
	Incomplete     bool
	IncompleteText string
	Usage          TokenUsage

	// Timing & failure injection controls:
	FirstByteDelay  time.Duration // wait before emitting headers/first delta (honors ctx)
	DeltaDelay      time.Duration // wait between streamed deltas (honors ctx)
	Hang            bool          // block until ctx.Done() after optional Deltas
	Timeout         bool          // fail with context.DeadlineExceeded after FirstByteDelay
	DropAfterDeltas int           // >0: emit N deltas then fail with DropErr (default io.ErrUnexpectedEOF)
	DropErr         error
	Error           error // immediate failure (after FirstByteDelay)

	// Optional dynamic script callback overriding static fields for this call.
	Handle func(context.Context, FauxCall) (*FauxStep, error)
}

// FauxProvider implements Provider, StreamingProvider, RequestProvider, and
// RouteBudgeter over an ordered script of FauxStep items. Safe for concurrent use.
type FauxProvider struct {
	mu          sync.Mutex
	steps       []FauxStep
	cursor      int
	repeatLast  bool
	defaultStep *FauxStep
	budgets     []RouteBudget
	calls       []FauxCall
	onCall      func(FauxCall)
}

// NewFauxProvider builds a scripted provider executing steps in order.
func NewFauxProvider(steps ...FauxStep) *FauxProvider {
	cp := make([]FauxStep, len(steps))
	copy(cp, steps)
	return &FauxProvider{steps: cp}
}

// WithBudgets configures RouteBudgets returned via llm.RouteBudgeter.
func (f *FauxProvider) WithBudgets(budgets ...RouteBudget) *FauxProvider {
	f.mu.Lock()
	f.budgets = append([]RouteBudget(nil), budgets...)
	f.mu.Unlock()
	return f
}

// WithRepeatLast repeats the final scripted step once earlier steps are consumed.
func (f *FauxProvider) WithRepeatLast(enabled bool) *FauxProvider {
	f.mu.Lock()
	f.repeatLast = enabled
	f.mu.Unlock()
	return f
}

// WithDefaultStep supplies a fallback step after scripted steps are exhausted.
func (f *FauxProvider) WithDefaultStep(step FauxStep) *FauxProvider {
	f.mu.Lock()
	cp := step
	f.defaultStep = &cp
	f.mu.Unlock()
	return f
}

// OnCall registers an observer notified each time a call begins.
func (f *FauxProvider) OnCall(fn func(FauxCall)) *FauxProvider {
	f.mu.Lock()
	f.onCall = fn
	f.mu.Unlock()
	return f
}

// Append appends additional scripted steps to the queue.
func (f *FauxProvider) Append(steps ...FauxStep) {
	f.mu.Lock()
	f.steps = append(f.steps, steps...)
	f.mu.Unlock()
}

// Calls returns a defensive snapshot of all recorded calls.
func (f *FauxProvider) Calls() []FauxCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FauxCall, len(f.calls))
	for i, c := range f.calls {
		c.System = append([]string(nil), c.System...)
		c.Messages = CloneMessages(c.Messages)
		c.Tools = append([]ToolSpec(nil), c.Tools...)
		out[i] = c
	}
	return out
}

// Remaining reports how many unconsumed scripted steps remain.
func (f *FauxProvider) Remaining() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cursor >= len(f.steps) {
		return 0
	}
	return len(f.steps) - f.cursor
}

// Reset clears recorded calls and rewinds the script cursor to zero.
func (f *FauxProvider) Reset() {
	f.mu.Lock()
	f.cursor = 0
	f.calls = nil
	f.mu.Unlock()
}

// RouteBudgets implements RouteBudgeter.
func (f *FauxProvider) RouteBudgets() []RouteBudget {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.budgets) == 0 {
		return nil
	}
	return append([]RouteBudget(nil), f.budgets...)
}

func (f *FauxProvider) next(call FauxCall) (FauxStep, func(FauxCall), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call.Index = len(f.calls)
	call.At = time.Now().UTC()
	f.calls = append(f.calls, call)
	cb := f.onCall
	if f.cursor < len(f.steps) {
		st := f.steps[f.cursor]
		f.cursor++
		return st, cb, nil
	}
	if f.repeatLast && len(f.steps) > 0 {
		return f.steps[len(f.steps)-1], cb, nil
	}
	if f.defaultStep != nil {
		return *f.defaultStep, cb, nil
	}
	return FauxStep{}, cb, errors.New("faux provider: script exhausted")
}

func fauxSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}

func (f *FauxProvider) executeTurn(ctx context.Context, call FauxCall, emit func(StreamDelta)) (*Turn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	step, cb, err := f.next(call)
	if cb != nil {
		cb(call)
	}
	if err != nil {
		return nil, err
	}
	if step.Handle != nil {
		dyn, herr := step.Handle(ctx, call)
		if herr != nil {
			return nil, herr
		}
		if dyn != nil {
			step = *dyn
		}
	}
	if err := fauxSleep(ctx, step.FirstByteDelay); err != nil {
		return nil, err
	}
	if step.Timeout {
		return nil, context.DeadlineExceeded
	}
	if step.Error != nil {
		return nil, step.Error
	}

	deltas := step.Deltas
	if len(deltas) == 0 && step.Text != "" {
		deltas = []string{step.Text}
	}
	var content strings.Builder
	for i, d := range deltas {
		if i > 0 {
			if err := fauxSleep(ctx, step.DeltaDelay); err != nil {
				return nil, err
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, context.Cause(ctx)
		}
		content.WriteString(d)
		if emit != nil && d != "" {
			emit(StreamDelta{Content: d})
		}
		if step.DropAfterDeltas > 0 && i+1 >= step.DropAfterDeltas {
			dropErr := step.DropErr
			if dropErr == nil {
				dropErr = io.ErrUnexpectedEOF
			}
			return &Turn{
				Model:            step.Model,
				Content:          content.String(),
				Incomplete:       true,
				IncompleteReason: "stream_error",
				Usage:            fauxUsageMap(step.Usage),
			}, dropErr
		}
	}
	if step.Hang {
		<-ctx.Done()
		return &Turn{
			Model:            step.Model,
			Content:          content.String(),
			Incomplete:       true,
			IncompleteReason: "canceled",
			Usage:            fauxUsageMap(step.Usage),
		}, context.Cause(ctx)
	}
	if step.DropErr != nil && step.DropAfterDeltas == 0 {
		return &Turn{
			Model:            step.Model,
			Content:          content.String(),
			Incomplete:       true,
			IncompleteReason: "stream_error",
			Usage:            fauxUsageMap(step.Usage),
		}, step.DropErr
	}
	for _, tc := range step.ToolCalls {
		if emit != nil && tc.Arguments != "" {
			emit(StreamDelta{ToolName: tc.Name, ToolArgsDelta: tc.Arguments})
		}
	}
	finish := step.FinishReason
	if finish == "" && !step.Incomplete {
		if len(step.ToolCalls) > 0 {
			finish = "tool_calls"
		} else {
			finish = "stop"
		}
	}
	turn := &Turn{
		Model:            step.Model,
		Content:          content.String(),
		ToolCalls:        append([]ToolCall(nil), step.ToolCalls...),
		FinishReason:     finish,
		Incomplete:       step.Incomplete,
		IncompleteReason: step.IncompleteText,
		Usage:            fauxUsageMap(step.Usage),
	}
	if step.Thinking != "" {
		turn.State = &DocumentState{
			Legacy: true,
			Records: []Part{
				{Type: BlockThinking, Thinking: step.Thinking, Signature: step.Signature},
			},
		}
		if turn.Content != "" {
			turn.State.Records = append(turn.State.Records, TextBlock(turn.Content))
		}
		for _, tc := range turn.ToolCalls {
			turn.State.Records = append(turn.State.Records, Part{Type: BlockToolUse, ID: tc.ID, Name: tc.Name, Input: []byte(tc.Arguments)})
		}
	}
	return turn, nil
}

func fauxUsageMap(u TokenUsage) map[string]any {
	if u == (TokenUsage{}) {
		return nil
	}
	return map[string]any{
		"input_tokens":                u.Input,
		"output_tokens":               u.Output,
		"cache_read_input_tokens":     u.CacheRead,
		"cache_creation_input_tokens": u.CacheWrite,
	}
}

// Complete implements low-level Provider (note: distinct method name below for RequestProvider adapter).
func (f *FauxProvider) Complete(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (*Turn, error) {
	return f.executeTurn(ctx, FauxCall{
		Stream:   false,
		Messages: CloneMessages(messages),
		Tools:    append([]ToolSpec(nil), tools...),
	}, nil)
}

// CompleteStream implements StreamingProvider.
func (f *FauxProvider) CompleteStream(ctx context.Context, messages []ChatMessage, tools []ToolSpec, emit func(StreamDelta)) (*Turn, error) {
	return f.executeTurn(ctx, FauxCall{
		Stream:   true,
		Messages: CloneMessages(messages),
		Tools:    append([]ToolSpec(nil), tools...),
	}, emit)
}

// RequestProvider returns a RequestProvider (+ RouteBudgeter) view backed by the
// same script and recorded call slice, suitable for session.Options.Provider.
func (f *FauxProvider) RequestProvider() RequestProvider {
	return fauxRequestProvider{f: f}
}

type fauxRequestProvider struct{ f *FauxProvider }

func (p fauxRequestProvider) RouteBudgets() []RouteBudget { return p.f.RouteBudgets() }

func (p fauxRequestProvider) Complete(ctx context.Context, req CompletionRequest) (ChatMessage, string, TokenUsage, error) {
	rc := req
	turn, err := p.f.executeTurn(ctx, FauxCall{
		Stream:   false,
		System:   append([]string(nil), req.System...),
		Messages: CloneMessages(req.Messages),
		Tools:    append([]ToolSpec(nil), req.Tools...),
		Request:  &rc,
	}, nil)
	if err != nil {
		if turn != nil {
			return AssistantMessage(turn), stopReason(turn), NormalizeUsage(turn.Usage), err
		}
		return ChatMessage{}, "", TokenUsage{}, err
	}
	return AssistantMessage(turn), stopReason(turn), NormalizeUsage(turn.Usage), nil
}

func (p fauxRequestProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		if ctx == nil {
			ctx = context.Background()
		}
		sctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stopped := false
		send := func(ev StreamEvent) bool {
			if stopped {
				return false
			}
			if !yield(ev, nil) {
				stopped = true
				cancel()
				return false
			}
			return true
		}
		rc := req
		var emittedText strings.Builder
		emittedThinking := false
		turn, err := p.f.executeTurn(sctx, FauxCall{
			Stream:   true,
			System:   append([]string(nil), req.System...),
			Messages: CloneMessages(req.Messages),
			Tools:    append([]ToolSpec(nil), req.Tools...),
			Request:  &rc,
		}, func(d StreamDelta) {
			if d.Content != "" {
				emittedText.WriteString(d.Content)
				send(StreamEvent{Type: SETextDelta, Text: d.Content})
			}
			if d.Thinking != "" {
				emittedThinking = true
				send(StreamEvent{Type: SEThinkingDelta, Text: d.Thinking})
			}
			if d.ToolArgsDelta != "" {
				send(StreamEvent{Type: SEToolArgsStreamDelta, ToolName: d.ToolName, Text: d.ToolArgsDelta})
			}
		})
		if stopped {
			return
		}
		if err != nil {
			if turn != nil && len(turn.Usage) > 0 {
				if !send(StreamEvent{Type: SEMessageDelta, Usage: NormalizeUsage(turn.Usage)}) {
					return
				}
			}
			yield(StreamEvent{}, err)
			return
		}
		if turn == nil {
			yield(StreamEvent{}, errors.New("faux provider returned nil turn"))
			return
		}
		if emittedText.Len() == 0 && turn.Content != "" {
			if !send(StreamEvent{Type: SETextDelta, Text: turn.Content}) {
				return
			}
		}
		if turn.State != nil {
			for _, part := range turn.State.Records {
				if part.Type == BlockThinking {
					if !emittedThinking && part.Thinking != "" {
						if !send(StreamEvent{Type: SEThinkingDelta, Text: part.Thinking}) {
							return
						}
					}
					if part.Signature != "" {
						if !send(StreamEvent{Type: SEThinkingSignature, Text: part.Signature}) {
							return
						}
					}
				}
			}
		}
		for _, tc := range turn.ToolCalls {
			if !send(StreamEvent{Type: SEToolUseStart, ToolID: tc.ID, ToolName: tc.Name}) {
				return
			}
			if !send(StreamEvent{Type: SEToolInputJSON, Text: tc.Arguments}) {
				return
			}
		}
		if !send(StreamEvent{Type: SEMessageDelta, StopReason: stopReason(turn), Usage: NormalizeUsage(turn.Usage)}) {
			return
		}
		send(StreamEvent{Type: SEMessageStop, Protocol: turn.Protocol, Turn: turn})
	}
}
