package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"xbai/dispatch"
	"xbai/llm"
)

func schemaTokens(specs []llm.ToolSpec) int {
	b, _ := json.Marshal(specs)
	return llm.EstimateTokens(string(b))
}

// EnableModelSummary accounts for auxiliary requests in the same budget, hooks,
// usage ledger and model trace as ordinary task requests.
func (r *Runner) EnableModelSummary(provider llm.Provider) {
	if provider == nil {
		r.Summarizer = nil
		return
	}
	r.Summarizer = NewLLMSummarizer(llm.ProviderFunc(func(ctx context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
		if err := r.Budget.reserve(); err != nil {
			return nil, err
		}
		if r.shared == nil {
			ctx, r.shared = executionContext(ctx)
		}
		r.shared.hooks.Lock()
		r.Hooks.RunBeforeModel(ctx, r.stepsRun)
		r.shared.hooks.Unlock()
		r.modelCalls++
		dispatch.NoteModel(ctx)
		ctx = llm.WithRetryAdmission(ctx, func() error {
			if e := r.Budget.reserve(); e != nil {
				return e
			}
			r.modelCalls++
			dispatch.NoteModel(ctx)
			return nil
		})
		admitted, release, e := dispatch.Model(ctx)
		if e != nil {
			return nil, e
		}
		var turn *llm.Turn
		var err error
		func() {
			defer release()
			defer func() {
				if v := recover(); v != nil {
					err = fmt.Errorf("summary provider panic isolated: %v", v)
				}
			}()
			turn, err = provider.Complete(admitted, messages, tools)
		}()
		r.shared.hooks.Lock()
		r.Hooks.RunAfterModel(ctx, r.stepsRun, turn, err)
		r.shared.hooks.Unlock()
		trace := LLMTrace{Purpose: "summary", StepNo: r.stepsRun, Attempt: 1, Messages: cloneChatMessages(messages), MessageCount: len(messages), Tools: cloneToolSpecs(tools), ToolCount: len(tools), Model: r.Cfg.Model}
		if turn != nil {
			usage := llm.NormalizeUsage(turn.Usage)
			r.Budget.record(usage)
			dispatch.Usage(ctx, usage)
			r.totalUsage = r.totalUsage.Add(usage)
			trace.Usage = turn.Usage
			trace.Content = turn.Content
			trace.FinishReason = turn.FinishReason
		}
		if err != nil {
			trace.Error = err.Error()
		}
		r.trace(trace)
		return turn, err
	}))
}

// routeThreshold is the request budget for one route: its context window
// minus its output reservation and a safety buffer.
func routeThreshold(window, output int) int {
	if window <= 0 {
		return 0
	}
	if output <= 0 {
		output = 4096
	}
	buffer := window / 20
	if buffer > 8192 {
		buffer = 8192
	}
	threshold := window - output - buffer
	if threshold < window/4 {
		threshold = window / 4
	}
	return threshold
}

// tokenThreshold must hold for every route that can serve the request: the
// router starts each request at the primary and fails over with the same
// messages, so the tightest route's own window and max_tokens bound it.
func (r *Runner) tokenThreshold() int {
	threshold := routeThreshold(r.ContextWindowTokens, r.Cfg.MaxTokens)
	routes, ok := r.Provider.(llm.RouteBudgeter)
	if !ok {
		return threshold
	}
	for _, route := range routes.RouteBudgets() {
		window, output := route.ContextWindowTokens, route.MaxTokens
		if window <= 0 {
			window = r.ContextWindowTokens
		}
		if output <= 0 {
			output = r.Cfg.MaxTokens
		}
		if t := routeThreshold(window, output); t > 0 && (threshold == 0 || t < threshold) {
			threshold = t
		}
	}
	return threshold
}

type tokenCalibration struct{ input, estimated int }

// recordCalibration keeps the provider/local token ratio per serving model, so
// a fallback's tokenizer never replaces the primary's.
func (r *Runner) recordCalibration(model string, input, estimated int) {
	if input <= 0 || estimated <= 0 {
		return
	}
	if r.calibration == nil {
		r.calibration = map[string]tokenCalibration{}
	}
	r.calibration[strings.TrimSpace(model)] = tokenCalibration{input: input, estimated: estimated}
}

func (r *Runner) estimatedRequestTokens(messages []llm.ChatMessage, specs []llm.ToolSpec) int {
	base := llm.EstimateMessagesTokens(messages) + schemaTokens(specs)
	estimate := base
	for _, c := range r.calibration {
		if scaled := int(int64(base) * int64(c.input) / int64(c.estimated)); scaled > estimate {
			estimate = scaled
		}
	}
	return estimate
}
func (r *Runner) summaryPolicy() Summarizer {
	if r.Summarizer == nil || r.summaryFailures >= 3 {
		return nil
	}
	return func(ctx context.Context, previous string, dropped []llm.ChatMessage) (string, error) {
		out, err := r.Summarizer(ctx, previous, dropped)
		if err != nil || strings.TrimSpace(out) == "" {
			r.summaryFailures++
			if r.summaryFailures == 3 {
				r.emit(Step{Kind: StepUsage, StepNo: r.stepsRun, Text: "summary circuit opened after three failures; deterministic compaction remains active"})
			}
		} else {
			r.summaryFailures = 0
		}
		return out, err
	}
}

// shrinkForTokens includes tool schemas, standing procedures and images. Usage
// from the preceding request calibrates the local tokenizer conservatively.
func (r *Runner) shrinkForTokens(messages []llm.ChatMessage, specs []llm.ToolSpec) ([]llm.ChatMessage, bool) {
	threshold := r.tokenThreshold()
	if threshold == 0 {
		return messages, false
	}
	request := r.withStandingInstructions(messages)
	estimate := r.estimatedRequestTokens(request, specs)
	if estimate <= threshold {
		return messages, false
	}
	available := threshold - schemaTokens(specs) - llm.EstimateTokens(r.instructions.render())
	if available < 256 {
		available = 256
	}
	messageTokens := llm.EstimateMessagesTokens(messages)
	if messageTokens <= 0 {
		return messages, false
	}
	target := int(int64(messageChars(messages)) * int64(available) / int64(messageTokens))
	if target >= messageChars(messages) {
		target = messageChars(messages) * 3 / 4
	}
	if target < 256 {
		target = 256
	}
	return CompactMessagesWithSummarizer(context.Background(), messages, target, true, nil)
}
