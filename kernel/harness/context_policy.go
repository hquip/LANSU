package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/modelcatalog"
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

// effectiveContextWindow follows the model that served the latest turn: a
// routing failover may answer from a model whose window differs from the
// configured primary.
func (r *Runner) effectiveContextWindow() int {
	if r.routedWindowTokens > 0 {
		return r.routedWindowTokens
	}
	return r.ContextWindowTokens
}

// noteRoutedModel recalculates the budget when the serving model changes. The
// previous usage calibration belongs to another tokenizer and is dropped; a
// fallback model's window and output limit come from the model catalog.
func (r *Runner) noteRoutedModel(model string) {
	model = strings.TrimSpace(model)
	if model == "" || model == r.routedModel {
		return
	}
	switched := r.routedModel != ""
	r.routedModel = model
	r.routedWindowTokens, r.routedMaxOutput = 0, 0
	if primary := strings.TrimSpace(r.Cfg.Model); primary != "" && !sameModel(primary, model) {
		if info, ok := modelcatalog.Resolve(model); ok {
			r.routedWindowTokens = info.ContextWindow
			r.routedMaxOutput = info.MaxOutputTokens
		}
	}
	if switched {
		r.lastInputTokens, r.lastEstimatedTokens = 0, 0
	}
}

func sameModel(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	x, okA := modelcatalog.Resolve(a)
	y, okB := modelcatalog.Resolve(b)
	return okA && okB && x.ID == y.ID
}

func (r *Runner) tokenThreshold() int {
	window := r.effectiveContextWindow()
	if window <= 0 {
		return 0
	}
	output := r.Cfg.MaxTokens
	if output <= 0 {
		output = 4096
	}
	if r.routedMaxOutput > 0 && r.routedMaxOutput < output {
		output = r.routedMaxOutput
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
func (r *Runner) estimatedRequestTokens(messages []llm.ChatMessage, specs []llm.ToolSpec) int {
	estimate := llm.EstimateMessagesTokens(messages) + schemaTokens(specs)
	if r.lastInputTokens > 0 && r.lastEstimatedTokens > 0 {
		scaled := int(int64(estimate) * int64(r.lastInputTokens) / int64(r.lastEstimatedTokens))
		if scaled > estimate {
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
