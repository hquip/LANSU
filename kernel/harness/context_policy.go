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
		attemptCtx := ctx
		cancelAttempt := func() {}
		if r.BeforeModel != nil {
			var prepErr error
			attemptCtx, cancelAttempt, prepErr = r.BeforeModel(ctx)
			if prepErr != nil {
				return nil, prepErr
			}
			defer cancelAttempt()
		}
		admitted, release, e := dispatch.Model(attemptCtx)
		if e != nil {
			if cause := context.Cause(attemptCtx); cause != nil {
				return nil, cause
			}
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

type routeLimit struct {
	model     string
	threshold int
}

// routeLimits lists the budget of every route that can serve the request: the
// router starts each request at the primary and fails over with the same
// messages, so the request must fit each route's own window and max_tokens.
func (r *Runner) routeLimits() []routeLimit {
	limits := []routeLimit{{model: r.Cfg.Model, threshold: routeThreshold(r.ContextWindowTokens, r.Cfg.MaxTokens)}}
	routes, ok := r.Provider.(llm.RouteBudgeter)
	if !ok {
		return limits
	}
	for _, route := range routes.RouteBudgets() {
		window, output := route.ContextWindowTokens, route.MaxTokens
		if window <= 0 {
			window = r.ContextWindowTokens
		}
		if output <= 0 {
			output = r.Cfg.MaxTokens
		}
		limits = append(limits, routeLimit{model: route.Model, threshold: routeThreshold(window, output)})
	}
	return limits
}

func (r *Runner) tokenThreshold() int {
	threshold := 0
	for _, l := range r.routeLimits() {
		if l.threshold > 0 && (threshold == 0 || l.threshold < threshold) {
			threshold = l.threshold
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

func calibrationModel(model string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	return model[strings.LastIndex(model, "/")+1:]
}

// sameCalibrationModel matches a served model ID to a route's through the
// catalog, so a dated snapshot maps to its own model and not a sibling version.
func sameCalibrationModel(a, b string) bool {
	if x, ok := modelcatalog.Resolve(a); ok {
		if y, ok := modelcatalog.Resolve(b); ok {
			return x.ID == y.ID
		}
	}
	return calibrationModel(a) != "" && calibrationModel(a) == calibrationModel(b)
}

// scaledTokens applies the model's own calibration; a model that has not served
// a request yet takes the most conservative ratio seen.
func (r *Runner) scaledTokens(model string, base int) int {
	scale := func(c tokenCalibration) int { return max(base, int(int64(base)*int64(c.input)/int64(c.estimated))) }
	if c, ok := r.calibration[strings.TrimSpace(model)]; ok {
		return scale(c)
	}
	worst := base
	for key, c := range r.calibration {
		if sameCalibrationModel(key, model) {
			return scale(c)
		}
		worst = max(worst, scale(c))
	}
	return worst
}

// requestBudget returns the estimate and threshold of the route the request
// fits worst, each route measured with its own calibration.
func (r *Runner) requestBudget(messages []llm.ChatMessage, specs []llm.ToolSpec) (int, int) {
	return r.requestBudgetWith(messages, schemaTokens(specs), r.routeLimits())
}

func (r *Runner) requestBudgetWith(messages []llm.ChatMessage, schemaTok int, limits []routeLimit) (int, int) {
	base := r.FixedPromptTokens + llm.EstimateMessagesTokens(messages) + schemaTok
	estimate, threshold := base, 0
	for _, l := range limits {
		if l.threshold <= 0 {
			continue
		}
		e := r.scaledTokens(l.model, base)
		if threshold == 0 || int64(e)*int64(threshold) > int64(estimate)*int64(l.threshold) {
			estimate, threshold = e, l.threshold
		}
	}
	return estimate, threshold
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
func (r *Runner) shrinkForTokens(ctx context.Context, messages []llm.ChatMessage, specs []llm.ToolSpec) ([]llm.ChatMessage, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return messages, false, context.Cause(ctx)
	}
	limits := r.routeLimits()
	schemaTok := schemaTokens(specs)
	request := r.withStandingInstructions(messages)
	estimate, threshold := r.requestBudgetWith(request, schemaTok, limits)
	if threshold == 0 || estimate <= threshold {
		return messages, false, nil
	}
	// Bytes per token varies across the transcript and a summary can cost more
	// tokens than the rounds it replaces, so fit is not monotonic in the byte
	// target: scan targets downward and keep the largest one that fits.
	for target := messageChars(messages) * 3 / 4; target >= 256; target = target * 7 / 8 {
		if err := ctx.Err(); err != nil {
			return messages, false, context.Cause(ctx)
		}
		out, _ := CompactMessagesWithSummarizer(ctx, messages, target, true, nil)
		if err := ctx.Err(); err != nil {
			return messages, false, context.Cause(ctx)
		}
		e, t := r.requestBudgetWith(r.withStandingInstructions(out), schemaTok, limits)
		if e <= t {
			return out, true, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return messages, false, context.Cause(ctx)
	}
	out, changed := CompactMessagesWithSummarizer(ctx, messages, 256, true, nil)
	if err := ctx.Err(); err != nil {
		return messages, false, context.Cause(ctx)
	}
	return out, changed, nil
}
