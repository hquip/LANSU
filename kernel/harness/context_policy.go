package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/modelcatalog"
)

// SchemaTokens estimates the prompt token footprint of serialized tool schemas.
func SchemaTokens(specs []llm.ToolSpec) int {
	return schemaTokens(specs)
}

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

// ErrContextBudgetExceeded is returned when pinned system prompts, standing
// instructions, conversation history, and tool schemas exceed the active
// route's context token budget even after compaction. It is deterministic for
// the same request and must not be retried blindly.
var ErrContextBudgetExceeded = errors.New("pinned task, skills or tool schemas exceed the model context token budget")

// ContextBudgetBreakdown captures the exact per-component token budget snapshot
// for the worst-fitting active route so callers and operators can diagnose
// over-budget rejections without guessing.
type ContextBudgetBreakdown struct {
	Model              string `json:"model,omitempty"`
	WindowTokens       int    `json:"window_tokens"`
	OutputReserve      int    `json:"output_reserve"`
	SafetyBuffer       int    `json:"safety_buffer"`
	ThresholdTokens    int    `json:"threshold_tokens"`
	SystemTokens       int    `json:"system_tokens"`
	MessageTokens      int    `json:"message_tokens"`
	ToolSchemaTokens   int    `json:"tool_schema_tokens"`
	HostReminderTokens int    `json:"host_reminder_tokens,omitempty"`
	EstimatedTotal     int    `json:"estimated_total"`
}

// ContextBudgetError carries a structured ContextBudgetBreakdown with an
// actionable remediation hint.
type ContextBudgetError struct {
	Breakdown ContextBudgetBreakdown
}

func (e *ContextBudgetError) Error() string {
	b := e.Breakdown
	return fmt.Sprintf(
		"%s (model=%s window=%d output_reserve=%d buffer=%d threshold=%d; estimated=%d = system:%d + messages:%d + tools:%d + reminders:%d; 建议切换更大窗口模型、调低 max_tokens 输出预留或收敛允许工具面)",
		ErrContextBudgetExceeded.Error(),
		b.Model, b.WindowTokens, b.OutputReserve, b.SafetyBuffer, b.ThresholdTokens,
		b.EstimatedTotal, b.SystemTokens, b.MessageTokens, b.ToolSchemaTokens, b.HostReminderTokens,
	)
}

func (e *ContextBudgetError) Unwrap() error { return ErrContextBudgetExceeded }

// IsContextBudgetError reports whether err is a deterministic context budget rejection.
func IsContextBudgetError(err error) bool {
	return errors.Is(err, ErrContextBudgetExceeded)
}

func routeThresholdDetails(window, output int) (outputReserve, buffer, threshold int) {
	if window <= 0 {
		return 0, 0, 0
	}
	if output <= 0 {
		output = 4096
	}
	outputReserve = output
	buffer = window / 20
	if buffer > 8192 {
		buffer = 8192
	}
	threshold = window - outputReserve - buffer
	if threshold < window/4 {
		threshold = window / 4
	}
	return outputReserve, buffer, threshold
}

// routeThreshold is the request budget for one route: its context window
// minus its output reservation and a safety buffer.
func routeThreshold(window, output int) int {
	_, _, threshold := routeThresholdDetails(window, output)
	return threshold
}

type routeLimit struct {
	model         string
	window        int
	outputReserve int
	buffer        int
	threshold     int
}

func makeRouteLimit(model string, window, output int) routeLimit {
	outRes, buf, thr := routeThresholdDetails(window, output)
	return routeLimit{
		model:         strings.TrimSpace(model),
		window:        window,
		outputReserve: outRes,
		buffer:        buf,
		threshold:     thr,
	}
}

// staticRouteBudgets lets already-resolved route budgets stand in for the
// provider they came from, so budgeting does not query the router twice.
type staticRouteBudgets []llm.RouteBudget

func (b staticRouteBudgets) RouteBudgets() []llm.RouteBudget { return b }

// turnRouteBudgets resolves the budgets of the route a per-turn model switch
// selects: its request provider, its provider, then its target config.
func turnRouteBudgets(ctx context.Context, sel TurnModelDecision) staticRouteBudgets {
	if sel.RequestProvider != nil {
		if b := llm.ResolveRouteBudgets(ctx, sel.RequestProvider); len(b) > 0 {
			return b
		}
	}
	if sel.Provider != nil {
		if b := llm.ResolveRouteBudgets(ctx, sel.Provider); len(b) > 0 {
			return b
		}
	}
	if tc := sel.TargetConfig; tc != nil && tc.ContextWindowTokens > 0 {
		model := strings.TrimSpace(sel.Model)
		if model == "" {
			model = strings.TrimSpace(tc.Model)
		}
		return staticRouteBudgets{{Model: model, ContextWindowTokens: tc.ContextWindowTokens, MaxTokens: tc.MaxTokens}}
	}
	return nil
}

// routeLimits lists the budget of every route that can serve the request: the
// router starts each request at the primary and fails over with the same
// messages, so the request must fit each route's own window and max_tokens.
func (r *Runner) routeLimits(ctx context.Context) []routeLimit {
	if ctx == nil {
		ctx = context.Background()
	}
	return r.routeLimitsContext(ctx, "", nil)
}

func (r *Runner) routeLimitsContext(ctx context.Context, overrideModel string, overrideProvider any) []routeLimit {
	overrideModel = strings.TrimSpace(overrideModel)
	if overrideProvider != nil {
		if budgets := llm.ResolveRouteBudgets(ctx, overrideProvider); len(budgets) > 0 {
			limits := make([]routeLimit, 0, len(budgets))
			for _, route := range budgets {
				window, output := route.ContextWindowTokens, route.MaxTokens
				if window <= 0 {
					window = r.ContextWindowTokens
				}
				if output <= 0 {
					output = r.Cfg.MaxTokens
				}
				limits = append(limits, makeRouteLimit(route.Model, window, output))
			}
			return limits
		}
	}
	if overrideModel != "" {
		if info, ok := modelcatalog.Resolve(overrideModel); ok && info.ContextWindow > 0 {
			output := r.Cfg.MaxTokens
			if output <= 0 && info.MaxOutputTokens > 0 && info.MaxOutputTokens < 4096 {
				output = info.MaxOutputTokens
			}
			return []routeLimit{makeRouteLimit(overrideModel, info.ContextWindow, output)}
		}
	}
	limits := []routeLimit{makeRouteLimit(r.Cfg.Model, r.ContextWindowTokens, r.Cfg.MaxTokens)}
	for _, route := range llm.ResolveRouteBudgets(ctx, r.Provider) {
		window, output := route.ContextWindowTokens, route.MaxTokens
		if window <= 0 {
			window = r.ContextWindowTokens
		}
		if output <= 0 {
			output = r.Cfg.MaxTokens
		}
		limits = append(limits, makeRouteLimit(route.Model, window, output))
	}
	return limits
}

// ComputeContextBudget evaluates messages + system + tool schemas + host
// reminders against window/output reservation for one explicit route.
func ComputeContextBudget(model string, window, output, systemTok, msgTok, toolTok, reminderTok int) ContextBudgetBreakdown {
	outRes, buf, thr := routeThresholdDetails(window, output)
	return ContextBudgetBreakdown{
		Model:              strings.TrimSpace(model),
		WindowTokens:       window,
		OutputReserve:      outRes,
		SafetyBuffer:       buf,
		ThresholdTokens:    thr,
		SystemTokens:       systemTok,
		MessageTokens:      msgTok,
		ToolSchemaTokens:   toolTok,
		HostReminderTokens: reminderTok,
		EstimatedTotal:     systemTok + msgTok + toolTok + reminderTok,
	}
}

func (r *Runner) tokenThreshold(ctx context.Context) int {
	threshold := 0
	for _, l := range r.routeLimits(ctx) {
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
	bd := r.requestBudgetBreakdown(context.Background(), messages, specs, "", nil)
	return bd.EstimatedTotal, bd.ThresholdTokens
}

func (r *Runner) requestBudgetWith(messages []llm.ChatMessage, schemaTok int, limits []routeLimit) (int, int) {
	bd := r.requestBudgetBreakdownWith(messages, schemaTok, limits)
	return bd.EstimatedTotal, bd.ThresholdTokens
}

func (r *Runner) requestBudgetBreakdown(ctx context.Context, messages []llm.ChatMessage, specs []llm.ToolSpec, overrideModel string, overrideProvider any) ContextBudgetBreakdown {
	return r.requestBudgetBreakdownWith(messages, schemaTokens(specs), r.routeLimitsContext(ctx, overrideModel, overrideProvider))
}

func (r *Runner) requestBudgetBreakdownWith(messages []llm.ChatMessage, schemaTok int, limits []routeLimit) ContextBudgetBreakdown {
	msgTok := llm.EstimateMessagesTokens(messages)
	base := r.FixedPromptTokens + msgTok + schemaTok
	worst := ContextBudgetBreakdown{
		Model:            r.Cfg.Model,
		SystemTokens:     r.FixedPromptTokens,
		MessageTokens:    msgTok,
		ToolSchemaTokens: schemaTok,
		EstimatedTotal:   base,
	}
	for _, l := range limits {
		if l.threshold <= 0 {
			continue
		}
		e := r.scaledTokens(l.model, base)
		if worst.ThresholdTokens == 0 || int64(e)*int64(worst.ThresholdTokens) > int64(worst.EstimatedTotal)*int64(l.threshold) {
			worst = ContextBudgetBreakdown{
				Model:            l.model,
				WindowTokens:     l.window,
				OutputReserve:    l.outputReserve,
				SafetyBuffer:     l.buffer,
				ThresholdTokens:  l.threshold,
				SystemTokens:     r.FixedPromptTokens,
				MessageTokens:    msgTok,
				ToolSchemaTokens: schemaTok,
				EstimatedTotal:   e,
			}
		}
	}
	return worst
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
	limits := r.routeLimits(ctx)
	schemaTok := schemaTokens(specs)
	request := r.withStandingInstructions(messages)
	estimate, threshold := r.requestBudgetWith(request, schemaTok, limits)
	if threshold == 0 || estimate <= threshold {
		return messages, false, nil
	}
	// Bytes per token varies across the transcript and a summary can cost more
	// tokens than the rounds it replaces, so fit is not monotonic in the byte
	// target: scan targets downward aiming for a 75% headroom watermark so the
	// next turn does not immediately re-trigger compaction and bust KV cache,
	// while never truncating the opening task message if it already fits.
	var bestFit []llm.ChatMessage
	origTask := ""
	if len(messages) > 0 {
		origTask = messages[0].Content
	}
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
			taskIntact := origTask == "" || (len(out) > 0 && out[0].Content == origTask)
			if bestFit == nil {
				bestFit = out
				if !taskIntact {
					return bestFit, true, nil
				}
			} else if !taskIntact {
				// Further shrinking would truncate the opening task prompt; return
				// the intact candidate that already fits under threshold.
				return bestFit, true, nil
			}
			headroom := t * 3 / 4
			if len(out) <= 2 || headroom < 256 || e <= headroom {
				return out, true, nil
			}
		}
	}
	if bestFit != nil {
		return bestFit, true, nil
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

func (r *Runner) assembleModelRequestBase(base []llm.ChatMessage, requestBudget int, ttsrInjections []llm.ChatMessage) []llm.ChatMessage {
	requestMessages := r.withContextSnapshot(base, requestBudget-len(r.instructions.render()))
	requestMessages = r.withStandingInstructions(requestMessages)
	if len(ttsrInjections) > 0 {
		requestMessages = append(requestMessages, ttsrInjections...)
	}
	if strings.TrimSpace(r.pendingStateReminder) != "" {
		requestMessages = append(requestMessages, llm.ChatMessage{Role: "user", Content: r.pendingStateReminder})
	}
	return requestMessages
}

func (r *Runner) assembleModelRequest(ctx context.Context, stepNo int, base []llm.ChatMessage, requestBudget int, ttsrInjections []llm.ChatMessage) []llm.ChatMessage {
	requestMessages := r.assembleModelRequestBase(base, requestBudget, ttsrInjections)
	r.shared.hooks.Lock()
	requestMessages = r.Hooks.RunRewriteModelMessages(ctx, stepNo, requestMessages)
	r.shared.hooks.Unlock()
	return requestMessages
}

// shrinkForRouteBudget compacts working messages to fit a specific target
// route's budget breakdown (e.g. after SelectTurnModel switches to a smaller
// fast model or after ContextSnapshot/TTSR/rewrite overhead is attached).
func (r *Runner) shrinkForRouteBudget(ctx context.Context, messages []llm.ChatMessage, specs []llm.ToolSpec, budgetModel string, budgetSource any, requestBudget int, ttsrInjections []llm.ChatMessage, stepNo int) ([]llm.ChatMessage, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return messages, false, context.Cause(ctx)
	}
	for target := messageChars(messages) * 3 / 4; target >= 256; target = target * 7 / 8 {
		if err := ctx.Err(); err != nil {
			return messages, false, context.Cause(ctx)
		}
		out, _ := CompactMessagesWithSummarizer(ctx, messages, target, true, nil)
		if err := ctx.Err(); err != nil {
			return messages, false, context.Cause(ctx)
		}
		// Estimate against the side-effect-free base request inside the search
		// loop so RewriteModelMessages hooks are not re-invoked dozens of times.
		baseAssembled := r.assembleModelRequestBase(out, requestBudget, ttsrInjections)
		bd := r.requestBudgetBreakdown(ctx, baseAssembled, specs, budgetModel, budgetSource)
		if bd.ThresholdTokens == 0 || bd.EstimatedTotal <= bd.ThresholdTokens {
			// Verify once with RewriteModelMessages applied before returning.
			assembled := r.assembleModelRequest(ctx, stepNo, out, requestBudget, ttsrInjections)
			finalBD := r.requestBudgetBreakdown(ctx, assembled, specs, budgetModel, budgetSource)
			if finalBD.ThresholdTokens == 0 || finalBD.EstimatedTotal <= finalBD.ThresholdTokens {
				return out, true, nil
			}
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
