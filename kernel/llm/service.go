package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"xbai/config"
)

type Format string

const (
	FormatAnthropic          Format = "anthropic"
	FormatOpenAI             Format = "openai"
	FormatOpenAIResponses    Format = "openai-responses"
	FormatGemini             Format = "gemini"
	MaxTokensFieldCompletion        = "max_completion_tokens"
)

type backgroundWarmupKey struct{}

// WithBackgroundWarmup marks an auxiliary cache-keepalive model call so
// observers (such as sidequestion checkpoint capture) do not treat the 1-token
// ping as a real parent conversation turn.
func WithBackgroundWarmup(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, backgroundWarmupKey{}, true)
}

// IsBackgroundWarmup reports whether ctx belongs to a background cache-warmup ping.
func IsBackgroundWarmup(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(backgroundWarmupKey{}).(bool)
	return v
}

// CompletionRequest is a per-call configuration over the canonical xbai messages.
type CompletionRequest struct {
	System          []string
	DynamicBoundary int
	Messages        []ChatMessage
	Tools           []ToolSpec
	MaxTokens       int
	Temperature     *float64
	Stop            []string
	Model           string
	Thinking        string
	ReasoningEffort string
}

// RequestProvider adds per-request generation settings to the low-level Provider.
// It never supplies a separate wire protocol implementation.
type RequestProvider interface {
	Complete(context.Context, CompletionRequest) (ChatMessage, string, TokenUsage, error)
	Stream(context.Context, CompletionRequest) iter.Seq2[StreamEvent, error]
}
type ServiceConfig struct {
	Format                                               Format
	BaseURL, APIKey, AuthToken, Model, APIVersion, Proxy string
	HTTPClient                                           *http.Client
	ThinkingType, ReasoningEffort, MaxTokensField        string
	ContextWindowTokens, MaxTokens                       int
	TimeoutSeconds                                       int
	MaxRetries, EmptyResponseRetries                     int
	RetryInterval, EmptyResponseInterval                 time.Duration
}
type Service struct {
	config ServiceConfig
	client *http.Client
}

// RouteBudgets exposes the configured single-route context window and output
// reservation so embedded session runners can apply token-based compaction.
func (s *Service) RouteBudgets() []RouteBudget {
	if s == nil {
		return nil
	}
	model := strings.TrimSpace(s.config.Model)
	if s.config.ContextWindowTokens <= 0 && model == "" {
		return nil
	}
	return []RouteBudget{{
		Model:               model,
		ContextWindowTokens: s.config.ContextWindowTokens,
		MaxTokens:           s.config.MaxTokens,
	}}
}

func NewService(c ServiceConfig) (RequestProvider, error) {
	switch c.Format {
	case FormatAnthropic, FormatOpenAI, FormatOpenAIResponses, FormatGemini:
	default:
		return nil, errors.New("unsupported model format")
	}
	if c.HTTPClient == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = http.ProxyFromEnvironment
		if c.Proxy != "" {
			u, err := url.Parse(c.Proxy)
			if err != nil || u.Host == "" {
				return nil, errors.New("invalid model proxy")
			}
			transport.Proxy = http.ProxyURL(u)
		}
		c.HTTPClient = &http.Client{Transport: transport}
	}
	if c.APIKey == "" && c.AuthToken == "" {
		switch c.Format {
		case FormatAnthropic:
			c.APIKey = os.Getenv("ANTHROPIC_API_KEY")
		case FormatGemini:
			c.APIKey = os.Getenv("GEMINI_API_KEY")
			if c.APIKey == "" {
				c.APIKey = os.Getenv("GOOGLE_API_KEY")
			}
		default:
			c.APIKey = os.Getenv("OPENAI_API_KEY")
		}
	}
	return &Service{config: c, client: GatedHTTPClient(c.HTTPClient)}, nil
}
func (s *Service) native(r CompletionRequest, stream bool) (Provider, []ChatMessage) {
	c := s.config
	model := c.Model
	if strings.TrimSpace(r.Model) != "" {
		model = strings.TrimSpace(r.Model)
	}
	thinking := c.ThinkingType
	if strings.TrimSpace(r.Thinking) != "" {
		thinking = strings.TrimSpace(r.Thinking)
	}
	if strings.EqualFold(strings.TrimSpace(thinking), "off") {
		thinking = "disabled"
	}
	effort := c.ReasoningEffort
	if strings.TrimSpace(r.ReasoningEffort) != "" {
		effort = strings.TrimSpace(r.ReasoningEffort)
	}
	cfg := config.LLMConfig{Enabled: true, Stream: stream, PromptCache: true, BaseURL: c.BaseURL, Model: model, APIKey: c.APIKey, AuthToken: c.AuthToken, Temperature: -1, MaxTokens: r.MaxTokens, TimeoutSeconds: c.TimeoutSeconds, ThinkingType: thinking, ReasoningEffort: effort, MaxTokensField: c.MaxTokensField, StopSequencesJSON: stopJSON(r.Stop), NoTransportRetry: true, AnthropicVersion: c.APIVersion}
	if r.Temperature != nil {
		cfg.Temperature = float32(*r.Temperature)
	}
	switch c.Format {
	case FormatAnthropic:
		cfg.Provider = "anthropic"
	case FormatGemini:
		cfg.Provider = "google"
	case FormatOpenAIResponses:
		cfg.Provider = "openai"
		cfg.WireAPI = "responses"
	default:
		cfg.Provider = "openai"
		cfg.WireAPI = "chat_completions"
	}
	p := NewProvider(cfg)
	switch actual := p.(type) {
	case *AnthropicProvider:
		actual.Client = s.client
	case *OpenAICompatibleProvider:
		actual.Client = s.client
	case *GeminiProvider:
		actual.Client = s.client
	}
	messages := make([]ChatMessage, 0, len(r.System)+len(r.Messages))
	for index, text := range r.System {
		messages = append(messages, ChatMessage{Role: "system", Content: text, CacheBoundary: r.DynamicBoundary > 0 && index == r.DynamicBoundary-1})
	}
	history := MessagesForAPI(r.Messages)
	for i := range history {
		m := &history[i]
		if c.Format == FormatAnthropic && m.Protocol == nil && m.State != nil && m.State.Legacy && m.State.Key == documentKey(*m) && m.Role == RoleAssistant {
			signed := false
			for _, part := range m.State.Records {
				signed = signed || (part.Type == BlockThinking && part.Signature != "")
			}
			if signed {
				m.Protocol = &ProtocolState{Format: "anthropic", Origin: protocolOrigin(cfg)}
				for _, part := range m.State.Records {
					raw, _ := json.Marshal(part)
					m.Protocol.Items = append(m.Protocol.Items, raw)
				}
				m.Protocol.Fingerprint = fingerprint(*m)
			}
		}
		if c.Format == FormatAnthropic && thinking == "disabled" && m.Protocol != nil && m.Protocol.Format == "anthropic" {
			// Disabling thinking starts an unsigned replay; never edit a signed
			// thinking block in place while retaining its signature.
			m.Protocol = nil
		}
	}
	messages = append(messages, history...)
	return p, messages
}
func stopReason(t *Turn) string {
	if t == nil {
		return ""
	}
	for _, reason := range []string{t.IncompleteReason, t.FinishReason} {
		if IsPolicyStop(reason) {
			return strings.ToLower(strings.TrimSpace(reason))
		}
	}
	if t.FinishReason == "length" || t.FinishReason == "max_tokens" || t.FinishReason == "max_output_tokens" {
		return "max_tokens"
	}
	if t.Incomplete {
		return ""
	}
	switch strings.ToLower(t.FinishReason) {
	case "length", "max_tokens":
		return "max_tokens"
	case "stop", "end_turn", "completed", "stop_sequence", "tool_use", "tool_calls", "":
		if len(t.ToolCalls) > 0 {
			return "tool_use"
		}
		return "end_turn"
	}
	return t.FinishReason
}
func (s *Service) turn(ctx context.Context, r CompletionRequest, emit func(StreamDelta)) (*Turn, error) {
	if ov := TurnOverrideFrom(ctx); !ov.Empty() {
		if strings.TrimSpace(r.Model) == "" && strings.TrimSpace(ov.Model) != "" {
			r.Model = strings.TrimSpace(ov.Model)
		}
		if strings.TrimSpace(r.Thinking) == "" && strings.TrimSpace(ov.ThinkingType) != "" {
			r.Thinking = strings.TrimSpace(ov.ThinkingType)
		}
		if strings.TrimSpace(r.ReasoningEffort) == "" && strings.TrimSpace(ov.ReasoningEffort) != "" {
			r.ReasoningEffort = strings.TrimSpace(ov.ReasoningEffort)
		}
	}
	effectiveEffort := strings.TrimSpace(r.ReasoningEffort)
	if effectiveEffort == "" {
		effectiveEffort = strings.TrimSpace(s.config.ReasoningEffort)
	}
	if strings.EqualFold(effectiveEffort, "auto") {
		r.ReasoningEffort = ResolveAdaptiveEffort(ctx, "auto", r)
	}
	p, messages := s.native(r, emit != nil)
	wireTools := canonicalToolSpecs(r.Tools)
	retries := s.config.MaxRetries
	if retries == 0 {
		retries = 3
	}
	if retries < 0 {
		retries = 0
	}
	emptyRetries := s.config.EmptyResponseRetries
	if emptyRetries == 0 {
		emptyRetries = 2
	}
	if emptyRetries < 0 {
		emptyRetries = 0
	}
	emptyAttempts := 0
	firstByteStallRetries := 0
	const maxFirstByteStallRetries = 2
	spent := TokenUsage{}
	finish := func(turn *Turn, err error) (*Turn, error) {
		if spent == (TokenUsage{}) {
			return turn, err
		}
		copy := Turn{Incomplete: true, IncompleteReason: "retry_failed"}
		if turn != nil {
			copy = *turn
		}
		usage := spent.Add(NormalizeUsage(copy.Usage))
		copy.Usage = map[string]any{"input_tokens": usage.Input, "output_tokens": usage.Output, "cache_read_input_tokens": usage.CacheRead, "cache_creation_input_tokens": usage.CacheWrite}
		return &copy, err
	}
	for attempt := 0; ; attempt++ {
		started := false
		emittedDelta := false
		callCtx := WithResponseObservation(ctx, func() { started = true })
		var turn *Turn
		var err error
		if stream, ok := p.(StreamingProvider); ok && emit != nil {
			turn, err = stream.CompleteStream(callCtx, messages, wireTools, func(d StreamDelta) {
				started = true
				if d.Content != "" || d.Thinking != "" || d.ToolArgsDelta != "" {
					emittedDelta = true
				}
				emit(d)
			})
		} else {
			turn, err = p.Complete(callCtx, messages, wireTools)
		}
		empty := (!emittedDelta && err == nil && turn != nil && ValidateTurn(turn) == nil && turn.Content == "" && len(turn.ToolCalls) == 0 && len(Parts(AssistantMessage(turn))) == 0) || (!emittedDelta && errors.Is(err, ErrEmptyModelResponse))
		if empty && emptyAttempts < emptyRetries && ctx.Err() == nil {
			emptyAttempts++
			if turn != nil {
				spent = spent.Add(NormalizeUsage(turn.Usage))
			}
			delay := s.config.EmptyResponseInterval
			if delay <= 0 {
				delay = time.Duration(emptyAttempts) * 500 * time.Millisecond
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return finish(nil, ctx.Err())
			case <-timer.C:
			}
			attempt--
			continue
		}
		if err == nil || ctx.Err() != nil || attempt >= retries {
			return finish(turn, err)
		}
		var status *HTTPFailure
		var network *url.Error
		// A headers-only SSE stream that stalls with zero model progress events
		// triggers ErrStreamFirstByteTimeout while started==true (because
		// markResponseStarted fires on HTTP 200 headers). Since the watchdog only
		// raises ErrStreamFirstByteTimeout when firstByte==false and no deltas
		// were emitted, replaying is safe and bounded.
		firstByteStall := !emittedDelta && IsStreamFirstByteTimeout(err)
		retry := errors.As(err, &status) && (status.Status == 408 || status.Status == 429 || status.Status >= 500)
		if firstByteStall && firstByteStallRetries < maxFirstByteStallRetries {
			retry = true
			firstByteStallRetries++
		} else if !started && (errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded)) {
			retry = true
		}
		if !retry || (started && !firstByteStall && !errors.As(err, &status)) {
			return finish(turn, err)
		}
		delay := s.config.RetryInterval
		if delay <= 0 {
			if status != nil && status.Status == 429 {
				// Rate-limited endpoints (e.g. concurrency/RPM 429s) need wider spacing than 500ms.
				delay = min(15*time.Second, time.Duration(1<<min(attempt, 3))*2*time.Second)
			} else {
				delay = min(8*time.Second, time.Duration(1<<min(attempt, 4))*500*time.Millisecond)
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return finish(nil, ctx.Err())
		case <-timer.C:
		}
	}
}
func (s *Service) Complete(ctx context.Context, r CompletionRequest) (ChatMessage, string, TokenUsage, error) {
	t, err := s.turn(ctx, r, nil)
	if t == nil {
		return ChatMessage{}, "", TokenUsage{}, err
	}
	return AssistantMessage(t), stopReason(t), NormalizeUsage(t.Usage), err
}

const (
	SEMessageStart        = "message_start"
	SEMessageStop         = "message_stop"
	SEMessageDelta        = "message_delta"
	SETextDelta           = "text_delta"
	SEThinkingDelta       = "thinking_delta"
	SEThinkingSignature   = "thinking_signature"
	SEToolUseStart        = "tool_use_start"
	SEToolInputJSON       = "tool_input_delta"
	SEToolArgsStreamDelta = "tool_args_stream_delta"
)

type StreamEvent struct {
	Type, Text, ToolID, ToolName, StopReason string
	Usage                                    TokenUsage
	Protocol                                 *ProtocolState
	Turn                                     *Turn
}

func (s *Service) Stream(parent context.Context, r CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		stopped := false
		var text strings.Builder
		emittedThinking := false
		send := func(event StreamEvent) bool {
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
		turn, err := s.turn(ctx, r, func(d StreamDelta) {
			if d.Content != "" {
				text.WriteString(d.Content)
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
			if turn != nil {
				if usage := NormalizeUsage(turn.Usage); usage != (TokenUsage{}) {
					if !send(StreamEvent{Type: SEMessageDelta, Usage: usage}) {
						return
					}
				}
			}
			yield(StreamEvent{}, err)
			return
		}
		if turn == nil {
			yield(StreamEvent{}, errors.New("model returned no turn"))
			return
		}
		if turn.Incomplete && strings.EqualFold(turn.FinishReason, "error") {
			if usage := NormalizeUsage(turn.Usage); usage != (TokenUsage{}) {
				if !send(StreamEvent{Type: SEMessageDelta, Usage: usage}) {
					return
				}
			}
			yield(StreamEvent{}, fmt.Errorf("upstream stream error: %s", firstNonEmptyString(turn.IncompleteReason, "error")))
			return
		}
		if text.Len() == 0 && turn.Content != "" {
			if !send(StreamEvent{Type: SETextDelta, Text: turn.Content}) {
				return
			}
		}
		for _, part := range Parts(AssistantMessage(turn)) {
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
		for _, call := range turn.ToolCalls {
			if !send(StreamEvent{Type: SEToolUseStart, ToolID: call.ID, ToolName: call.Name}) {
				return
			}
			if !send(StreamEvent{Type: SEToolInputJSON, Text: call.Arguments}) {
				return
			}
		}
		if !send(StreamEvent{Type: SEMessageDelta, StopReason: stopReason(turn), Usage: NormalizeUsage(turn.Usage)}) {
			return
		}
		send(StreamEvent{Type: SEMessageStop, Protocol: turn.Protocol, Turn: turn})
	}
}

type Accumulator struct {
	parts      []Part
	tool       int
	Usage      TokenUsage
	StopReason string
	protocol   *ProtocolState
	complete   *Turn
}

func NewAccumulator() *Accumulator { return &Accumulator{tool: -1} }
func (a *Accumulator) Add(e StreamEvent) {
	switch e.Type {
	case SETextDelta:
		a.parts = append(a.parts, TextBlock(e.Text))
	case SEThinkingDelta:
		if n := len(a.parts); n > 0 && a.parts[n-1].Type == BlockThinking && a.parts[n-1].Signature == "" {
			a.parts[n-1].Thinking += e.Text
		} else {
			a.parts = append(a.parts, Part{Type: BlockThinking, Thinking: e.Text})
		}
	case SEThinkingSignature:
		for i := len(a.parts) - 1; i >= 0; i-- {
			if a.parts[i].Type == BlockThinking {
				a.parts[i].Signature = e.Text
				break
			}
		}
	case SEToolUseStart:
		a.parts = append(a.parts, Part{Type: BlockToolUse, ID: e.ToolID, Name: e.ToolName})
		a.tool = len(a.parts) - 1
	case SEToolInputJSON:
		if a.tool >= 0 {
			a.parts[a.tool].Input = append(a.parts[a.tool].Input, e.Text...)
		}
	case SEMessageStart, SEMessageDelta:
		a.Usage = a.Usage.Add(e.Usage)
		if e.StopReason != "" {
			a.StopReason = e.StopReason
		}
	case SEMessageStop:
		a.protocol = e.Protocol
		a.complete = e.Turn
	}
}
func (a *Accumulator) Model() string {
	if a != nil && a.complete != nil {
		return a.complete.Model
	}
	return ""
}
func (a *Accumulator) IncompleteReason() string {
	if a != nil && a.complete != nil {
		return strings.TrimSpace(a.complete.IncompleteReason)
	}
	return ""
}
func (a *Accumulator) Message() ChatMessage {
	if a.complete != nil {
		return AssistantMessage(a.complete)
	}
	m := FromParts(RoleAssistant, a.parts)
	m.Protocol = a.protocol
	return m
}

func stopJSON(values []string) string {
	if len(values) == 0 {
		return ""
	}
	raw, _ := json.Marshal(values)
	return string(raw)
}

// WrapRequestProvider adapts any low-level Provider (or StreamingProvider,
// including RoutingProvider and FauxProvider) into a RequestProvider while
// preserving RouteBudgeter capability when supported by the underlying provider.
func WrapRequestProvider(p Provider) RequestProvider {
	if p == nil {
		return nil
	}
	if fp, ok := p.(*FauxProvider); ok {
		return fp.RequestProvider()
	}
	return &providerRequestAdapter{base: p}
}

type providerRequestAdapter struct {
	base Provider
}

// RouteMaxTokensProvider is implemented by request providers that send each
// route's configured max_tokens rather than CompletionRequest.MaxTokens.
type RouteMaxTokensProvider interface {
	UsesRouteMaxTokens() bool
}

// UsesRouteMaxTokens reports whether p ignores CompletionRequest.MaxTokens in
// favour of each route's own max_tokens.
func UsesRouteMaxTokens(p any) bool {
	u, ok := p.(RouteMaxTokensProvider)
	return ok && u.UsesRouteMaxTokens()
}

// UsesRouteMaxTokens is true: the wrapped Provider builds each request from its
// route configuration and never sees CompletionRequest.MaxTokens.
func (a *providerRequestAdapter) UsesRouteMaxTokens() bool { return true }

func (a *providerRequestAdapter) RouteBudgets() []RouteBudget {
	if rb, ok := a.base.(RouteBudgeter); ok {
		return rb.RouteBudgets()
	}
	return nil
}

func (a *providerRequestAdapter) RouteBudgetsContext(ctx context.Context) []RouteBudget {
	return ResolveRouteBudgets(ctx, a.base)
}

func (a *providerRequestAdapter) wireMessages(r CompletionRequest) []ChatMessage {
	msgs := make([]ChatMessage, 0, len(r.System)+len(r.Messages))
	for i, text := range r.System {
		msgs = append(msgs, ChatMessage{
			Role:          "system",
			Content:       text,
			CacheBoundary: r.DynamicBoundary > 0 && i == r.DynamicBoundary-1,
		})
	}
	msgs = append(msgs, MessagesForAPI(r.Messages)...)
	return msgs
}

func (a *providerRequestAdapter) Complete(ctx context.Context, r CompletionRequest) (ChatMessage, string, TokenUsage, error) {
	t, err := a.base.Complete(ctx, a.wireMessages(r), canonicalToolSpecs(r.Tools))
	if t == nil {
		return ChatMessage{}, "", TokenUsage{}, err
	}
	return AssistantMessage(t), stopReason(t), NormalizeUsage(t.Usage), err
}

func (a *providerRequestAdapter) Stream(parent context.Context, r CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		stopped := false
		var text strings.Builder
		emittedThinking := false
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
		msgs := a.wireMessages(r)
		specs := canonicalToolSpecs(r.Tools)
		var turn *Turn
		var err error
		if sp, ok := a.base.(StreamingProvider); ok {
			turn, err = sp.CompleteStream(ctx, msgs, specs, func(d StreamDelta) {
				if d.Content != "" {
					text.WriteString(d.Content)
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
		} else {
			turn, err = a.base.Complete(ctx, msgs, specs)
		}
		if stopped {
			return
		}
		if err != nil {
			if turn != nil {
				if usage := NormalizeUsage(turn.Usage); usage != (TokenUsage{}) {
					if !send(StreamEvent{Type: SEMessageDelta, Usage: usage}) {
						return
					}
				}
			}
			yield(StreamEvent{}, err)
			return
		}
		if turn == nil {
			yield(StreamEvent{}, errors.New("model returned no turn"))
			return
		}
		if turn.Incomplete && strings.EqualFold(turn.FinishReason, "error") {
			if usage := NormalizeUsage(turn.Usage); usage != (TokenUsage{}) {
				if !send(StreamEvent{Type: SEMessageDelta, Usage: usage}) {
					return
				}
			}
			yield(StreamEvent{}, fmt.Errorf("upstream stream error: %s", firstNonEmptyString(turn.IncompleteReason, "error")))
			return
		}
		if text.Len() == 0 && turn.Content != "" {
			if !send(StreamEvent{Type: SETextDelta, Text: turn.Content}) {
				return
			}
		}
		for _, part := range Parts(AssistantMessage(turn)) {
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
		for _, call := range turn.ToolCalls {
			if !send(StreamEvent{Type: SEToolUseStart, ToolID: call.ID, ToolName: call.Name}) {
				return
			}
			if !send(StreamEvent{Type: SEToolInputJSON, Text: call.Arguments}) {
				return
			}
		}
		if !send(StreamEvent{Type: SEMessageDelta, StopReason: stopReason(turn), Usage: NormalizeUsage(turn.Usage)}) {
			return
		}
		send(StreamEvent{Type: SEMessageStop, Protocol: turn.Protocol, Turn: turn})
	}
}
