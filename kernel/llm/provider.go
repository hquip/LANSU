package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"xbai/config"
)

// ToolSpec describes a function exposed to a model. Parameters follows the
// OpenAI function-calling JSON Schema shape.
type ToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type ToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type ChatMessage struct {
	CacheBoundary bool           `json:"cache_boundary,omitempty"`
	State         *DocumentState `json:"state,omitempty"`
	Results       []ToolResult   `json:"results,omitempty"`
	Protocol      *ProtocolState `json:"protocol,omitempty"`
	Role          string         `json:"role"`
	Content       string         `json:"content"`
	ToolCalls     []ToolCall     `json:"tool_calls,omitempty"`
	ToolCallID    string         `json:"tool_call_id,omitempty"`
	Images        []VisionImage  `json:"images,omitempty"`
	// ControlItemID marks a user message injected from a queued ControlItem so
	// crash recovery can tell which queued inputs a checkpoint already holds.
	ControlItemID string `json:"control_item_id,omitempty"`
}

type Turn struct {
	State            *DocumentState `json:"state,omitempty"`
	Protocol         *ProtocolState `json:"protocol,omitempty"`
	Content          string         `json:"content,omitempty"`
	ToolCalls        []ToolCall     `json:"tool_calls,omitempty"`
	Model            string         `json:"model,omitempty"`
	Usage            map[string]any `json:"usage,omitempty"`
	FinishReason     string         `json:"finish_reason,omitempty"`
	Incomplete       bool           `json:"incomplete,omitempty"`
	IncompleteReason string         `json:"incomplete_reason,omitempty"`
}

// Provider performs one model turn. The agent loop owns retries and the
// multi-turn transcript, so implementations should perform one bounded call.
type Provider interface {
	Complete(context.Context, []ChatMessage, []ToolSpec) (*Turn, error)
}

// StreamDelta is an additive piece of assistant text, live thinking/reasoning
// text, or an optional tool-argument fragment emitted while streaming (for
// real-time progress and observers such as TTSR). Final tool calls and thinking
// blocks are still returned intact on Turn.
type StreamDelta struct {
	Content       string `json:"content,omitempty"`
	Thinking      string `json:"thinking,omitempty"`
	ToolName      string `json:"tool_name,omitempty"`
	ToolArgsDelta string `json:"tool_args_delta,omitempty"`
}

// StreamingProvider is an optional extension. The agent loop uses it when a
// provider supports streaming; existing Provider implementations remain valid.
type StreamingProvider interface {
	Provider
	CompleteStream(context.Context, []ChatMessage, []ToolSpec, func(StreamDelta)) (*Turn, error)
}

// ProviderFunc adapts a function to Provider and is convenient for tests or
// small integrations that do not need a concrete HTTP client.
type ProviderFunc func(context.Context, []ChatMessage, []ToolSpec) (*Turn, error)

func (f ProviderFunc) Complete(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (*Turn, error) {
	if f == nil {
		return nil, errors.New("llm provider function is nil")
	}
	return f(ctx, messages, tools)
}

// OpenAICompatibleProvider supports both Chat Completions and Responses wire
// formats. Ollama is supported through its OpenAI-compatible /v1 endpoint.
type OpenAICompatibleProvider struct {
	Config config.LLMConfig
	Client *http.Client
}

func NewOpenAICompatibleProvider(cfg config.LLMConfig) *OpenAICompatibleProvider {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		switch config.CanonicalProvider(cfg.Provider) {
		case "", "openai":
			cfg.BaseURL = "https://api.openai.com/v1"
		case "ollama":
			cfg.BaseURL = "http://127.0.0.1:11434/v1"
		}
	}
	return &OpenAICompatibleProvider{Config: cfg}
}

// NewOllamaProvider configures the standard local Ollama OpenAI-compatible
// endpoint when BaseURL is omitted. A caller-supplied BaseURL is preserved.
func NewOllamaProvider(cfg config.LLMConfig) *OpenAICompatibleProvider {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "http://127.0.0.1:11434/v1"
	}
	return NewOpenAICompatibleProvider(cfg)
}

// NewProvider selects the configured wire-compatible implementation. Ollama's
// native endpoint is intentionally not special-cased: its /v1 API speaks the
// same Chat Completions protocol, while this helper supplies the conventional
// local default URL when omitted.
func NewProvider(cfg config.LLMConfig) Provider {
	if cfg.Routing != nil {
		p, e := NewRoutingProvider(cfg)
		if e != nil {
			return &UnavailableProvider{Provider: cfg.Provider, Reason: e.Error()}
		}
		return p
	}
	return newBaseProvider(cfg)
}
func newBaseProvider(cfg config.LLMConfig) Provider {
	provider, model := config.ParseModelReference(cfg.Model, cfg.Provider)
	cfg.Provider = provider
	cfg.Model = model
	config.ApplyProviderDefaults(&cfg)
	switch config.CanonicalProvider(cfg.Provider) {
	case "anthropic", "kimi-coding", "minimax", "minimax-cn", "vercel-ai-gateway":
		return NewAnthropicProvider(cfg)
	case "google":
		return NewGeminiProvider(cfg)
	case "amazon-bedrock", "openai-codex", "radius":
		return &UnavailableProvider{Provider: cfg.Provider, Reason: "this provider requires a provider-specific credential/transport integration; configure a compatible proxy endpoint or use a supported API-key provider"}
	case "google-vertex":
		return &UnavailableProvider{Provider: cfg.Provider, Reason: "Google Vertex requires Application Default Credentials; use provider google with a Gemini API key or configure a compatible proxy endpoint"}
	case "azure-openai-responses":
		if strings.TrimSpace(cfg.BaseURL) == "" {
			return &UnavailableProvider{Provider: cfg.Provider, Reason: "Azure OpenAI requires llm.base_url set to a deployment endpoint"}
		}
	}
	if definition, known := config.LookupProvider(cfg.Provider); known && strings.TrimSpace(cfg.BaseURL) == "" && (definition.Support == config.ProviderCredential || definition.Support == config.ProviderExtension) {
		return &UnavailableProvider{Provider: cfg.Provider, Reason: firstNonEmptyString(definition.Notes, "this provider requires an explicit endpoint or credential integration")}
	}
	return NewOpenAICompatibleProvider(cfg)
}

// UnavailableProvider gives a deterministic, actionable error for catalog
// entries whose cloud/OAuth protocol cannot be safely approximated by the
// generic HTTP adapters. It is preferable to silently sending credentials to a
// wrong endpoint or reporting a false successful run.
type UnavailableProvider struct {
	Provider string
	Reason   string
}

func (p *UnavailableProvider) Complete(context.Context, []ChatMessage, []ToolSpec) (*Turn, error) {
	if p == nil {
		return nil, errors.New("llm provider is nil")
	}
	return nil, fmt.Errorf("provider %s unavailable: %s", p.Provider, p.Reason)
}

func (p *OpenAICompatibleProvider) Complete(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (result *Turn, err error) {
	defer func() {
		if p != nil {
			bindProtocol(result, p.Config)
		}
	}()
	if p == nil {
		return nil, errors.New("llm provider is nil")
	}
	if ov := TurnOverrideFrom(ctx); !ov.Empty() {
		cp := *p
		cp.Config = ApplyTurnOverride(p.Config, ov)
		p = &cp
	}
	cfg := p.Config
	messages = filterProtocol(messages, cfg)
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("llm.base_url empty")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, errors.New("llm.model empty")
	}
	if len(messages) == 0 {
		return nil, errors.New("messages empty")
	}
	if err := ValidateChatImages(messages); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, resolveCompleteTimeout(cfg.TimeoutSeconds))
	defer cancel()

	switch normalizeWireAPI(cfg.WireAPI) {
	case "chat_completions":
		return p.completeChat(ctx, messages, tools)
	case "responses":
		return p.completeResponses(ctx, messages, tools)
	default:
		return nil, fmt.Errorf("unsupported llm.wire_api %q", cfg.WireAPI)
	}
}

func normalizeWireAPI(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "chat", "chat_completions", "chat-completions":
		return "chat_completions"
	case "responses", "response":
		return "responses"
	case "anthropic_messages", "anthropic-messages":
		return "anthropic_messages"
	case "google_generative", "google-generative":
		return "google_generative"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func (p *OpenAICompatibleProvider) completeChat(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (*Turn, error) {
	cfg := p.Config
	payload := map[string]any{
		"model":    strings.TrimSpace(cfg.Model),
		"messages": toolMessagesPayload(messages),

		"stream": false,
	}
	if cfg.Temperature >= 0 {
		payload["temperature"] = cfg.Temperature
	}
	if cfg.MaxTokens > 0 {
		key := "max_tokens"
		if cfg.MaxTokensField == "max_completion_tokens" {
			key = "max_completion_tokens"
		}
		payload[key] = cfg.MaxTokens
	}
	if len(tools) > 0 {
		payload["tools"] = toolsPayload(tools)
		payload["tool_choice"] = "auto"
	}
	if cfg.StopSequencesJSON != "" {
		var values []string
		if json.Unmarshal([]byte(cfg.StopSequencesJSON), &values) == nil {
			payload["stop"] = values
		}
	}
	applyReasoningEffort(payload, cfg, "chat_completions")
	body, err := p.post(ctx, chatCompletionsURL(cfg.BaseURL), payload)
	if err != nil {
		return nil, err
	}
	return decodeChatTurn(body)
}

func decodeChatTurn(body []byte) (*Turn, error) {
	var parsed toolChatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode chat completion: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return &Turn{Model: parsed.Model, Usage: parsed.Usage}, ErrEmptyModelResponse
	}
	msg := parsed.Choices[0].Message
	turn := &Turn{Content: msg.Content, Model: parsed.Model, Usage: parsed.Usage}
	setFinishReason(turn, parsed.Choices[0].FinishReason, "stop", "tool_calls", "function_call")
	if msg.Refusal != "" && !IsPolicyStop(turn.FinishReason) {
		setFinishReason(turn, "refusal")
	}
	for _, call := range msg.ToolCalls {
		turn.ToolCalls = append(turn.ToolCalls, ToolCall{
			ID: call.ID, Name: call.Function.Name, Arguments: call.Function.Arguments,
		})
	}
	if msg.ReasoningContent != "" {
		b, _ := json.Marshal(map[string]any{"reasoning_content": msg.ReasoningContent})
		turn.Protocol = &ProtocolState{Format: "chat", Items: []json.RawMessage{b}}
	}
	return turn, nil
}

func (p *OpenAICompatibleProvider) completeResponses(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (*Turn, error) {
	cfg := p.Config
	instructions, input := responsesToolInput(messages)
	payload := map[string]any{
		"model": strings.TrimSpace(cfg.Model),
		"input": input,
		"store": false, "include": []string{"reasoning.encrypted_content"},

		"stream": false,
	}
	if instructions != "" {
		payload["instructions"] = instructions
	}
	if cfg.MaxTokens > 0 {
		payload["max_output_tokens"] = cfg.MaxTokens
	}
	if len(tools) > 0 {
		payload["tools"] = responsesToolsPayload(tools)
		payload["tool_choice"] = "auto"
	}
	applyReasoningEffort(payload, cfg, "responses")
	body, err := p.post(ctx, responsesURL(cfg.BaseURL), payload)
	if err != nil {
		return nil, err
	}
	return decodeResponsesTurn(body)
}

func decodeResponsesTurn(body []byte) (*Turn, error) {
	var parsed responsesToolResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode responses result: %w", err)
	}
	turn := &Turn{Model: parsed.Model, Usage: parsed.Usage}
	setFinishReason(turn, parsed.Status, "completed")
	if parsed.Status == "incomplete" {
		markIncomplete(turn, firstNonEmptyString(parsed.IncompleteDetails.Reason, parsed.Status))
	}
	var text []string
	// output_text is the server-provided aggregate. Fall back to message
	// content only when that convenience field is absent, otherwise Responses
	// providers commonly return the same text twice.
	preferOutputText := strings.TrimSpace(parsed.OutputText) != ""
	if preferOutputText {
		text = append(text, parsed.OutputText)
	}
	for _, item := range parsed.Output {
		switch item.Type {
		case "function_call":
			turn.ToolCalls = append(turn.ToolCalls, ToolCall{ID: item.CallID, Name: item.Name, Arguments: item.Arguments})
		case "message":
			for _, content := range item.Content {
				if content.Type == "refusal" {
					if !IsPolicyStop(turn.IncompleteReason) {
						setFinishReason(turn, "refusal")
					}
					continue
				}
				if !preferOutputText && strings.TrimSpace(content.Text) != "" {
					text = append(text, content.Text)
				}
			}
		}
	}
	turn.Content = strings.Join(text, "\n")
	captureProtocol(turn, "responses", body, "output")
	return turn, nil
}

func (p *OpenAICompatibleProvider) post(ctx context.Context, url string, payload map[string]any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(p.Config.APIKey); key != "" {
		setProviderAuthHeader(req.Header, p.Config.Provider, key)
	}
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	// A model gateway can transiently return 429/502/503/504. Retry only those
	// statuses and transport failures that are plausibly transient; auth and
	// validation errors are returned immediately.
	respBody, statusCode, err := doRequestWithRetryClient(ctx, client, req, transportAttempts(p.Config))
	if err != nil {
		return nil, err
	}
	if statusCode < 200 || statusCode >= 300 {
		return nil, &HTTPFailure{Status: statusCode, Detail: strings.TrimSpace(string(respBody))}
	}
	return respBody, nil
}

func setProviderAuthHeader(headers http.Header, provider, key string) {
	switch config.ProviderAuthMode(provider) {
	case "api-key":
		headers.Set("api-key", key)
	case "x-api-key":
		headers.Set("x-api-key", key)
	case "x-goog-api-key":
		headers.Set("x-goog-api-key", key)
	case "cf-aig-bearer":
		headers.Set("cf-aig-authorization", "Bearer "+key)
	case "none", "aws", "google-credentials", "oauth":
		// These transports require a provider-specific credential exchange. A
		// caller-supplied custom endpoint may still choose to authenticate
		// through its own proxy, so do not invent a header here.
	default:
		headers.Set("Authorization", "Bearer "+key)
	}
}

type wireFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type wireToolCall struct {
	ID       string       `json:"id,omitempty"`
	Type     string       `json:"type,omitempty"`
	Function wireFunction `json:"function"`
}

type toolChatResponse struct {
	Model   string `json:"model,omitempty"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content          string         `json:"content"`
			Refusal          string         `json:"refusal,omitempty"`
			ReasoningContent string         `json:"reasoning_content,omitempty"`
			ToolCalls        []wireToolCall `json:"tool_calls,omitempty"`
		} `json:"message"`
	} `json:"choices"`
	Usage map[string]any `json:"usage,omitempty"`
}

type responsesToolResponse struct {
	Status            string `json:"status,omitempty"`
	IncompleteDetails struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
	Model      string `json:"model,omitempty"`
	OutputText string `json:"output_text,omitempty"`
	Output     []struct {
		ID        string `json:"id,omitempty"`
		Type      string `json:"type"`
		CallID    string `json:"call_id,omitempty"`
		Name      string `json:"name,omitempty"`
		Arguments string `json:"arguments,omitempty"`
		Content   []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content,omitempty"`
	} `json:"output"`
	Usage map[string]any `json:"usage,omitempty"`
}

func toolsPayload(tools []ToolSpec) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, tool := range tools {
		params := tool.Parameters
		if params == nil {
			params = emptySchema()
		}
		out = append(out, map[string]any{"type": "function", "function": map[string]any{
			"name": tool.Name, "description": tool.Description, "parameters": params,
		}})
	}
	return out
}

func responsesToolsPayload(tools []ToolSpec) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, tool := range tools {
		params := tool.Parameters
		if params == nil {
			params = emptySchema()
		}
		out = append(out, map[string]any{
			"type": "function", "name": tool.Name, "description": tool.Description, "parameters": params,
		})
	}
	return out
}

func emptySchema() map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{}}
}

func toolMessagesPayload(messages []ChatMessage) []map[string]any {
	out := make([]map[string]any, 0, len(messages))
	for _, message := range messages {
		wire := map[string]any{"role": message.Role, "content": message.Content}
		if items := replayProtocol(message, "chat"); len(items) == 1 {
			if r, ok := items[0]["reasoning_content"]; ok {
				wire["reasoning_content"] = r
			}
		}
		if len(message.Images) > 0 {
			parts := []map[string]any{{"type": "text", "text": message.Content}}
			for _, img := range message.Images {
				parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]any{"url": nativeImageDataURL(img)}})
			}
			wire["content"] = parts
		}
		if message.Role == "assistant" && len(message.ToolCalls) > 0 {
			calls := make([]wireToolCall, 0, len(message.ToolCalls))
			for _, call := range message.ToolCalls {
				calls = append(calls, wireToolCall{
					ID: call.ID, Type: "function", Function: wireFunction{Name: call.Name, Arguments: call.Arguments},
				})
			}
			wire["tool_calls"] = calls
		}
		if message.Role == "tool" {
			wire["tool_call_id"] = message.ToolCallID
		}
		out = append(out, wire)
	}
	return out
}

func responsesToolInput(messages []ChatMessage) (string, []map[string]any) {
	var instructions []string
	input := make([]map[string]any, 0, len(messages))
	for _, message := range messages {
		switch message.Role {
		case "system":
			if strings.TrimSpace(message.Content) != "" {
				instructions = append(instructions, message.Content)
			}
		case "user":
			parts := []map[string]any{{"type": "input_text", "text": message.Content}}
			for _, img := range message.Images {
				parts = append(parts, map[string]any{"type": "input_image", "image_url": nativeImageDataURL(img)})
			}
			input = append(input, map[string]any{"type": "message", "role": "user", "content": parts})
		case "assistant":
			if items := replayProtocol(message, "responses"); len(items) > 0 {
				input = append(input, items...)
				continue
			}
			if strings.TrimSpace(message.Content) != "" {
				input = append(input, map[string]any{"type": "message", "role": "assistant", "content": []map[string]any{{"type": "output_text", "text": message.Content}}})
			}
			for _, call := range message.ToolCalls {
				input = append(input, map[string]any{"type": "function_call", "call_id": call.ID, "name": call.Name, "arguments": call.Arguments})
			}
		case "tool":
			input = append(input, map[string]any{"type": "function_call_output", "call_id": message.ToolCallID, "output": message.Content})
		}
	}
	return strings.Join(instructions, "\n\n"), input
}

// effectiveReasoningProvider resolves the real reasoning dialect for
// OpenAI-compatible profiles created via Service.native (which maps FormatOpenAI
// to Provider="openai") so per-turn ThinkingType="disabled" reaches DeepSeek,
// Qwen, GLM, Kimi, OpenRouter, and Together endpoints on the wire.
func effectiveReasoningProvider(cfg config.LLMConfig) string {
	if canon := config.CanonicalProvider(cfg.Provider); canon != "" && canon != "openai" {
		return canon
	}
	base := strings.ToLower(strings.TrimSpace(cfg.BaseURL))
	model := strings.ToLower(strings.TrimSpace(cfg.Model))
	switch {
	case strings.Contains(base, "openrouter.ai"):
		return "openrouter"
	case strings.Contains(base, "together.xyz") || strings.Contains(base, "together.ai"):
		return "together"
	case strings.Contains(base, "dashscope") || strings.Contains(model, "qwen") || strings.Contains(model, "qwq"):
		return "qwen"
	case strings.Contains(base, "deepseek") || strings.Contains(model, "deepseek"):
		return "deepseek"
	case strings.Contains(base, "bigmodel.cn") || strings.Contains(base, "zhipu") || strings.HasPrefix(model, "glm-") || strings.Contains(model, "/glm-"):
		return "zhipu"
	case strings.Contains(base, "moonshot") || strings.Contains(model, "kimi"):
		return "moonshot"
	default:
		return "openai"
	}
}

func applyReasoningEffort(payload map[string]any, cfg config.LLMConfig, wire string) {
	thinking := strings.ToLower(strings.TrimSpace(cfg.ThinkingType))
	provider := effectiveReasoningProvider(cfg)
	if thinking == "disabled" || thinking == "off" {
		if wire != "responses" {
			switch provider {
			case "deepseek", "zhipu", "moonshot":
				payload["thinking"] = map[string]any{"type": "disabled"}
			case "together", "openrouter":
				payload["reasoning"] = map[string]any{"enabled": false}
			case "qwen", "qwen-token-plan", "qwen-token-plan-cn", "qwen-token-plan-individual":
				payload["enable_thinking"] = false
			}
		}
		return
	}
	effort := strings.TrimSpace(cfg.ReasoningEffort)
	if effort == "" || strings.EqualFold(effort, "auto") {
		return
	}
	if wire == "responses" {
		payload["reasoning"] = map[string]any{"effort": effort}
		return
	}
	switch provider {
	case "openrouter":
		payload["reasoning"] = map[string]any{"effort": effort}
	case "deepseek":
		payload["thinking"] = map[string]any{"type": "enabled"}
		payload["reasoning_effort"] = effort
	case "zhipu", "moonshot":
		payload["thinking"] = map[string]any{"type": "enabled"}
	case "together":
		payload["reasoning"] = map[string]any{"enabled": true}
	case "qwen", "qwen-token-plan", "qwen-token-plan-cn", "qwen-token-plan-individual":
		payload["enable_thinking"] = true
	default:
		payload["reasoning_effort"] = effort
	}
}

func chatCompletionsURL(baseURL string) string {
	return appendProviderURLPath(baseURL, "chat/completions")
}

func responsesURL(baseURL string) string {
	return appendProviderURLPath(baseURL, "responses")
}

func appendProviderURLPath(raw, suffix string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Host == "" {
		return strings.TrimRight(raw, "/") + "/" + suffix
	}
	path := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(path, "/"+suffix) || path == suffix {
		return u.String()
	}
	u.Path = path + "/" + suffix
	return u.String()
}

// Compatibility payload helpers retained for package users and tests that used
// the pre-Provider implementation directly.
func chatCompletionsPayload(model string, cfg config.LLMConfig, messages []Message) map[string]any {
	converted := make([]ChatMessage, 0, len(messages))
	for _, message := range messages {
		converted = append(converted, ChatMessage{Role: message.Role, Content: message.Content})
	}
	payload := map[string]any{"model": model, "messages": converted, "stream": false}
	if cfg.MaxTokens > 0 {
		key := "max_tokens"
		if cfg.MaxTokensField == "max_completion_tokens" {
			key = "max_completion_tokens"
		}
		payload[key] = cfg.MaxTokens
	}
	if cfg.StopSequencesJSON != "" {
		var values []string
		if json.Unmarshal([]byte(cfg.StopSequencesJSON), &values) == nil {
			payload["stop"] = values
		}
	}
	applyReasoningEffort(payload, cfg, "chat_completions")
	return payload
}

func responsesPayload(model string, cfg config.LLMConfig, messages []Message) map[string]any {
	converted := make([]ChatMessage, 0, len(messages))
	for _, message := range messages {
		converted = append(converted, ChatMessage{Role: message.Role, Content: message.Content})
	}
	instructions, input := responsesToolInput(converted)
	payload := map[string]any{"model": model, "input": input, "stream": false}
	if instructions != "" {
		payload["instructions"] = instructions
	}
	if cfg.MaxTokens > 0 {
		payload["max_output_tokens"] = cfg.MaxTokens
	}
	applyReasoningEffort(payload, cfg, "responses")
	return payload
}

func extractResponsesText(items []responseItem) string {
	var parts []string
	for _, item := range items {
		for _, content := range item.Content {
			if strings.TrimSpace(content.Text) != "" {
				parts = append(parts, content.Text)
			}
		}
	}
	return strings.Join(parts, "\n")
}

// responseItem and responseContentItem are compatibility decode shapes for
// text-only Responses API callers.
type responseItem struct {
	Type    string                `json:"type,omitempty"`
	Role    string                `json:"role,omitempty"`
	Content []responseContentItem `json:"content,omitempty"`
}

type responseContentItem struct {
	Type string `json:"type,omitempty"`
	Text string `json:"text,omitempty"`
}

type responsesAPIResponse struct {
	ID     string         `json:"id,omitempty"`
	Model  string         `json:"model,omitempty"`
	Output []responseItem `json:"output,omitempty"`
	Text   string         `json:"output_text,omitempty"`
	Usage  map[string]any `json:"usage,omitempty"`
}

// doRequestWithRetry is retained as a small, testable compatibility helper.
func doRequestWithRetry(ctx context.Context, url, apiKey string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	return doRequestWithRetryClient(ctx, http.DefaultClient, req, 3)
}

func doRequestWithRetryClient(ctx context.Context, client *http.Client, req *http.Request, attempts int) ([]byte, int, error) {
	// A host route wrapper owns retries and failover for its explicit requests.
	if _, ok := ctx.Value(responseObservationKey{}).(*responseObservation); ok {
		attempts = 1
	}
	if req == nil {
		return nil, 0, errors.New("nil HTTP request")
	}
	if attempts <= 0 {
		attempts = 1
	}
	// A request body supplied by a caller is retryable only when net/http can
	// recreate it. Reusing an exhausted non-replayable body silently sends an
	// empty request on the second attempt, which is much worse than returning
	// the first transient response.
	replayable := req.Body == nil || req.GetBody != nil
	var lastBody []byte
	var lastStatus int
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 && !replayable {
			break
		}
		if attempt > 0 {
			if e := admitRetry(ctx); e != nil {
				return nil, 0, FinalModelFailure(e)
			}
			timer := time.NewTimer(time.Duration(attempt) * 750 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 0, ctx.Err()
			case <-timer.C:
			}
		}
		body, status, err := doRequestOnceClient(ctx, client, req)
		lastBody, lastStatus, lastErr = body, status, err
		if responseStarted(ctx) {
			return body, status, err
		}
		if err == nil && !retryableStatus(status) {
			return body, status, nil
		}
		if err != nil && !retryableError(err) {
			return nil, 0, err
		}
	}
	if lastErr != nil {
		return nil, 0, lastErr
	}
	return lastBody, lastStatus, nil
}

func doRequestOnce(ctx context.Context, url, apiKey string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	return doRequestOnceClient(ctx, http.DefaultClient, req)
}

func doRequestOnceClient(ctx context.Context, client *http.Client, req *http.Request) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	// Rebuild the request body for retries. The helper callers pass a replayable
	// bytes.Reader, but GetBody is not guaranteed for arbitrary custom requests.
	if req.GetBody != nil && req.Body != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, 0, fmt.Errorf("recreate HTTP request body: %w", err)
		}
		req.Body = body
	}
	resp, err := gatedClient(client).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		markResponseStarted(ctx)
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if readErr != nil {
		return nil, resp.StatusCode, readErr
	}
	return respBody, resp.StatusCode, nil
}

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func retryableError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "eof") || strings.Contains(s, "connection reset") || strings.Contains(s, "connection refused") || strings.Contains(s, "server closed idle connection") || strings.Contains(s, "timeout")
}
