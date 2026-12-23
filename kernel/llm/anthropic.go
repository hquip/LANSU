package llm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"xbai/config"
)

const (
	defaultAnthropicVersion = "2023-06-01"
	defaultAnthropicBaseURL = "https://api.anthropic.com/v1"
)

// AnthropicProvider speaks the native Claude Messages API. It is separate from
// OpenAICompatibleProvider because Claude represents tool calls and tool
// results as content blocks rather than role=tool messages.
type AnthropicProvider struct {
	Config config.LLMConfig
	Client *http.Client
}

func NewAnthropicProvider(cfg config.LLMConfig) *AnthropicProvider {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultAnthropicBaseURL
	}
	return &AnthropicProvider{Config: cfg}
}

func (p *AnthropicProvider) Complete(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (result *Turn, err error) {
	defer func() {
		if p != nil {
			bindProtocol(result, p.Config)
		}
	}()
	if p == nil {
		return nil, errors.New("anthropic provider is nil")
	}
	if ov := TurnOverrideFrom(ctx); !ov.Empty() {
		cp := *p
		cp.Config = ApplyTurnOverride(p.Config, ov)
		p = &cp
	}
	if strings.TrimSpace(p.Config.Model) == "" {
		return nil, errors.New("llm.model empty")
	}
	if len(messages) == 0 {
		return nil, errors.New("messages empty")
	}
	messages = filterProtocol(messages, p.Config)
	if err := ValidateChatImages(messages); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, resolveCompleteTimeout(p.Config.TimeoutSeconds))
	defer cancel()

	payload := anthropicPayload(p.Config, messages, tools)
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint, err := anthropicMessagesURL(p.Config.BaseURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	version := p.Config.AnthropicVersion
	if version == "" {
		version = defaultAnthropicVersion
	}
	req.Header.Set("anthropic-version", version)
	if token := strings.TrimSpace(p.Config.AuthToken); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else if key := strings.TrimSpace(p.Config.APIKey); key != "" {
		req.Header.Set("x-api-key", key)
	}
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	respBody, status, err := doRequestWithRetryClient(ctx, client, req, transportAttempts(p.Config))
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, &HTTPFailure{Status: status, Detail: strings.TrimSpace(string(respBody))}
	}
	return decodeAnthropicTurn(respBody)
}

func decodeAnthropicTurn(respBody []byte) (*Turn, error) {
	var parsed anthropicResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("decode anthropic response: %w", err)
	}
	if len(parsed.Content) == 0 {
		if strings.EqualFold(strings.TrimSpace(parsed.Type), "error") ||
			len(parsed.Error) > 0 && string(parsed.Error) != "null" ||
			(parsed.Success != nil && !*parsed.Success) ||
			(parsed.Code >= 400 && strings.TrimSpace(parsed.Msg) != "") {
			status := http.StatusBadGateway
			if parsed.Code >= 400 && parsed.Code < 600 {
				status = parsed.Code
			}
			return nil, &HTTPFailure{Status: status, Detail: strings.TrimSpace(string(respBody))}
		}
	}
	turn := &Turn{Model: parsed.Model, Usage: parsed.Usage}
	setFinishReason(turn, parsed.StopReason, "end_turn", "tool_use", "stop_sequence")
	var text []string
	for _, block := range parsed.Content {
		switch block.Type {
		case "text":
			if strings.TrimSpace(block.Text) != "" {
				text = append(text, block.Text)
			}
		case "tool_use":
			turn.ToolCalls = append(turn.ToolCalls, ToolCall{ID: block.ID, Name: block.Name, Arguments: string(block.Input)})
		}
	}
	turn.Content = strings.Join(text, "\n")
	captureProtocol(turn, "anthropic", respBody, "content")
	return turn, nil
}

func anthropicPayload(cfg config.LLMConfig, messages []ChatMessage, tools []ToolSpec) map[string]any {
	system, wireMessages := anthropicMessages(filterProtocol(messages, cfg))
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		// Thinking/reasoning models share max_tokens between thinking and tool-call JSON;
		// 4096 frequently truncates large structured tool calls before completion.
		maxTokens = 16384
	}
	payload := map[string]any{
		"model":      strings.TrimSpace(cfg.Model),
		"max_tokens": maxTokens,
		"messages":   wireMessages,
		"stream":     false,
	}
	if system != "" {
		payload["system"] = system
	}
	thinkingType := strings.ToLower(strings.TrimSpace(cfg.ThinkingType))
	if thinkingType == "off" {
		thinkingType = "disabled"
	}
	effort := strings.ToLower(strings.TrimSpace(cfg.ReasoningEffort))
	thinkingActive := false
	if thinkingType != "" {
		if thinkingType == "enabled" {
			if maxTokens > 1024 {
				budget := 4096
				switch effort {
				case "low":
					budget = 2048
				case "high":
					budget = 8192
				case "xhigh":
					budget = 16384
				case "max":
					budget = 32768
				}
				maxAllowed := maxTokens - 1024
				if maxAllowed < 1024 {
					maxAllowed = maxTokens - 1
				}
				if budget > maxAllowed {
					budget = maxAllowed
				}
				if budget >= 1024 {
					payload["thinking"] = map[string]any{"type": "enabled", "budget_tokens": budget}
					thinkingActive = true
				}
			}
		} else {
			payload["thinking"] = map[string]any{"type": thinkingType}
			thinkingActive = thinkingType == "adaptive"
		}
	}
	if effort != "" && effort != "auto" && thinkingType != "disabled" {
		payload["output_config"] = map[string]any{"effort": effort}
	}
	if cfg.StopSequencesJSON != "" {
		var stop []string
		if json.Unmarshal([]byte(cfg.StopSequencesJSON), &stop) == nil {
			payload["stop_sequences"] = stop
		}
	}
	hasBoundary := false
	for _, m := range messages {
		hasBoundary = hasBoundary || m.CacheBoundary
	}
	if hasBoundary {
		blocks := []map[string]any{}
		for _, m := range messages {
			if m.Role == "system" && strings.TrimSpace(m.Content) != "" {
				block := map[string]any{"type": "text", "text": m.Content}
				if m.CacheBoundary {
					block["cache_control"] = map[string]any{"type": "ephemeral"}
				}
				blocks = append(blocks, block)
			}
		}
		if len(blocks) > 0 {
			payload["system"] = blocks
		}
	}
	if cfg.Temperature >= 0 && !thinkingActive {
		payload["temperature"] = cfg.Temperature
	}
	if len(tools) > 0 {
		wireTools := make([]map[string]any, 0, len(tools))
		for _, tool := range tools {
			schema := tool.Parameters
			if schema == nil {
				schema = emptySchema()
			}
			wireTools = append(wireTools, map[string]any{
				"name": tool.Name, "description": tool.Description, "input_schema": sanitizeToolSchema(schema),
			})
		}
		payload["tools"] = wireTools
	}
	if cfg.PromptCache {
		applyAnthropicCacheControl(payload)
	}
	return payload
}

func anthropicMessages(messages []ChatMessage) (string, []map[string]any) {
	var system []string
	var out []map[string]any
	appendMessage := func(role string, content any) {
		if len(out) > 0 && out[len(out)-1]["role"] == role {
			previous := out[len(out)-1]["content"]
			var blocks []any
			switch value := previous.(type) {
			case []any:
				blocks = append(blocks, value...)
			case string:
				blocks = append(blocks, map[string]any{"type": "text", "text": value})
			}
			switch value := content.(type) {
			case []any:
				blocks = append(blocks, value...)
			case string:
				blocks = append(blocks, map[string]any{"type": "text", "text": value})
			default:
				blocks = append(blocks, value)
			}
			out[len(out)-1]["content"] = blocks
			return
		}
		out = append(out, map[string]any{"role": role, "content": content})
	}
	for _, message := range messages {
		switch message.Role {
		case "system":
			if strings.TrimSpace(message.Content) != "" {
				system = append(system, message.Content)
			}
		case "user":
			if len(message.Images) == 0 {
				appendMessage("user", message.Content)
			} else {
				blocks := []any{map[string]any{"type": "text", "text": message.Content}}
				for _, picture := range message.Images {
					blocks = append(blocks, map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": picture.MIME, "data": base64.StdEncoding.EncodeToString(picture.Data)}})
				}
				appendMessage("user", blocks)
			}
		case "assistant":
			if items := replayProtocol(message, "anthropic"); len(items) > 0 {
				blocks := make([]any, len(items))
				for i := range items {
					blocks[i] = items[i]
				}
				appendMessage("assistant", blocks)
				continue
			}
			var blocks []any
			if strings.TrimSpace(message.Content) != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": message.Content})
			}
			for _, call := range message.ToolCalls {
				var input map[string]any
				if json.Unmarshal([]byte(call.Arguments), &input) != nil || input == nil {
					input = map[string]any{}
				}
				blocks = append(blocks, map[string]any{"type": "tool_use", "id": call.ID, "name": call.Name, "input": input})
			}
			if len(blocks) > 0 {
				appendMessage("assistant", blocks)
			}
		case "tool":
			appendMessage("user", []any{map[string]any{"type": "tool_result", "tool_use_id": message.ToolCallID, "content": message.Content}})
		}
	}
	return strings.Join(system, "\n\n"), out
}

type anthropicResponse struct {
	Type       string          `json:"type,omitempty"`
	Error      json.RawMessage `json:"error,omitempty"`
	Code       int             `json:"code,omitempty"`
	Msg        string          `json:"msg,omitempty"`
	Success    *bool           `json:"success,omitempty"`
	StopReason string          `json:"stop_reason"`
	Model      string          `json:"model,omitempty"`
	Content    []struct {
		Type  string          `json:"type"`
		Text  string          `json:"text,omitempty"`
		ID    string          `json:"id,omitempty"`
		Name  string          `json:"name,omitempty"`
		Input json.RawMessage `json:"input,omitempty"`
	} `json:"content"`
	Usage map[string]any `json:"usage,omitempty"`
}

// sanitizeToolSchema 递归移除 JSON Schema 组合关键字(oneOf/anyOf/allOf)。
// Anthropic 官方支持这些关键字,但不少兼容网关/中转站会直接拒绝(实测
// grok 中转站对带 oneOf 的工具 schema 返回 400)。组合约束对模型选参的
// 指导意义很小——properties 与 description 仍在;移除换取最大兼容性。
func sanitizeToolSchema(schema map[string]any) map[string]any {
	out := make(map[string]any, len(schema))
	for key, value := range schema {
		switch key {
		case "oneOf", "anyOf", "allOf":
			continue
		default:
			out[key] = sanitizeSchemaValue(value)
		}
	}
	return out
}

func sanitizeSchemaValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return sanitizeToolSchema(v)
	case []any:
		items := make([]any, 0, len(v))
		for _, item := range v {
			items = append(items, sanitizeSchemaValue(item))
		}
		return items
	default:
		return value
	}
}
