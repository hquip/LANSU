package llm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"xbai/config"
)

const (
	defaultGeminiBaseURL = "https://generativelanguage.googleapis.com/v1beta"
	maxGeminiToolCalls   = 128
)

// GeminiProvider speaks Google's GenerateContent API directly. Gemini's
// function-call schema is close enough to the internal ToolCall contract that
// the agent loop can remain provider-neutral.
type GeminiProvider struct {
	Config config.LLMConfig
	Client *http.Client
}

func NewGeminiProvider(cfg config.LLMConfig) *GeminiProvider {
	cfg.Provider = "google"
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultGeminiBaseURL
	}
	return &GeminiProvider{Config: cfg}
}

func (p *GeminiProvider) Complete(ctx context.Context, messages []ChatMessage, tools []ToolSpec) (result *Turn, err error) {
	defer func() {
		if p != nil {
			bindProtocol(result, p.Config)
		}
	}()
	if p == nil {
		return nil, errors.New("gemini provider is nil")
	}
	if ov := TurnOverrideFrom(ctx); !ov.Empty() {
		cp := *p
		cp.Config = ApplyTurnOverride(p.Config, ov)
		p = &cp
	}
	messages = filterProtocol(messages, p.Config)
	if err := validateGeminiRequest(p.Config, messages); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, resolveCompleteTimeout(p.Config.TimeoutSeconds))
	defer cancel()
	body, err := json.Marshal(geminiPayload(p.Config, messages, tools))
	if err != nil {
		return nil, err
	}
	respBody, status, err := p.do(ctx, geminiEndpoint(p.Config.BaseURL, p.Config.Model, false), body, false)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, &HTTPFailure{Status: status, Detail: strings.TrimSpace(string(respBody))}
	}
	return decodeGeminiTurn(respBody)
}

func (p *GeminiProvider) CompleteStream(ctx context.Context, messages []ChatMessage, tools []ToolSpec, emit func(StreamDelta)) (result *Turn, err error) {
	defer func() {
		if p != nil {
			bindProtocol(result, p.Config)
		}
	}()
	if p == nil {
		return nil, errors.New("gemini provider is nil")
	}
	if !p.Config.Stream {
		return p.Complete(ctx, messages, tools)
	}
	if ov := TurnOverrideFrom(ctx); !ov.Empty() {
		cp := *p
		cp.Config = ApplyTurnOverride(p.Config, ov)
		p = &cp
	}
	messages = filterProtocol(messages, p.Config)
	if err := validateGeminiRequest(p.Config, messages); err != nil {
		return nil, err
	}
	wd := newStreamWatchdog(ctx, p.Config.TimeoutSeconds)
	defer wd.Stop()
	ctx = withStreamWatchdog(wd.Context(), wd)
	body, err := json.Marshal(geminiPayload(p.Config, messages, tools))
	if err != nil {
		return nil, err
	}
	endpoint := geminiEndpoint(p.Config.BaseURL, p.Config.Model, true)
	resp, err := p.openStream(ctx, endpoint, body)
	if err != nil {
		return nil, wd.Err(err)
	}
	defer resp.Body.Close()
	if !responseIsEventStream(resp) {
		responseBody, readErr := readBoundedResponse(wd.WrapReader(resp.Body))
		if readErr != nil {
			return nil, wd.Err(readErr)
		}
		turn, decodeErr := decodeGeminiTurn(responseBody)
		if decodeErr == nil {
			decodeErr = validateStreamTurn(turn, "gemini")
		}
		if decodeErr == nil && turn.Content != "" {
			emitText(emit, turn.Content)
		}
		return turn, decodeErr
	}

	turn := &Turn{}
	var calls []ToolCall
	err = readSSE(resp.Body, func(_ string, data string) error {
		var chunk geminiResponse
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return fmt.Errorf("decode gemini stream event: %w", err)
		}
		if chunk.Error != nil {
			wd.Touch()
			setFinishReason(turn, "error")
			markIncomplete(turn, firstNonEmptyString(chunk.Error.Message, "error"))
			return errStreamDone
		}
		if geminiChunkHasProgress(chunk) {
			wd.Touch()
		}
		if chunk.ModelVersion != "" {
			turn.Model = chunk.ModelVersion
		}
		setFinishReason(turn, chunk.PromptFeedback.BlockReason)
		turn.Usage = mergeUsage(turn.Usage, chunk.UsageMetadata)
		if err := appendGeminiCandidates(turn, &calls, chunk.Candidates, emit); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStreamDone) {
		markIncomplete(turn, "stream_error")
		return turn, wd.Err(err)
	}
	if turn.FinishReason == "" {
		markStreamEOF(turn)
	}
	turn.ToolCalls = append(turn.ToolCalls, calls...)
	return turn, nil
}

func geminiChunkHasProgress(chunk geminiResponse) bool {
	if chunk.PromptFeedback.BlockReason != "" || len(chunk.UsageMetadata) > 0 {
		return true
	}
	for _, candidate := range chunk.Candidates {
		if candidate.Index != 0 {
			continue
		}
		if candidate.FinishReason != "" {
			return true
		}
		for _, part := range candidate.Content.Parts {
			if part.Text != "" || part.ThoughtSignature != "" || part.FunctionCall != nil {
				return true
			}
		}
	}
	return false
}

func validateGeminiRequest(cfg config.LLMConfig, messages []ChatMessage) error {
	if strings.TrimSpace(cfg.Model) == "" {
		return errors.New("llm.model empty")
	}
	if len(messages) == 0 {
		return errors.New("messages empty")
	}
	return ValidateChatImages(messages)
}

func geminiPayload(cfg config.LLMConfig, messages []ChatMessage, tools []ToolSpec) map[string]any {
	system, contents := geminiContents(filterProtocol(messages, cfg))
	payload := map[string]any{"contents": contents}
	if system != "" {
		payload["systemInstruction"] = map[string]any{"parts": []map[string]any{{"text": system}}}
	}
	if len(tools) > 0 {
		declarations := make([]map[string]any, 0, len(tools))
		for _, tool := range tools {
			parameters := tool.Parameters
			if parameters == nil {
				parameters = emptySchema()
			}
			declarations = append(declarations, map[string]any{"name": tool.Name, "description": tool.Description, "parameters": parameters})
		}
		payload["tools"] = []any{map[string]any{"functionDeclarations": declarations}}
	}
	generation := map[string]any{}
	if cfg.Temperature >= 0 {
		generation["temperature"] = cfg.Temperature
	}
	if cfg.MaxTokens > 0 {
		generation["maxOutputTokens"] = cfg.MaxTokens
	}
	thinkingType := strings.ToLower(strings.TrimSpace(cfg.ThinkingType))
	if thinkingType == "disabled" || thinkingType == "off" {
		generation["thinkingConfig"] = map[string]any{"thinkingBudget": 0}
	}
	if len(generation) > 0 {
		payload["generationConfig"] = generation
	}
	return payload
}

func geminiContents(messages []ChatMessage) (string, []map[string]any) {
	var system []string
	contents := make([]map[string]any, 0, len(messages))
	functionNames := make(map[string]string)
	appendContent := func(role string, parts []map[string]any) {
		if len(parts) == 0 {
			return
		}
		if len(contents) > 0 && contents[len(contents)-1]["role"] == role {
			if existing, ok := contents[len(contents)-1]["parts"].([]map[string]any); ok {
				contents[len(contents)-1]["parts"] = append(existing, parts...)
				return
			}
		}
		contents = append(contents, map[string]any{"role": role, "parts": parts})
	}
	for _, message := range messages {
		switch message.Role {
		case "system":
			if strings.TrimSpace(message.Content) != "" {
				system = append(system, message.Content)
			}
		case "user":
			parts := []map[string]any{{"text": message.Content}}
			for _, picture := range message.Images {
				parts = append(parts, map[string]any{"inlineData": map[string]any{"mimeType": picture.MIME, "data": base64.StdEncoding.EncodeToString(picture.Data)}})
			}
			appendContent("user", parts)
		case "assistant":
			for _, call := range message.ToolCalls {
				functionNames[call.ID] = call.Name
			}
			if items := replayProtocol(message, "gemini"); len(items) > 0 {
				appendContent("model", items)
				continue
			}
			parts := make([]map[string]any, 0, len(message.ToolCalls)+1)
			if strings.TrimSpace(message.Content) != "" {
				parts = append(parts, map[string]any{"text": message.Content})
			}
			for _, call := range message.ToolCalls {
				var args map[string]any
				if json.Unmarshal([]byte(call.Arguments), &args) != nil || args == nil {
					args = map[string]any{}
				}
				parts = append(parts, map[string]any{"functionCall": map[string]any{"name": call.Name, "args": args}})
				if call.ID != "" {
					functionNames[call.ID] = call.Name
				}
			}
			appendContent("model", parts)
		case "tool":
			// Gemini functionResponse.response must be a JSON object (protobuf Struct).
			// Arrays, primitives, and null must be wrapped instead of sent raw.
			var response map[string]any
			if json.Unmarshal([]byte(message.Content), &response) != nil || response == nil {
				response = map[string]any{"result": message.Content}
			}
			name := functionNames[message.ToolCallID]
			if name == "" {
				name = "tool"
			}
			appendContent("user", []map[string]any{{"functionResponse": map[string]any{"name": name, "response": response}}})
		}
	}
	return strings.Join(system, "\n\n"), contents
}

type geminiResponse struct {
	Candidates     []geminiCandidate `json:"candidates,omitempty"`
	ModelVersion   string            `json:"modelVersion,omitempty"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	UsageMetadata map[string]any `json:"usageMetadata,omitempty"`
	Error         *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type geminiCandidate struct {
	Index        int    `json:"index"`
	FinishReason string `json:"finishReason"`
	Content      struct {
		Parts []struct {
			Text             string `json:"text,omitempty"`
			Thought          bool   `json:"thought,omitempty"`
			ThoughtSignature string `json:"thoughtSignature,omitempty"`
			FunctionCall     *struct {
				ID   string          `json:"id"`
				Name string          `json:"name"`
				Args json.RawMessage `json:"args"`
			} `json:"functionCall,omitempty"`
		} `json:"parts"`
	} `json:"content"`
}

func decodeGeminiTurn(body []byte) (*Turn, error) {
	var response geminiResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("decode gemini response: %w", err)
	}
	if response.Error != nil {
		return nil, fmt.Errorf("gemini response failed: %s", firstNonEmptyString(response.Error.Message, "unknown error"))
	}
	turn := &Turn{Model: response.ModelVersion, Usage: response.UsageMetadata}
	setFinishReason(turn, response.PromptFeedback.BlockReason)
	var calls []ToolCall
	if err := appendGeminiCandidates(turn, &calls, response.Candidates, nil); err != nil {
		return nil, err
	}
	turn.ToolCalls = append(turn.ToolCalls, calls...)
	return turn, nil
}

func appendGeminiCandidates(turn *Turn, calls *[]ToolCall, candidates []geminiCandidate, emit func(StreamDelta)) error {
	priorCallCount := 0
	if calls != nil {
		priorCallCount = len(*calls)
	}
	for _, candidate := range candidates {
		if candidate.Index != 0 {
			continue
		}
		setFinishReason(turn, candidate.FinishReason, "STOP")
		for _, part := range candidate.Content.Parts {
			if turn.Protocol == nil {
				turn.Protocol = &ProtocolState{Format: "gemini"}
			}
			raw, _ := json.Marshal(part)
			if turn.Protocol.bytes+len(raw) > maxStreamContentBytes {
				return fmt.Errorf("gemini protocol state exceeds limit")
			}
			turn.Protocol.bytes += len(raw)
			turn.Protocol.Items = append(turn.Protocol.Items, raw)
			if part.Text != "" {
				if part.Thought {
					emitThinking(emit, part.Text)
				} else {
					if len(turn.Content)+len(part.Text) > maxStreamContentBytes {
						return fmt.Errorf("gemini content exceeds %d bytes", maxStreamContentBytes)
					}
					turn.Content += part.Text
					emitText(emit, part.Text)
				}
			}
			if part.FunctionCall != nil {
				if calls == nil {
					return errors.New("gemini tool call accumulator is nil")
				}
				if len(*calls) >= maxGeminiToolCalls {
					return fmt.Errorf("gemini response exceeds %d tool calls", maxGeminiToolCalls)
				}
				args := part.FunctionCall.Args
				if len(args) > maxStreamToolArgBytes {
					return fmt.Errorf("gemini tool arguments exceed %d bytes", maxStreamToolArgBytes)
				}
				duplicate := false
				// Some streams repeat cumulative calls in later chunks. Never
				// deduplicate calls from this chunk: repeated native IDs must reach
				// the batch validator, including in non-streamed responses.
				for _, existing := range (*calls)[:priorCallCount] {
					if existing.Name == part.FunctionCall.Name && existing.Arguments == string(args) && (part.FunctionCall.ID == "" || existing.ID == part.FunctionCall.ID) {
						duplicate = true
						break
					}
				}
				if duplicate {
					turn.Protocol.Items = turn.Protocol.Items[:len(turn.Protocol.Items)-1]
					turn.Protocol.bytes -= len(raw)
					// A cumulative chunk can add the signature to a previously
					// complete call. Keep one call and retain its later signature.
					if part.ThoughtSignature != "" {
						for i, prior := range turn.Protocol.Items {
							var item map[string]json.RawMessage
							if json.Unmarshal(prior, &item) != nil {
								continue
							}
							var call struct {
								ID, Name string
								Args     json.RawMessage
							}
							if json.Unmarshal(item["functionCall"], &call) == nil && call.Name == part.FunctionCall.Name && string(call.Args) == string(args) && (part.FunctionCall.ID == "" || call.ID == part.FunctionCall.ID) {
								sig, _ := json.Marshal(part.ThoughtSignature)
								item["thoughtSignature"] = sig
								updated, _ := json.Marshal(item)
								turn.Protocol.bytes += len(updated) - len(prior)
								if turn.Protocol.bytes > maxStreamContentBytes {
									return fmt.Errorf("gemini protocol state exceeds limit")
								}
								turn.Protocol.Items[i] = updated
								break
							}
						}
					}
				}
				if !duplicate {
					id := firstNonEmptyString(part.FunctionCall.ID, fmt.Sprintf("gemini-call-%d", len(*calls)+1))
					*calls = append(*calls, ToolCall{ID: id, Name: part.FunctionCall.Name, Arguments: string(args)})
				}
			}
		}
	}
	return nil
}

func geminiEndpoint(baseURL, model string, stream bool) string {
	baseURL = strings.TrimSpace(baseURL)
	u, err := url.Parse(baseURL)
	if err != nil || u == nil || u.Host == "" {
		baseURL = strings.TrimRight(baseURL, "/")
		if stream {
			return baseURL + "/models/" + url.PathEscape(strings.TrimSpace(model)) + ":streamGenerateContent?alt=sse"
		}
		return baseURL + "/models/" + url.PathEscape(strings.TrimSpace(model)) + ":generateContent"
	}
	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, ":generateContent") && !strings.HasSuffix(path, ":streamGenerateContent") {
		method := ":generateContent"
		if stream {
			method = ":streamGenerateContent"
		}
		path += "/models/" + url.PathEscape(strings.TrimSpace(model)) + method
	}
	u.Path = path
	if stream {
		query := u.Query()
		query.Set("alt", "sse")
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (p *GeminiProvider) do(ctx context.Context, endpoint string, body []byte, stream bool) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	}
	if key := strings.TrimSpace(p.Config.APIKey); key != "" {
		req.Header.Set("x-goog-api-key", key)
	}
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	return doRequestWithRetryClient(ctx, client, req, transportAttempts(p.Config))
}

func (p *GeminiProvider) openStream(ctx context.Context, endpoint string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if key := strings.TrimSpace(p.Config.APIKey); key != "" {
		req.Header.Set("x-goog-api-key", key)
	}
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := gatedClient(client).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, &HTTPFailure{Status: resp.StatusCode, Detail: strings.TrimSpace(string(responseBody))}
	}
	markResponseStarted(ctx)
	return resp, nil
}
