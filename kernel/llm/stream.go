package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

var errStreamDone = errors.New("stream completed")

const (
	maxStreamContentBytes = 8 << 20
	maxStreamToolArgBytes = 2 << 20
	maxStreamToolCalls    = 128
	maxSSEEventBytes      = 8 << 20
)

// CompleteStream performs one OpenAI-compatible streamed turn. When streaming
// is disabled it delegates to Complete, so callers can use the optional
// interface without duplicating configuration checks.
func (p *OpenAICompatibleProvider) CompleteStream(ctx context.Context, messages []ChatMessage, tools []ToolSpec, emit func(StreamDelta)) (result *Turn, err error) {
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
	if !cfg.Stream {
		return p.Complete(ctx, messages, tools)
	}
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
	switch normalizeWireAPI(cfg.WireAPI) {
	case "chat_completions":
		wd := newStreamWatchdog(ctx, cfg.TimeoutSeconds)
		defer wd.Stop()
		turn, err := p.completeChatStream(withStreamWatchdog(wd.Context(), wd), messages, tools, emit)
		return turn, wd.Err(err)
	case "responses":
		wd := newStreamWatchdog(ctx, cfg.TimeoutSeconds)
		defer wd.Stop()
		turn, err := p.completeResponsesStream(withStreamWatchdog(wd.Context(), wd), messages, tools, emit)
		return turn, wd.Err(err)
	case "anthropic_messages":
		return NewAnthropicProvider(cfg).CompleteStream(ctx, messages, tools, emit)
	case "google_generative":
		return NewGeminiProvider(cfg).CompleteStream(ctx, messages, tools, emit)
	default:
		return nil, fmt.Errorf("unsupported llm.wire_api %q", cfg.WireAPI)
	}
}

func (p *OpenAICompatibleProvider) completeChatStream(ctx context.Context, messages []ChatMessage, tools []ToolSpec, emit func(StreamDelta)) (*Turn, error) {
	cfg := p.Config
	payload := map[string]any{
		"model": strings.TrimSpace(cfg.Model), "messages": toolMessagesPayload(messages),
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	}
	if cfg.Temperature >= 0 {
		payload["temperature"] = cfg.Temperature
	}
	if cfg.StopSequencesJSON != "" {
		var values []string
		if json.Unmarshal([]byte(cfg.StopSequencesJSON), &values) == nil {
			payload["stop"] = values
		}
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
	applyReasoningEffort(payload, cfg, "chat_completions")
	resp, err := p.openStream(ctx, chatCompletionsURL(cfg.BaseURL), payload)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !responseIsEventStream(resp) {
		body, err := readBoundedResponse(resp.Body)
		if err != nil {
			return nil, err
		}
		turn, err := decodeChatTurn(body)
		if err == nil {
			err = validateStreamTurn(turn, "chat")
		}
		if err == nil && turn.Content != "" {
			emitText(emit, turn.Content)
		}
		return turn, err
	}

	turn := &Turn{}
	var calls []ToolCall
	var reasoning string
	refused := false
	terminated := false
	wd := streamWatchdogFromContext(ctx)
	err = readSSE(resp.Body, func(_ string, data string) error {
		if strings.TrimSpace(data) == "[DONE]" {
			wd.Touch()
			terminated = true
			return errStreamDone
		}
		var chunk struct {
			Model string         `json:"model"`
			Usage map[string]any `json:"usage"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
			Choices []struct {
				Index        int    `json:"index"`
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content          string `json:"content"`
					Refusal          string `json:"refusal"`
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return fmt.Errorf("decode chat stream event: %w", err)
		}
		if chunk.Error != nil {
			wd.Touch()
			terminated = true
			setFinishReason(turn, "error")
			markIncomplete(turn, firstNonEmptyString(chunk.Error.Message, "error"))
			return errStreamDone
		}
		progressed := false
		if chunk.Model != "" {
			turn.Model = chunk.Model
		}
		if chunk.Usage != nil {
			turn.Usage = chunk.Usage
			if len(chunk.Usage) > 0 {
				progressed = true
			}
		}
		for _, choice := range chunk.Choices {
			if choice.Index != 0 {
				continue
			}
			if choice.Delta.Refusal != "" {
				refused = true
				progressed = true
			}
			if choice.FinishReason != "" {
				progressed = true
				setFinishReason(turn, choice.FinishReason, "stop", "tool_calls", "function_call")
			}
			reasoningDelta := choice.Delta.ReasoningContent
			if reasoningDelta == "" {
				reasoningDelta = choice.Delta.Reasoning
			}
			if len(reasoning)+len(reasoningDelta) > maxStreamContentBytes {
				return errors.New("reasoning stream too large")
			}
			if reasoningDelta != "" {
				progressed = true
				reasoning += reasoningDelta
				emitThinking(emit, reasoningDelta)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			if choice.Delta.Content != "" {
				progressed = true
				if len(turn.Content)+len(choice.Delta.Content) > maxStreamContentBytes {
					return fmt.Errorf("chat stream content exceeds %d bytes", maxStreamContentBytes)
				}
				turn.Content += choice.Delta.Content
				emitText(emit, choice.Delta.Content)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			for _, delta := range choice.Delta.ToolCalls {
				if delta.Index < 0 || delta.Index >= maxStreamToolCalls {
					return fmt.Errorf("chat stream tool index %d is out of range", delta.Index)
				}
				for len(calls) <= delta.Index {
					calls = append(calls, ToolCall{})
				}
				call := &calls[delta.Index]
				if delta.ID != "" {
					progressed = true
					call.ID = delta.ID
				}
				if delta.Function.Name != "" {
					progressed = true
				}
				appendDistinctFragment(&call.Name, delta.Function.Name)
				if len(call.Arguments)+len(delta.Function.Arguments) > maxStreamToolArgBytes {
					return fmt.Errorf("chat stream tool arguments exceed %d bytes", maxStreamToolArgBytes)
				}
				call.Arguments += delta.Function.Arguments
				if delta.Function.Arguments != "" {
					progressed = true
					emitToolArgsDelta(emit, call.Name, delta.Function.Arguments)
					if ctx.Err() != nil {
						return ctx.Err()
					}
				}
			}
		}
		if progressed {
			wd.Touch()
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStreamDone) {
		markIncomplete(turn, "stream_error")
		return turn, err
	}
	if !terminated {
		markStreamEOF(turn)
	}
	if refused && !IsPolicyStop(turn.FinishReason) {
		setFinishReason(turn, "refusal")
	}
	// Empty slots and sparse indexes belong to the batch too. Retain them so
	// validation cannot execute a valid prefix after a malformed call vanished.
	turn.ToolCalls = append(turn.ToolCalls, calls...)
	if reasoning != "" {
		raw, _ := json.Marshal(map[string]any{"reasoning_content": reasoning})
		turn.Protocol = &ProtocolState{Format: "chat", Items: []json.RawMessage{raw}}
	}
	return turn, nil
}

func (p *OpenAICompatibleProvider) completeResponsesStream(ctx context.Context, messages []ChatMessage, tools []ToolSpec, emit func(StreamDelta)) (*Turn, error) {
	cfg := p.Config
	instructions, input := responsesToolInput(messages)
	payload := map[string]any{
		"model": strings.TrimSpace(cfg.Model), "input": input,
		"store": false, "include": []string{"reasoning.encrypted_content"},
		"stream": true,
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
	resp, err := p.openStream(ctx, responsesURL(cfg.BaseURL), payload)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !responseIsEventStream(resp) {
		body, err := readBoundedResponse(resp.Body)
		if err != nil {
			return nil, err
		}
		turn, err := decodeResponsesTurn(body)
		if err == nil {
			err = validateStreamTurn(turn, "responses")
		}
		if err == nil && turn.Content != "" {
			emitText(emit, turn.Content)
		}
		return turn, err
	}

	turn := &Turn{}
	builders := map[string]*ToolCall{}
	var order []string
	var completed *Turn
	var completedToolKeys map[string]bool
	var completedToolCallIDs map[string]int
	terminated := false
	refused := false
	wd := streamWatchdogFromContext(ctx)
	err = readSSE(resp.Body, func(eventName, data string) error {
		if strings.TrimSpace(data) == "[DONE]" {
			wd.Touch()
			return errStreamDone
		}
		var event struct {
			Type        string          `json:"type"`
			Delta       string          `json:"delta"`
			ItemID      string          `json:"item_id"`
			OutputIndex int             `json:"output_index"`
			Item        json.RawMessage `json:"item"`
			Response    json.RawMessage `json:"response"`
			Error       struct {
				Message string `json:"message"`
			} `json:"error"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			return fmt.Errorf("decode responses stream event: %w", err)
		}
		typ := firstNonEmptyString(event.Type, eventName)
		switch typ {
		case "response.refusal.delta", "response.refusal.done":
			refused = true
			wd.Touch()
		case "response.output_text.delta":
			if len(turn.Content)+len(event.Delta) > maxStreamContentBytes {
				return fmt.Errorf("responses stream content exceeds %d bytes", maxStreamContentBytes)
			}
			if event.Delta != "" {
				wd.Touch()
			}
			turn.Content += event.Delta
			emitText(emit, event.Delta)
			if ctx.Err() != nil {
				return ctx.Err()
			}
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta", "response.reasoning.delta":
			if event.Delta != "" {
				wd.Touch()
				emitThinking(emit, event.Delta)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
		case "response.content_part.delta":
			if event.Delta != "" {
				wd.Touch()
			}
		case "response.output_item.added":
			if len(bytes.TrimSpace(event.Item)) > 0 {
				wd.Touch()
			}
			if err := accumulateResponseTool(builders, &order, event.ItemID, event.OutputIndex, event.Item, false); err != nil {
				return err
			}
		case "response.function_call_arguments.delta":
			if event.OutputIndex < 0 || event.OutputIndex >= maxStreamToolCalls {
				return fmt.Errorf("responses stream tool index %d is out of range", event.OutputIndex)
			}
			key := responseToolKey(event.ItemID, event.OutputIndex)
			call := ensureResponseTool(builders, &order, key)
			if call == nil {
				return fmt.Errorf("responses stream exceeds %d tool calls", maxStreamToolCalls)
			}
			if len(call.Arguments)+len(event.Delta) > maxStreamToolArgBytes {
				return fmt.Errorf("responses stream tool arguments exceed %d bytes", maxStreamToolArgBytes)
			}
			call.Arguments += event.Delta
			if event.Delta != "" {
				wd.Touch()
				emitToolArgsDelta(emit, call.Name, event.Delta)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
		case "response.output_item.done":
			if len(bytes.TrimSpace(event.Item)) > 0 {
				wd.Touch()
			}
			if err := accumulateResponseTool(builders, &order, event.ItemID, event.OutputIndex, event.Item, true); err != nil {
				return err
			}
		case "response.completed", "response.incomplete", "response.failed", "response.cancelled":
			wd.Touch()
			terminated = true
			if len(event.Response) > 0 {
				parsed, err := decodeResponsesTurn(event.Response)
				if err != nil {
					return err
				}
				completed = parsed
				var snapshot responsesToolResponse
				if err := json.Unmarshal(event.Response, &snapshot); err != nil {
					return fmt.Errorf("decode responses stream snapshot: %w", err)
				}
				completedToolKeys = make(map[string]bool)
				completedToolCallIDs = make(map[string]int)
				for index, item := range snapshot.Output {
					if item.Type == "function_call" {
						completedToolKeys[responseToolKey(item.ID, index)] = true
						// Some OpenAI-compatible Responses gateways use the
						// function call ID in the terminal snapshot's `id` field,
						// while the streaming `output_item.added` event uses the
						// output item ID. The call_id is the stable identifier that
						// both representations share, so retain it as an alias when
						// checking that every streamed call reached the terminal
						// snapshot.
						if strings.TrimSpace(item.CallID) != "" {
							completedToolCallIDs[item.CallID]++
						}
					}
				}
				if err := validateStreamTurn(completed, "responses"); err != nil {
					return err
				}
			}
			if completed == nil {
				completed = &Turn{}
			}
			status := strings.TrimPrefix(typ, "response.")
			if completed.FinishReason == "" {
				setFinishReason(completed, status, "completed")
			}
			if status != "completed" && !completed.Incomplete {
				markIncomplete(completed, status)
			}
			return errStreamDone
		case "error":
			wd.Touch()
			terminated = true
			setFinishReason(turn, "error")
			markIncomplete(turn, firstNonEmptyString(event.Error.Message, event.Message, "error"))
			return errStreamDone
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStreamDone) {
		markIncomplete(turn, "stream_error")
		return turn, err
	}
	if completed != nil {
		turn.Protocol = cloneProtocol(completed.Protocol)
		turn.Model = completed.Model
		turn.Usage = completed.Usage
		turn.ToolCalls = completed.ToolCalls
		turn.FinishReason = completed.FinishReason
		turn.Incomplete = completed.Incomplete
		turn.IncompleteReason = completed.IncompleteReason
		if turn.Content == "" {
			turn.Content = completed.Content
			emitText(emit, completed.Content)
		}
	}
	if !terminated {
		markStreamEOF(turn)
	}
	if refused && !IsPolicyStop(turn.IncompleteReason) && !IsPolicyStop(turn.FinishReason) {
		setFinishReason(turn, "refusal")
	}
	if completedToolKeys != nil {
		for _, key := range order {
			call := builders[key]
			matched := completedToolKeys[key]
			if call != nil && strings.TrimSpace(call.ID) != "" && completedToolCallIDs[call.ID] > 0 {
				// Consume aliases one-to-one so a malformed stream with two
				// builders sharing one call_id cannot hide a missing call.
				matched = true
				completedToolCallIDs[call.ID]--
			}
			if !matched {
				if call == nil {
					continue
				}
				turn.ToolCalls = append(turn.ToolCalls, *call)
				if !turn.Incomplete {
					markIncomplete(turn, "missing_terminal_tool_call")
				}
			}
		}
	} else {
		for _, key := range order {
			if call := builders[key]; call != nil {
				turn.ToolCalls = append(turn.ToolCalls, *call)
			}
		}
	}
	return turn, nil
}

func (p *OpenAICompatibleProvider) openStream(ctx context.Context, endpoint string, payload map[string]any) (*http.Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if key := strings.TrimSpace(p.Config.APIKey); key != "" {
		setProviderAuthHeader(req.Header, p.Config.Provider, key)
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
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, &HTTPFailure{Status: resp.StatusCode, Detail: strings.TrimSpace(string(body))}
	}
	if w := streamWatchdogFromContext(ctx); w != nil {
		w.Touch()
		if !responseIsEventStream(resp) {
			resp.Body = struct {
				io.Reader
				io.Closer
			}{Reader: w.WrapReader(resp.Body), Closer: resp.Body}
		}
	}
	markResponseStarted(ctx)
	return resp, nil
}

func readSSE(reader io.Reader, handle func(event, data string) error) error {
	return readSSEBounded(reader, maxSSEEventBytes, handle)
}

func readSSEBounded(reader io.Reader, maxEventBytes int, handle func(event, data string) error) error {
	if maxEventBytes <= 0 {
		maxEventBytes = maxSSEEventBytes
	}
	scanner := bufio.NewScanner(reader)
	maxLineBytes := max(maxEventBytes+len("data: "), 64*1024)
	scanner.Buffer(make([]byte, min(64*1024, maxLineBytes)), maxLineBytes)
	var event string
	var data strings.Builder
	hasData := false
	dispatch := func() error {
		if !hasData {
			event = ""
			return nil
		}
		value := data.String()
		name := event
		event = ""
		data.Reset()
		hasData = false
		return handle(name, value)
	}
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if err := dispatch(); err != nil {
				return err
			}
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "event:"):
			name := strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			if len(name) > maxEventBytes || len(name) > maxEventBytes-data.Len() {
				return fmt.Errorf("sse event exceeds %d bytes", maxEventBytes)
			}
			event = name
		case strings.HasPrefix(line, "data:"):
			payload := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
			sep := 0
			if hasData {
				sep = 1
			}
			if len(payload)+sep > maxEventBytes-data.Len()-len(event) {
				return fmt.Errorf("sse event exceeds %d bytes", maxEventBytes)
			}
			if hasData {
				data.WriteByte('\n')
			}
			data.WriteString(payload)
			hasData = true
		}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("sse event exceeds %d bytes: %w", maxEventBytes, err)
		}
		return err
	}
	return dispatch()
}

func readBoundedResponse(reader io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(reader, 4<<20))
}

func validateStreamTurn(turn *Turn, provider string) error {
	if len(turn.Content) > maxStreamContentBytes {
		return fmt.Errorf("%s stream content exceeds %d bytes", provider, maxStreamContentBytes)
	}
	if len(turn.ToolCalls) > maxStreamToolCalls {
		return fmt.Errorf("%s stream exceeds %d tool calls", provider, maxStreamToolCalls)
	}
	for _, call := range turn.ToolCalls {
		if len(call.Arguments) > maxStreamToolArgBytes {
			return fmt.Errorf("%s stream tool arguments exceed %d bytes", provider, maxStreamToolArgBytes)
		}
	}
	return nil
}

func isEventStream(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

func emitText(emit func(StreamDelta), content string) {
	if emit != nil && content != "" {
		emit(StreamDelta{Content: content})
	}
}

func emitThinking(emit func(StreamDelta), thinking string) {
	if emit != nil && thinking != "" {
		emit(StreamDelta{Thinking: thinking})
	}
}

func emitToolArgsDelta(emit func(StreamDelta), toolName, delta string) {
	if emit != nil && delta != "" {
		emit(StreamDelta{ToolName: toolName, ToolArgsDelta: delta})
	}
}

func appendDistinctFragment(target *string, fragment string) {
	if target == nil || fragment == "" {
		return
	}
	if *target == "" {
		*target = fragment
		return
	}
	if *target != fragment && !strings.HasSuffix(*target, fragment) {
		*target += fragment
	}
}

func responseToolKey(itemID string, index int) string {
	if strings.TrimSpace(itemID) != "" {
		return itemID
	}
	return "index:" + strconv.Itoa(index)
}

func ensureResponseTool(builders map[string]*ToolCall, order *[]string, key string) *ToolCall {
	if call := builders[key]; call != nil {
		return call
	}
	if len(builders) >= maxStreamToolCalls {
		return nil
	}
	call := &ToolCall{}
	builders[key] = call
	*order = append(*order, key)
	return call
}

func accumulateResponseTool(builders map[string]*ToolCall, order *[]string, itemID string, index int, raw json.RawMessage, replace bool) error {
	if len(raw) == 0 {
		return nil
	}
	var item struct {
		Type      string `json:"type"`
		ID        string `json:"id"`
		CallID    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decode responses stream tool item: %w", err)
	}
	if item.Type != "function_call" {
		return nil
	}
	if len(item.Arguments) > maxStreamToolArgBytes {
		return fmt.Errorf("responses stream tool arguments exceed %d bytes", maxStreamToolArgBytes)
	}
	if index < 0 || index >= maxStreamToolCalls {
		return fmt.Errorf("responses stream tool index %d is out of range", index)
	}
	key := responseToolKey(firstNonEmptyString(itemID, item.ID), index)
	call := ensureResponseTool(builders, order, key)
	if call == nil {
		return fmt.Errorf("responses stream exceeds %d tool calls", maxStreamToolCalls)
	}
	call.ID = firstNonEmptyString(item.CallID, call.ID)
	call.Name = firstNonEmptyString(item.Name, call.Name)
	if replace && item.Arguments != "" {
		call.Arguments = item.Arguments
	} else if item.Arguments != "" && call.Arguments == "" {
		call.Arguments = item.Arguments
	}
	return nil
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
