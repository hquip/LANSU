package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

func (p *AnthropicProvider) CompleteStream(ctx context.Context, messages []ChatMessage, tools []ToolSpec, emit func(StreamDelta)) (result *Turn, err error) {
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
	if !p.Config.Stream {
		return p.Complete(ctx, messages, tools)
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
	wd := newStreamWatchdog(ctx, p.Config.TimeoutSeconds)
	defer wd.Stop()
	ctx = withStreamWatchdog(wd.Context(), wd)
	payload := anthropicPayload(p.Config, messages, tools)
	payload["stream"] = true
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
	req.Header.Set("accept", "text/event-stream")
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
	resp, err := gatedClient(client).Do(req)
	if err != nil {
		return nil, wd.Err(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, &HTTPFailure{Status: resp.StatusCode, Detail: strings.TrimSpace(string(body))}
	}
	wd.Touch()
	markResponseStarted(ctx)
	if !responseIsEventStream(resp) {
		body, err := readBoundedResponse(wd.WrapReader(resp.Body))
		if err != nil {
			return nil, wd.Err(err)
		}
		turn, err := decodeAnthropicTurn(body)
		if err == nil {
			err = validateStreamTurn(turn, "anthropic")
		}
		if err == nil && turn.Content != "" {
			emitText(emit, turn.Content)
		}
		return turn, err
	}

	turn := &Turn{}
	blocks := map[int]*anthropicStreamBlock{}
	opaqueBytes := 0
	terminated := false
	sawMessageStart := false
	err = readSSE(resp.Body, func(eventName, data string) error {
		var event struct {
			Type    string `json:"type"`
			Index   int    `json:"index"`
			Message struct {
				Model      string         `json:"model"`
				StopReason string         `json:"stop_reason"`
				Usage      map[string]any `json:"usage"`
			} `json:"message"`
			ContentBlock struct {
				Type      string          `json:"type"`
				Thinking  string          `json:"thinking"`
				Signature string          `json:"signature"`
				Data      string          `json:"data"`
				Text      string          `json:"text"`
				ID        string          `json:"id"`
				Name      string          `json:"name"`
				Input     json.RawMessage `json:"input"`
			} `json:"content_block"`
			Delta struct {
				Type        string `json:"type"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				Text        string `json:"text"`
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Usage map[string]any `json:"usage"`
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			return fmt.Errorf("decode anthropic stream event: %w", err)
		}
		typ := firstNonEmptyString(event.Type, eventName)
		if event.Index < 0 || event.Index >= maxStreamToolCalls {
			return fmt.Errorf("anthropic stream block index %d is out of range", event.Index)
		}
		progressed := false
		switch typ {
		case "message_start":
			if !sawMessageStart {
				sawMessageStart = true
				progressed = true
			}
			turn.Model = event.Message.Model
			setFinishReason(turn, event.Message.StopReason, "end_turn", "tool_use", "stop_sequence")
			turn.Usage = mergeUsage(turn.Usage, event.Message.Usage)
		case "content_block_start":
			opaqueBytes += len(event.ContentBlock.Thinking) + len(event.ContentBlock.Signature) + len(event.ContentBlock.Data)
			if opaqueBytes > maxStreamContentBytes {
				return errors.New("anthropic opaque state exceeds limit")
			}
			block := ensureAnthropicBlock(blocks, event.Index)
			if (block.Type == "" && event.ContentBlock.Type != "") ||
				event.ContentBlock.Text != "" ||
				event.ContentBlock.Thinking != "" ||
				event.ContentBlock.Signature != "" ||
				event.ContentBlock.Data != "" ||
				len(event.ContentBlock.Input) > 0 {
				progressed = true
			}
			block.Type = event.ContentBlock.Type
			if block.Type == "" {
				markIncomplete(turn, "missing_stream_block_type")
			}
			block.ID = event.ContentBlock.ID
			block.Name = event.ContentBlock.Name
			block.Thinking = event.ContentBlock.Thinking
			block.Signature = event.ContentBlock.Signature
			block.Data = event.ContentBlock.Data
			if event.ContentBlock.Thinking != "" {
				emitThinking(emit, event.ContentBlock.Thinking)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			if event.ContentBlock.Text != "" {
				if len(turn.Content)+len(event.ContentBlock.Text) > maxStreamContentBytes {
					return fmt.Errorf("anthropic stream content exceeds %d bytes", maxStreamContentBytes)
				}
				block.Text += event.ContentBlock.Text
				turn.Content += event.ContentBlock.Text
				emitText(emit, event.ContentBlock.Text)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			if len(event.ContentBlock.Input) > maxStreamToolArgBytes {
				return fmt.Errorf("anthropic stream tool arguments exceed %d bytes", maxStreamToolArgBytes)
			}
			block.Arguments = string(event.ContentBlock.Input)
		case "content_block_delta":
			opaqueBytes += len(event.Delta.Thinking) + len(event.Delta.Signature)
			if opaqueBytes > maxStreamContentBytes {
				return errors.New("anthropic opaque state exceeds limit")
			}
			block := ensureAnthropicBlock(blocks, event.Index)
			switch event.Delta.Type {
			case "text_delta":
				if len(turn.Content)+len(event.Delta.Text) > maxStreamContentBytes {
					return fmt.Errorf("anthropic stream content exceeds %d bytes", maxStreamContentBytes)
				}
				if event.Delta.Text != "" {
					progressed = true
				}
				block.Text += event.Delta.Text
				turn.Content += event.Delta.Text
				emitText(emit, event.Delta.Text)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			case "thinking_delta":
				if len(block.Thinking)+len(event.Delta.Thinking) > maxStreamContentBytes {
					return errors.New("thinking stream too large")
				}
				if event.Delta.Thinking != "" {
					progressed = true
					block.Thinking += event.Delta.Thinking
					emitThinking(emit, event.Delta.Thinking)
					if ctx.Err() != nil {
						return ctx.Err()
					}
				}
			case "signature_delta":
				if len(block.Signature)+len(event.Delta.Signature) > maxStreamContentBytes {
					return errors.New("signature stream too large")
				}
				if event.Delta.Signature != "" {
					progressed = true
				}
				block.Signature += event.Delta.Signature
			case "input_json_delta":
				// Native streams start tool blocks with input={} and then send the
				// real arguments as deltas. Ignore empty deltas so zero-argument
				// tool calls preserve their initial "{}" JSON object.
				if event.Delta.PartialJSON == "" {
					break
				}
				if !block.HasArgumentDelta {
					block.Arguments = ""
					block.HasArgumentDelta = true
				}
				if len(block.Arguments)+len(event.Delta.PartialJSON) > maxStreamToolArgBytes {
					return fmt.Errorf("anthropic stream tool arguments exceed %d bytes", maxStreamToolArgBytes)
				}
				block.Arguments += event.Delta.PartialJSON
				progressed = true
				emitToolArgsDelta(emit, block.Name, event.Delta.PartialJSON)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
		case "message_delta":
			if event.Delta.StopReason != "" || len(event.Usage) > 0 {
				progressed = true
			}
			turn.Usage = mergeUsage(turn.Usage, event.Usage)
			setFinishReason(turn, event.Delta.StopReason, "end_turn", "tool_use", "stop_sequence")
		case "message_stop":
			wd.Touch()
			terminated = true
			return errStreamDone
		case "error":
			wd.Touch()
			terminated = true
			setFinishReason(turn, "error")
			markIncomplete(turn, firstNonEmptyString(event.Error.Message, "error"))
			return errStreamDone
		}
		if progressed {
			wd.Touch()
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStreamDone) {
		markIncomplete(turn, "stream_error")
		return turn, wd.Err(err)
	}
	if !terminated {
		markStreamEOF(turn)
	}
	indexes := make([]int, 0, len(blocks))
	for index := range blocks {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	turn.Protocol = &ProtocolState{Format: "anthropic"}
	for _, index := range indexes {
		block := blocks[index]
		var wire map[string]any
		switch block.Type {
		case "text":
			if block.Text != "" {
				wire = map[string]any{"type": "text", "text": block.Text}
			}
		case "thinking":
			if block.Signature != "" {
				wire = map[string]any{"type": "thinking", "thinking": block.Thinking, "signature": block.Signature}
			}
		case "redacted_thinking":
			wire = map[string]any{"type": "redacted_thinking", "data": block.Data}
		case "tool_use":
			var input any = map[string]any{}
			if strings.TrimSpace(block.Arguments) != "" && json.Valid([]byte(block.Arguments)) {
				input = json.RawMessage(block.Arguments)
			}
			wire = map[string]any{"type": "tool_use", "id": block.ID, "name": block.Name, "input": input}
		default:
			markIncomplete(turn, "unsupported_stream_block")
		}
		if wire != nil {
			raw, e := json.Marshal(wire)
			if e != nil {
				return nil, e
			}
			turn.Protocol.Items = append(turn.Protocol.Items, raw)
		}
		if block.Type == "tool_use" || block.HasArgumentDelta {
			turn.ToolCalls = append(turn.ToolCalls, ToolCall{ID: block.ID, Name: block.Name, Arguments: block.Arguments})
		}
	}
	return turn, nil
}

type anthropicStreamBlock struct {
	Thinking, Signature, Data string
	Type                      string
	Text                      string
	ID                        string
	Name                      string
	Arguments                 string
	HasArgumentDelta          bool
}

func ensureAnthropicBlock(blocks map[int]*anthropicStreamBlock, index int) *anthropicStreamBlock {
	if block := blocks[index]; block != nil {
		return block
	}
	block := &anthropicStreamBlock{}
	blocks[index] = block
	return block
}

func mergeUsage(base, add map[string]any) map[string]any {
	if len(add) == 0 {
		return base
	}
	if base == nil {
		base = map[string]any{}
	}
	for key, value := range add {
		if existing, exists := base[key]; exists && isZeroNumeric(value) && !isZeroNumeric(existing) {
			continue
		}
		base[key] = value
	}
	return base
}

func isZeroNumeric(v any) bool {
	switch n := v.(type) {
	case int:
		return n == 0
	case int64:
		return n == 0
	case float64:
		return n == 0
	case json.Number:
		f, err := n.Float64()
		return err == nil && f == 0
	}
	return false
}
