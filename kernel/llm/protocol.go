package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"xbai/config"
)

// ProtocolState retains opaque provider content, including signed/encrypted
// reasoning. It is persisted privately, never emitted as display text.
type ProtocolState struct {
	bytes       int
	Format      string            `json:"format"`
	Origin      string            `json:"origin,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Items       []json.RawMessage `json:"items"`
}

func AssistantMessage(t *Turn) ChatMessage {
	if t == nil {
		return ChatMessage{Role: "assistant"}
	}
	return ChatMessage{State: t.State, Role: "assistant", Content: t.Content, ToolCalls: append([]ToolCall(nil), t.ToolCalls...), Protocol: cloneProtocol(t.Protocol)}
}

func cloneProtocol(p *ProtocolState) *ProtocolState {
	if p == nil {
		return nil
	}
	out := *p
	out.Items = make([]json.RawMessage, len(p.Items))
	for i := range p.Items {
		out.Items[i] = append(json.RawMessage(nil), p.Items[i]...)
	}
	return &out
}

// SanitizeProtocol discards opaque state if redaction changed either its
// visible message or raw blocks. Signed blocks must never be edited in place.
func SanitizeProtocol(m *ChatMessage, redact func(string) string) {
	if m.Protocol == nil {
		return
	}
	if m.Protocol.Fingerprint != fingerprint(*m) {
		m.Protocol = nil
		return
	}
	for _, raw := range m.Protocol.Items {
		if redact(string(raw)) != string(raw) {
			m.Protocol = nil
			return
		}
	}
}

func fingerprint(m ChatMessage) string {
	m.State = nil
	m.Protocol = nil
	b, _ := json.Marshal(m)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func protocolOrigin(c config.LLMConfig) string {
	b, _ := json.Marshal([]string{config.CanonicalProvider(c.Provider), strings.TrimRight(c.BaseURL, "/"), c.Model})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func bindProtocol(t *Turn, c config.LLMConfig) {
	if t == nil || t.Protocol == nil {
		return
	}
	t.Protocol.Origin = protocolOrigin(c)
	t.Protocol.Fingerprint = fingerprint(AssistantMessage(t))
}

// SyncTurnProtocolToolArgs updates a coerced tool call's arguments inside
// t.Protocol.Items (when present) and recomputes t.Protocol.Fingerprint so
// subsequent turns do not falsely invalidate thinking/reasoning protocol state.
func SyncTurnProtocolToolArgs(t *Turn, callID, argsJSON string) {
	if t == nil || t.Protocol == nil {
		return
	}
	if t.Protocol.Format == "anthropic" && callID != "" && json.Valid([]byte(argsJSON)) {
		for i, raw := range t.Protocol.Items {
			var item map[string]any
			if json.Unmarshal(raw, &item) != nil {
				continue
			}
			if item["type"] == "tool_use" && item["id"] == callID {
				item["input"] = json.RawMessage(argsJSON)
				if updated, err := json.Marshal(item); err == nil {
					t.Protocol.Items[i] = updated
				}
			}
		}
	}
	if t.Protocol.Fingerprint != "" {
		t.Protocol.Fingerprint = fingerprint(AssistantMessage(t))
	}
}

// PreserveThinkingProtocol carries forward signed thinking/reasoning items from
// a rejected tool-batch turn onto the sanitized placeholder assistant message,
// rebuilding matching tool_use blocks and fingerprint so strict thinking APIs
// (Anthropic, DeepSeek-Reasoner) accept the repair turn without HTTP 400.
func PreserveThinkingProtocol(src *ProtocolState, msg ChatMessage) *ProtocolState {
	if src == nil || len(src.Items) == 0 {
		return nil
	}
	out := &ProtocolState{
		Format: src.Format,
		Origin: src.Origin,
	}
	switch src.Format {
	case "anthropic":
		for _, raw := range src.Items {
			var item map[string]any
			if json.Unmarshal(raw, &item) != nil {
				continue
			}
			switch item["type"] {
			case "thinking":
				if sig, _ := item["signature"].(string); sig != "" {
					out.Items = append(out.Items, append(json.RawMessage(nil), raw...))
				}
			case "redacted_thinking":
				out.Items = append(out.Items, append(json.RawMessage(nil), raw...))
			}
		}
		if len(out.Items) == 0 {
			return nil
		}
		if strings.TrimSpace(msg.Content) != "" {
			if raw, err := json.Marshal(map[string]any{"type": "text", "text": msg.Content}); err == nil {
				out.Items = append(out.Items, raw)
			}
		}
		for _, call := range msg.ToolCalls {
			var input any = map[string]any{}
			if json.Valid([]byte(call.Arguments)) {
				input = json.RawMessage(call.Arguments)
			}
			if raw, err := json.Marshal(map[string]any{"type": "tool_use", "id": call.ID, "name": call.Name, "input": input}); err == nil {
				out.Items = append(out.Items, raw)
			}
		}
	case "chat_completions":
		// Keep reasoning_content item verbatim; Chat Completions reads ToolCalls from msg directly.
		for _, raw := range src.Items {
			out.Items = append(out.Items, append(json.RawMessage(nil), raw...))
		}
	default:
		return nil
	}
	out.Fingerprint = fingerprint(msg)
	return out
}

// filterProtocol prevents provider/model routing from leaking opaque state to
// another endpoint, normalizes cross-provider tool call IDs, and downgrades
// incompatible thinking blocks or images for the target model.
func filterProtocol(m []ChatMessage, c config.LLMConfig) []ChatMessage {
	return MigrateMessages(m, c)
}

func replayProtocol(m ChatMessage, format string) []map[string]any {
	p := m.Protocol
	if m.Role != "assistant" || p == nil || p.Format != format || p.Fingerprint == "" || p.Fingerprint != fingerprint(m) {
		return nil
	}
	out := make([]map[string]any, 0, len(p.Items))
	for _, raw := range p.Items {
		var item map[string]any
		if json.Unmarshal(raw, &item) != nil || item == nil {
			return nil
		}
		out = append(out, item)
	}
	return out
}

func captureProtocol(t *Turn, format string, body []byte, field string) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return
	}
	var items []json.RawMessage
	if json.Unmarshal(raw[field], &items) == nil && len(items) > 0 {
		t.Protocol = &ProtocolState{Format: format, Items: items}
	}
}
