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

// filterProtocol prevents provider/model routing from leaking opaque state to
// another endpoint. Edited or compacted messages are reconstructed normally.
func filterProtocol(m []ChatMessage, c config.LLMConfig) []ChatMessage {
	out := CloneMessages(m)
	for i := range out {
		p := out[i].Protocol
		if p != nil && (p.Origin != protocolOrigin(c) || p.Fingerprint != fingerprint(out[i])) {
			out[i].Protocol = nil
		}
	}
	return out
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
