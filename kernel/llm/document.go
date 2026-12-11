package llm

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	RoleUser             = "user"
	RoleAssistant        = "assistant"
	RoleTool             = "tool"
	BlockText            = "text"
	BlockThinking        = "thinking"
	BlockToolUse         = "tool_use"
	BlockToolResult      = "tool_result"
	BlockCompactBoundary = "compact_boundary"
)

// Part is a wire/persistence record. Execution uses ChatMessage and ToolCall.
// It is also used by the historical transcript decoder, never by a second loop.
type Part struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	Thinking  string          `json:"thinking,omitempty"`
	Signature string          `json:"signature,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   []Part          `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}
type ToolResult struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Error bool   `json:"error,omitempty"`
}
type DocumentState struct {
	Legacy   bool          `json:"legacy,omitempty"`
	Records  []Part        `json:"records,omitempty"`
	Key      string        `json:"key,omitempty"`
	Boundary *BoundaryMeta `json:"boundary,omitempty"`
	Skill    string        `json:"skill,omitempty"`
}
type BoundaryMeta struct {
	Trigger            string   `json:"trigger,omitempty"`
	PreTokens          int      `json:"pre_tokens"`
	MessagesSummarized int      `json:"messages_summarized,omitempty"`
	ActiveSkills       []string `json:"active_skills,omitempty"`
}

func (m ChatMessage) Text() string  { return m.Content }
func UserText(s string) ChatMessage { return ChatMessage{Role: RoleUser, Content: s} }
func TextBlock(s string) Part       { return Part{Type: BlockText, Text: s} }
func ToolResultText(id, text string, failed bool) Part {
	return Part{Type: BlockToolResult, ToolUseID: id, Content: []Part{TextBlock(text)}, IsError: failed}
}
func PlainParts(parts []Part) string {
	var out strings.Builder
	for _, p := range parts {
		if p.Type == BlockText {
			out.WriteString(p.Text)
		}
	}
	return out.String()
}
func FromParts(role string, parts []Part) ChatMessage {
	m := ChatMessage{Role: role, State: &DocumentState{Records: cloneParts(parts)}}
	for _, p := range parts {
		switch p.Type {
		case BlockText:
			m.Content += p.Text
		case BlockToolUse:
			m.ToolCalls = append(m.ToolCalls, ToolCall{ID: p.ID, Name: p.Name, Arguments: string(p.Input)})
		case BlockToolResult:
			m.Results = append(m.Results, ToolResult{ID: p.ToolUseID, Text: PlainParts(p.Content), Error: p.IsError})
		case BlockCompactBoundary:
			var boundary BoundaryMeta
			if json.Unmarshal(p.Input, &boundary) != nil {
				_ = json.Unmarshal(p.Input, &boundary.PreTokens)
			}
			m.State.Boundary = &boundary
		}
	}
	if len(m.Results) == 1 && m.Content == "" {
		m.Role = RoleTool
		m.ToolCallID = m.Results[0].ID
		m.Content = m.Results[0].Text
	}
	// The document fingerprint excludes document metadata and opaque protocol data.
	m.State.Key = documentKey(m)
	return m
}
func documentKey(m ChatMessage) string { m.State = nil; m.Protocol = nil; return fingerprint(m) }
func Parts(m ChatMessage) []Part {
	if m.State != nil && m.State.Key == documentKey(m) && len(m.State.Records) > 0 {
		return cloneParts(m.State.Records)
	}
	var parts []Part
	if m.Role == RoleTool {
		return []Part{ToolResultText(m.ToolCallID, m.Content, len(m.Results) > 0 && m.Results[0].Error)}
	}
	if m.Protocol != nil && m.Protocol.Format == "anthropic" {
		for _, raw := range m.Protocol.Items {
			var p Part
			if json.Unmarshal(raw, &p) == nil {
				parts = append(parts, p)
			}
		}
		if len(parts) > 0 {
			return parts
		}
	}
	if m.Protocol != nil {
		for _, raw := range m.Protocol.Items {
			var item struct {
				Type             string `json:"type"`
				Reasoning        string `json:"reasoning_content"`
				Text             string `json:"text"`
				Thought          bool   `json:"thought"`
				Signature        string `json:"thoughtSignature"`
				EncryptedContent string `json:"encrypted_content"`
				Summary          []struct {
					Text string `json:"text"`
				} `json:"summary"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			}
			if json.Unmarshal(raw, &item) != nil {
				continue
			}
			if item.Reasoning != "" {
				parts = append(parts, Part{Type: BlockThinking, Thinking: item.Reasoning})
			}
			if item.Thought && (item.Text != "" || item.Signature != "") {
				parts = append(parts, Part{Type: BlockThinking, Thinking: item.Text, Signature: item.Signature})
			}
			addedReasoning := false
			for _, entry := range item.Summary {
				if entry.Text != "" {
					parts = append(parts, Part{Type: BlockThinking, Thinking: entry.Text})
					addedReasoning = true
				}
			}
			if item.Type == "reasoning" {
				for _, entry := range item.Content {
					if entry.Text != "" {
						parts = append(parts, Part{Type: BlockThinking, Thinking: entry.Text})
						addedReasoning = true
					}
				}
				if !addedReasoning && item.EncryptedContent != "" {
					parts = append(parts, Part{Type: BlockThinking, Signature: item.EncryptedContent})
				}
			}
		}
	}
	if m.Content != "" {
		parts = append(parts, TextBlock(m.Content))
	}
	for _, call := range m.ToolCalls {
		parts = append(parts, Part{Type: BlockToolUse, ID: call.ID, Name: call.Name, Input: json.RawMessage(call.Arguments)})
	}
	return parts
}
func (m ChatMessage) ToolUses() []Part {
	var out []Part
	for _, p := range Parts(m) {
		if p.Type == BlockToolUse {
			out = append(out, p)
		}
	}
	return out
}
func BoundaryMessage(meta BoundaryMeta) ChatMessage {
	return ChatMessage{Role: "system", State: &DocumentState{Boundary: &meta}}
}
func IsBoundaryMarker(m ChatMessage) bool { return m.State != nil && m.State.Boundary != nil }
func ParseBoundaryMeta(m ChatMessage) (BoundaryMeta, bool) {
	if IsBoundaryMarker(m) {
		return *m.State.Boundary, true
	}
	return BoundaryMeta{}, false
}
func LastBoundaryIndex(messages []ChatMessage) int {
	for i := len(messages) - 1; i >= 0; i-- {
		if IsBoundaryMarker(messages[i]) {
			return i
		}
	}
	return -1
}
func MessagesAfterBoundary(messages []ChatMessage) []ChatMessage {
	if i := LastBoundaryIndex(messages); i >= 0 {
		return messages[i:]
	}
	return messages
}
func MessagesForAPI(messages []ChatMessage) []ChatMessage {
	messages = MessagesAfterBoundary(messages)
	out := []ChatMessage{}
	ids := map[string]bool{}
	for _, m := range ExpandMessages(messages) {
		if IsBoundaryMarker(m) {
			continue
		}
		if m.Role == RoleTool && !ids[m.ToolCallID] {
			continue
		}
		for _, c := range m.ToolCalls {
			ids[c.ID] = true
		}
		out = append(out, m)
	}
	return out
}
func ExpandMessages(messages []ChatMessage) []ChatMessage {
	out := make([]ChatMessage, 0, len(messages))
	for _, m := range messages {
		if len(m.Results) > 0 {
			if m.Role != RoleTool && m.Content != "" {
				copy := m
				copy.Results = nil
				out = append(out, copy)
			}
			for _, r := range m.Results {
				out = append(out, ChatMessage{Role: RoleTool, Content: r.Text, ToolCallID: r.ID, Results: []ToolResult{r}})
			}
			continue
		}
		out = append(out, m)
	}
	return out
}

// UnmarshalJSON performs the explicit read migration from block-based records.
// New records always contain a canonical string content and explicit tool calls.
func (m *ChatMessage) UnmarshalJSON(data []byte) error {
	type plain ChatMessage
	var probe struct {
		Content       json.RawMessage `json:"content"`
		Role          string          `json:"role"`
		ProviderState *ProtocolState  `json:"provider_state"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	if len(probe.Content) > 0 && probe.Content[0] == '[' {
		var records []Part
		if err := json.Unmarshal(probe.Content, &records); err != nil {
			return fmt.Errorf("decode historical message: %w", err)
		}
		*m = FromParts(probe.Role, records)
		m.State.Legacy = true
		if m.Role == RoleUser {
			start := strings.Index(m.Content, `<skill name="`)
			if start >= 0 {
				name := strings.SplitN(m.Content[start+13:], `"`, 2)
				if len(name) > 1 {
					m.State.Skill = name[0]
				}
			}
		}
		m.Protocol = probe.ProviderState
		return nil
	}
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*m = ChatMessage(decoded)
	return nil
}
func SkillInvocationMessage(name, body string) ChatMessage {
	return ChatMessage{Role: RoleUser, Content: body, State: &DocumentState{Skill: name}}
}
func InvokedSkill(m ChatMessage) (string, bool) {
	if m.State != nil && m.State.Skill != "" {
		return m.State.Skill, true
	}
	return "", false
}
func IsSkillInvocation(m ChatMessage) bool { _, ok := InvokedSkill(m); return ok }

func FromContent(role string, content any, protocol ...*ProtocolState) ChatMessage {
	var m ChatMessage
	switch v := content.(type) {
	case string:
		m = ChatMessage{Role: role, Content: v}
	case []Part:
		m = FromParts(role, v)
	case nil:
		m = ChatMessage{Role: role}
	default:
		raw, _ := json.Marshal(v)
		m = ChatMessage{Role: role, Content: string(raw)}
	}
	if len(protocol) > 0 {
		m.Protocol = protocol[0]
	}
	return m
}
func SetParts(message *ChatMessage, parts []Part) {
	protocol := message.Protocol
	*message = FromParts(message.Role, parts)
	message.Protocol = protocol
}

func cloneParts(parts []Part) []Part {
	result := append([]Part(nil), parts...)
	for i := range result {
		result[i].Input = append(json.RawMessage(nil), parts[i].Input...)
		result[i].Content = cloneParts(parts[i].Content)
	}
	return result
}

// RepairPendingToolTail records interruption rather than replaying side effects.
// Call before appending a fresh user prompt to a resumed full conversation.
func RepairPendingToolTail(messages []ChatMessage) []ChatMessage {
	out := CloneMessages(messages)
	start := -1
	for i := len(out) - 1; i >= 0; i-- {
		if out[i].Role == RoleAssistant && len(out[i].ToolCalls) > 0 {
			start = i
			break
		}
		if out[i].Role != RoleTool {
			break
		}
	}
	if start < 0 {
		return out
	}
	done := map[string]bool{}
	for _, m := range out[start+1:] {
		done[m.ToolCallID] = true
	}
	for _, call := range out[start].ToolCalls {
		if call.ID != "" && !done[call.ID] {
			out = append(out, ChatMessage{Role: RoleTool, ToolCallID: call.ID, Content: "error: prior execution was interrupted before its result was recorded; verify its effects before retrying"})
		}
	}
	return out
}
