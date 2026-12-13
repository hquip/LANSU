package hook

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"xbai/llm"
)

// MicroCompactOptions configures deterministic, zero-LLM aging of old tool
// outputs in RewriteModelMessages. Recent turns remain verbatim while older
// oversized tool outputs collapse to compact head+signal+spill-pointer stubs,
// cutting input token bloat on long multi-turn runs without destroying history.
type MicroCompactOptions struct {
	// KeepRecentTools preserves the latest N RoleTool messages verbatim (default 6).
	KeepRecentTools int
	// MinCollapseBytes only collapses older tool messages at or above this byte size (default 1500).
	MinCollapseBytes int
	// StubHeadBytes retains this many leading bytes of each collapsed tool message (default 240).
	StubHeadBytes int
	// Stride aligns the collapse boundary to multiples of Stride tool messages so
	// KV prompt-cache prefixes stay stable between turns (default 2).
	Stride int
	// MinTotalChars skips micro-compaction entirely while the whole transcript
	// stays below this character budget (0 disables the gate). Setting this keeps
	// short and medium runs 100% KV-cache stable without rewriting prefix history.
	MinTotalChars int
}

// NewToolResultMicroCompactor builds a capability-gated Interceptor
// (CapContextRewrite) that deterministically collapses aged, oversized
// RoleTool outputs before each model call.
func NewToolResultMicroCompactor(opts MicroCompactOptions) Interceptor {
	keepRecent := opts.KeepRecentTools
	if keepRecent <= 0 {
		keepRecent = 6
	}
	minBytes := opts.MinCollapseBytes
	if minBytes <= 0 {
		minBytes = 1500
	}
	headBytes := opts.StubHeadBytes
	if headBytes <= 0 {
		headBytes = 240
	}
	stride := opts.Stride
	if stride <= 0 {
		stride = 2
	}
	minTotalChars := opts.MinTotalChars

	return Interceptor{
		Name:         "tool-result-micro-compactor",
		Capabilities: []Capability{CapContextRewrite},
		RewriteModelMessages: func(_ context.Context, _ int, messages []llm.ChatMessage) []llm.ChatMessage {
			if minTotalChars > 0 && llm.MessageChars(messages) < minTotalChars {
				return messages
			}
			var toolIndices []int
			for i, m := range messages {
				if m.Role == llm.RoleTool {
					toolIndices = append(toolIndices, i)
				}
			}
			if len(toolIndices) <= keepRecent {
				return messages
			}
			rawCutoff := len(toolIndices) - keepRecent
			// Align cutoff down to a stride boundary so cache prefixes shift in
			// coarse chunks rather than every single turn.
			cutoff := (rawCutoff / stride) * stride
			if cutoff <= 0 {
				return messages
			}

			out := llm.CloneMessages(messages)
			for _, idx := range toolIndices[:cutoff] {
				m := &out[idx]
				if len(m.Content) < minBytes || strings.Contains(m.Content, "[micro-compacted:") {
					continue
				}
				// Preserve SearchExtraTools / deferred schema discovery results so models
				// don't lose discovered parameter schemas and re-search every few turns.
				if strings.Contains(m.Content, `"input_schema"`) || strings.Contains(m.Content, `"parameters"`) && strings.Contains(m.Content, `"ExecuteExtraTool"`) {
					continue
				}
				m.Content = buildMicroCompactStub(m.Content, m.ToolCallID, headBytes)
				m.Protocol = nil
			}
			return out
		},
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func buildMicroCompactStub(raw, callID string, headBytes int) string {
	origLen := len(raw)
	head := strings.TrimSpace(raw)
	if len(head) > headBytes {
		head = strings.TrimSpace(truncateUTF8Bytes(head, headBytes))
	}
	var signals []string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || len(trimmed) > 220 {
			continue
		}
		low := strings.ToLower(trimmed)
		interesting := strings.Contains(low, "cmd-output/") ||
			strings.Contains(low, "@blob sha256:") ||
			strings.HasPrefix(low, "http/") ||
			strings.Contains(low, "error:") ||
			strings.Contains(low, "exception") ||
			strings.Contains(low, "sqlstate") ||
			strings.Contains(low, "token") ||
			strings.Contains(low, "unauthorized") ||
			strings.Contains(low, "forbidden")
		if interesting && !seen[trimmed] && !strings.Contains(head, trimmed) {
			seen[trimmed] = true
			signals = append(signals, trimmed)
			if len(signals) >= 4 {
				break
			}
		}
	}
	var b strings.Builder
	b.WriteString(head)
	if len(signals) > 0 {
		b.WriteString("\n[key lines]\n")
		b.WriteString(strings.Join(signals, "\n"))
	}
	ref := callID
	if ref == "" {
		ref = "tool"
	}
	fmt.Fprintf(&b, "\n[micro-compacted: %s %d -> %d bytes; older turn stubbed — re-read file/blob if exact body needed]", ref, origLen, b.Len())
	return b.String()
}
