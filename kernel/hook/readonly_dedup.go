package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"xbai/llm"
)

// ReadOnlyDedupOptions configures in-flight projection deduplication of repeated
// long read-only tool outputs. The earliest verbatim copy stays untouched so KV
// prefix caches never shift; subsequent byte-identical copies collapse to a
// compact pointer referencing the earlier verbatim tool call.
type ReadOnlyDedupOptions struct {
	// MinBytes only folds repeated results at or above this byte length (default 1024).
	MinBytes int
	// AllowedTools overrides the default read-only tool allowlist when non-empty.
	AllowedTools map[string]bool
}

var defaultReadOnlyDedupTools = map[string]bool{
	"node_detail":           true,
	"read_nodes":            true,
	"list_facts":            true,
	"list_findings":         true,
	"list_assets":           true,
	"list_untested_assets":  true,
	"graph_overview":        true,
	"orchestration_state":   true,
	"traffic_get":           true,
	"traffic_search":        true,
	"traffic_list":          true,
	"get_worker_trace":      true,
	"get_worker_output":     true,
	"kb_get":                true,
	"kb_search":             true,
	"research_get_overview": true,
	"research_get_item":     true,
	"list_api_inventory":    true,
	"Read":                  true,
	"Grep":                  true,
	"Glob":                  true,
	"LS":                    true,
}

// NewReadOnlyToolResultDeduper builds a capability-gated Interceptor
// (CapContextRewrite) that deduplicates repeated verbatim read-only tool outputs
// in the model request projection without mutating persisted transcripts.
// Install AFTER NewToolResultMicroCompactor so already-compacted stubs are never
// treated as verbatim reference anchors.
func NewReadOnlyToolResultDeduper(opts ReadOnlyDedupOptions) Interceptor {
	minBytes := opts.MinBytes
	if minBytes <= 0 {
		minBytes = 1024
	}
	allowed := opts.AllowedTools
	if len(allowed) == 0 {
		allowed = defaultReadOnlyDedupTools
	}

	return Interceptor{
		Name:         "readonly-tool-result-deduper",
		Capabilities: []Capability{CapContextRewrite},
		RewriteModelMessages: func(_ context.Context, _ int, messages []llm.ChatMessage) []llm.ChatMessage {
			// Map tool_call_id -> tool_name from assistant messages.
			callNames := make(map[string]string, 32)
			for _, m := range messages {
				if m.Role != llm.RoleAssistant {
					continue
				}
				for _, tc := range m.ToolCalls {
					if tc.ID != "" && tc.Name != "" {
						callNames[tc.ID] = tc.Name
					}
				}
			}

			type anchor struct {
				callID   string
				toolName string
				size     int
			}
			seen := make(map[string]anchor, 16)
			var out []llm.ChatMessage

			for i, m := range messages {
				if m.Role != llm.RoleTool || len(m.Images) > 0 || len(m.Content) < minBytes {
					continue
				}
				lowHead := strings.ToLower(strings.TrimSpace(m.Content[:min(len(m.Content), 32)]))
				if strings.HasPrefix(lowHead, "error:") || strings.HasPrefix(lowHead, "blocked:") {
					continue
				}
				if strings.Contains(m.Content, "[micro-compacted:") || strings.Contains(m.Content, "[deduped:") {
					continue
				}
				toolName := callNames[m.ToolCallID]
				if !allowed[toolName] {
					continue
				}
				sum := sha256.Sum256([]byte(toolName + "\x00" + m.Content))
				key := hex.EncodeToString(sum[:16])
				if prev, ok := seen[key]; ok {
					if out == nil {
						out = llm.CloneMessages(messages)
					}
					ref := prev.callID
					if ref == "" {
						ref = "earlier_call"
					}
					out[i].Content = fmt.Sprintf("[deduped: identical to earlier %s (%s, %d bytes) still present verbatim in context — reuse that output]", prev.toolName, ref, prev.size)
					out[i].Protocol = nil
					continue
				}
				seen[key] = anchor{callID: m.ToolCallID, toolName: toolName, size: len(m.Content)}
			}
			if out == nil {
				return messages
			}
			return out
		},
	}
}
