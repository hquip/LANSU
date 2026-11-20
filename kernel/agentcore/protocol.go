package agentcore

import (
	"encoding/json"
	"strings"
	"time"

	agentloop "xbai/harness"
	policy "xbai/permission"
)

type EventType string

const (
	EventTaskStarted  EventType = "task.started"
	EventModelThought EventType = "model.thought"
	EventToolCall     EventType = "tool.call"
	EventToolResult   EventType = "tool.result"
	EventToolBlocked  EventType = "tool.blocked"
	EventTaskFinal    EventType = "task.final"
	EventTaskError    EventType = "task.error"
	EventTaskFinished EventType = "task.finished"
	EventFileChanged  EventType = "file.changed"
	EventSelfReview   EventType = "self.review"
	EventSelfRepair   EventType = "self.repair"
)

type Event struct {
	AgentID   string         `json:"agent_id,omitempty"`
	ID        string         `json:"id"`
	ThreadID  string         `json:"thread_id"`
	TaskID    string         `json:"task_id,omitempty"`
	Type      EventType      `json:"type"`
	StepNo    int            `json:"step_no,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	Args      map[string]any `json:"args,omitempty"`
	Text      string         `json:"text,omitempty"`
	Files     []string       `json:"files,omitempty"`
	Effects   policy.Effects `json:"effects,omitempty"`
	Risk      policy.Risk    `json:"risk,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

type Message struct {
	Role      string    `json:"role"`
	Content   string    `json:"content"`
	Tool      string    `json:"tool,omitempty"`
	EventID   string    `json:"event_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func eventTypeForStep(k agentloop.StepKind) EventType {
	switch k {
	case agentloop.StepThought:
		return EventModelThought
	case agentloop.StepToolCall:
		return EventToolCall
	case agentloop.StepToolResult:
		return EventToolResult
	case agentloop.StepBlocked:
		return EventToolBlocked
	case agentloop.StepFinal:
		return EventTaskFinal
	case agentloop.StepError:
		return EventTaskError
	default:
		return EventType("agent." + strings.TrimSpace(string(k)))
	}
}

func parseArgs(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return map[string]any{"raw": policy.RedactArgs(raw)}
	}
	redactDebugMap(out)
	return out
}

func redactDebugMap(values map[string]any) {
	for key, value := range values {
		if sensitiveDebugKey(key) {
			switch value.(type) {
			case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
				// Preserve non-secret signal/count metadata such as auth_seen,
				// cookie_seen, and token_count.
			default:
				values[key] = "[REDACTED]"
			}
			continue
		}
		if (strings.EqualFold(strings.TrimSpace(key), "argv") || strings.EqualFold(strings.TrimSpace(key), "args")) && redactDebugArgumentArray(value) {
			continue
		}
		switch nested := value.(type) {
		case string:
			values[key] = redactRecordedText(nested)
		case map[string]any:
			redactDebugMap(nested)
		case []any:
			for index, item := range nested {
				switch child := item.(type) {
				case string:
					nested[index] = redactRecordedText(child)
				case map[string]any:
					redactDebugMap(child)
				case []any:
					redactDebugSlice(child)
				}
			}
		}
	}
}

func redactDebugSlice(values []any) {
	for index, value := range values {
		switch nested := value.(type) {
		case string:
			values[index] = redactRecordedText(nested)
		case map[string]any:
			redactDebugMap(nested)
		case []any:
			redactDebugSlice(nested)
		}
	}
}

func redactDebugArgumentArray(value any) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	redactNext := false
	for index, item := range items {
		text, ok := item.(string)
		if !ok {
			continue
		}
		if redactNext {
			items[index] = "[REDACTED]"
			redactNext = false
			continue
		}
		lower := strings.ToLower(text)
		for _, marker := range []string{"token", "secret", "password", "passwd", "authorization", "cookie", "api-key", "apikey", "credential"} {
			if !strings.Contains(lower, marker) {
				continue
			}
			if key, _, found := strings.Cut(text, "="); found {
				items[index] = key + "=[REDACTED]"
			} else {
				redactNext = true
			}
			break
		}
	}
	return true
}

func sensitiveDebugKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, marker := range []string{"token", "secret", "password", "passwd", "authorization", "cookie", "api_key", "api-key", "apikey", "credential", "private_key", "private-key", "raw_request", "stdin", "jwt", "session", "csrf", "xsrf", "otp", "signature", "passphrase"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "").Replace(key)
	return compact == "sid" || compact == "sig" || compact == "key"
}

func filesFromTool(tool string, args map[string]any) []string {
	if args == nil {
		return nil
	}
	switch tool {
	case "workspace_write_file", "workspace_apply_patch", "workspace_read_file":
		return oneArgFile(args, "path")
	case "workspace_code_index", "workspace_symbols", "workspace_definition", "workspace_references", "workspace_call_graph", "workspace_go_outline", "workspace_go_definition", "workspace_go_call_graph_ast", "workspace_go_implements", "workspace_go_import_graph", "workspace_go_packages", "workspace_go_diagnostics":
		return oneArgFile(args, "path")
	case "workspace_run_command":
		if wd, ok := args["working_dir"].(string); ok && strings.TrimSpace(wd) != "" {
			return []string{wd}
		}
		return oneArgFile(args, "cwd")
	default:
		return nil
	}
}

func oneArgFile(args map[string]any, key string) []string {
	if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
		return []string{strings.TrimSpace(v)}
	}
	return nil
}
