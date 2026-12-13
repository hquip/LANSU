package harness

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"xbai/llm"
	sdktool "xbai/tool"
)

const defaultMaxToolBatchRepairs = 2

var (
	ErrInvalidToolBatch      = errors.New("agentloop: invalid tool batch")
	ErrIncompleteModelOutput = llm.ErrIncompleteModelOutput
)

// modelOutputError also checks the native reason for injected providers which
// have not yet adopted Turn.Incomplete. An absent reason remains compatible
// with legacy Provider implementations; HTTP providers detect interrupted streams.
func modelOutputError(turn *llm.Turn) error { return llm.ValidateTurn(turn) }

// preflightToolBatch deliberately performs no hooks, policy decisions or tool
// metadata calls. No member of a damaged model batch may begin execution.
func (r *Runner) preflightToolBatch(turn *llm.Turn, snapshots ...[]llm.ToolSpec) error {
	if err := modelOutputError(turn); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidToolBatch, err)
	}
	seen := make(map[string]bool, len(turn.ToolCalls))
	var visible map[string]bool
	if len(snapshots) > 0 {
		visible = make(map[string]bool, len(snapshots[0]))
		for _, spec := range snapshots[0] {
			visible[spec.Name] = true
		}
	}
	for index, call := range turn.ToolCalls {
		var reason string
		switch {
		case !validToolIdentifier(call.ID):
			reason = "tool call ID is empty or contains whitespace/control characters"
		case seen[call.ID]:
			reason = "tool call ID is duplicated within the batch"
		case !validToolIdentifier(call.Name):
			reason = "tool name is empty or contains whitespace/control characters"
		case !validToolArguments(call.Arguments) && !r.rawInputCall(call):
			reason = "tool arguments must be a valid JSON object"
		case visible != nil && !visible[call.Name]:
			if r.isDeferred(call.Name) {
				reason = fmt.Sprintf("tool %q was not visible in this model request (deferred tool: invoke it via ExecuteExtraTool instead of calling it directly)", clamp(call.Name, 256))
			} else {
				reason = fmt.Sprintf("tool %q was not visible in this model request", clamp(call.Name, 256))
			}
		default:
			if tool, exists := r.Tools.Get(call.Name); !exists || tool == nil {
				reason = fmt.Sprintf("unknown tool %q", clamp(call.Name, 256))
			} else if r.PrepareToolArguments == nil && !sdktool.AcceptsRawInput(tool) {
				// Host preparation may supply required fields. Never invoke it
				// during preflight; validate those final bytes at execution instead.
				args := call.Arguments
				if prepare, ok := tool.(interface{ PreflightArguments(string) (string, error) }); ok {
					prepared, err := prepare.PreflightArguments(args)
					if err != nil {
						return fmt.Errorf("%w: argument preparation: %w", ErrInvalidToolBatch, err)
					}
					args = prepared
				}
				normSchema := sdktool.NormalizeSchema(tool.Spec().Parameters)
				if err := sdktool.ValidateInput(normSchema, json.RawMessage(args)); err != nil {
					if coerced, changed := sdktool.CoerceScalarArguments(normSchema, json.RawMessage(args)); changed && sdktool.ValidateInput(normSchema, coerced) == nil {
						turn.ToolCalls[index].Arguments = string(coerced)
						llm.SyncTurnProtocolToolArgs(turn, turn.ToolCalls[index].ID, string(coerced))
					} else {
						reason = "invalid tool schema input: " + err.Error()
					}
				}
			}
		}
		if reason != "" {
			return fmt.Errorf("%w: call %d: %s", ErrInvalidToolBatch, index+1, reason)
		}
		seen[call.ID] = true
	}
	return nil
}

func validToolIdentifier(value string) bool {
	if value == "" || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsSpace(char) || unicode.IsControl(char) {
			return false
		}
	}
	return true
}

// Keep the tools' existing size limits: file writes and patches legitimately
// carry more than 64 KiB. JSON decoding itself rejects extra trailing documents.
func validToolArguments(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	trimmed := strings.Trim(value, " \t\r\n")
	return len(trimmed) >= 2 && trimmed[0] == '{' && json.Valid([]byte(value))
}

// rejectedTranscriptCalls repairs only the representation of a rejected batch,
// never an executable call. Unique IDs and object inputs let every wire format
// receive a matching error result. The raw calls remain in LLMTrace; the tool
// results explicitly explain that these placeholders were never executed.
func rejectedTranscriptCalls(calls []llm.ToolCall, step int) []llm.ToolCall {
	out := append([]llm.ToolCall(nil), calls...)
	reserved := make(map[string]bool, len(calls))
	for _, call := range calls {
		if validToolIdentifier(call.ID) {
			reserved[call.ID] = true
		}
	}
	used := make(map[string]bool, len(calls))
	for index := range out {
		call := &out[index]
		if !validToolIdentifier(call.ID) || used[call.ID] {
			for suffix := 1; ; suffix++ {
				id := fmt.Sprintf("xbai-rejected-%d-%d-%d", step, index+1, suffix)
				if !reserved[id] && !used[id] {
					call.ID = id
					break
				}
			}
		}
		used[call.ID] = true
		if !validToolIdentifier(call.Name) {
			call.Name = "invalid_tool_call"
		}
		if !validToolArguments(call.Arguments) {
			call.Arguments = "{}"
		}
	}
	return out
}

func (r *Runner) maxToolBatchRepairs() int {
	if r.MaxToolBatchRepairs < 0 {
		return 0
	}
	if r.MaxToolBatchRepairs == 0 {
		return defaultMaxToolBatchRepairs
	}
	return r.MaxToolBatchRepairs
}

func (r *Runner) rawInputCall(call llm.ToolCall) bool {
	t, ok := r.Tools.Get(call.Name)
	return ok && sdktool.AcceptsRawInput(t)
}
