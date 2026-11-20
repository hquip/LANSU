package agentcore

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	agentloop "xbai/harness"
	policy "xbai/permission"
	"xbai/review"
)

type RunRecorder struct {
	Root      string
	ThreadID  string
	TaskID    string
	events    []Event
	threads   ThreadStore
	eventsDB  EventStore
	rollouts  RolloutStore
	graphs    GraphStore
	debug     DebugStore
	startedAt time.Time
	errorMu   sync.Mutex
	firstErr  error
}

func NewRunRecorder(root, threadID, taskID, goal, resumeID string) (*RunRecorder, error) {
	root = normalizeRuntimeRoot(root)
	r := &RunRecorder{
		Root:      root,
		ThreadID:  safeID(threadID),
		TaskID:    taskID,
		threads:   NewThreadStore(root),
		eventsDB:  NewEventStore(root),
		rollouts:  NewRolloutStore(root),
		graphs:    NewGraphStore(root),
		debug:     NewDebugStore(root),
		startedAt: time.Now().UTC(),
	}
	if r.ThreadID == "" {
		r.ThreadID = newSessionID()
	}
	if _, err := r.threads.EnsureThread(r.ThreadID, taskID, goal, resumeID); err != nil {
		return nil, err
	}
	_, _ = r.append(Event{Type: EventTaskStarted, Text: goal})
	return r, nil
}

func (r *RunRecorder) EmitStep(s agentloop.Step) {
	if r == nil {
		return
	}
	args := parseToolArgs(s.Tool, s.Args)
	ev := Event{
		AgentID: s.AgentID,
		Type:    eventTypeForStep(s.Kind),
		StepNo:  s.StepNo,
		Tool:    s.Tool,
		Args:    args,
		Text:    redactRecordedText(s.Text),
		Files:   filesFromTool(s.Tool, args),
		Effects: s.Effects,
		Risk:    s.Risk,
	}
	_, _ = r.append(ev)
}

func (r *RunRecorder) EmitModelTrace(trace agentloop.LLMTrace) {
	if r == nil {
		return
	}
	calls := make([]DebugToolCall, 0, len(trace.ToolCalls))
	for _, tc := range trace.ToolCalls {
		calls = append(calls, DebugToolCall{ID: tc.ID, Name: tc.Name, Arguments: redactRawArguments(tc.Arguments)})
	}
	if err := r.debug.AppendModelCall(r.ThreadID, DebugModelCall{
		StepNo:        trace.StepNo,
		Attempt:       trace.Attempt,
		MessageCount:  trace.MessageCount,
		InputMessages: debugMessagesFromTrace(trace),
		ToolCount:     trace.ToolCount,
		Model:         trace.Model,
		Usage:         trace.Usage,
		Content:       redactRecordedText(trace.Content),
		ToolCalls:     calls,
		Tools:         trace.Tools,
		Error:         redactRecordedText(trace.Error),
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		r.noteError(fmt.Errorf("append model trace: %w", err))
	}
}

func debugMessagesFromTrace(trace agentloop.LLMTrace) []DebugMessage {
	if len(trace.Messages) == 0 {
		return nil
	}
	rows := make([]DebugMessage, 0, len(trace.Messages))
	for _, msg := range trace.Messages {
		row := DebugMessage{
			Role:       msg.Role,
			Content:    redactRecordedText(msg.Content),
			ToolCallID: msg.ToolCallID,
		}
		for _, tc := range msg.ToolCalls {
			row.ToolCalls = append(row.ToolCalls, DebugToolCall{ID: tc.ID, Name: tc.Name, Arguments: redactRawArguments(tc.Arguments)})
		}
		rows = append(rows, row)
	}
	return rows
}

func redactRawArguments(raw string) string {
	var values map[string]any
	if json.Unmarshal([]byte(raw), &values) != nil {
		return redactRecordedText(raw)
	}
	redactDebugMap(values)
	b, err := json.Marshal(values)
	if err != nil {
		return redactRecordedText(raw)
	}
	return string(b)
}

func parseToolArgs(tool, raw string) map[string]any {
	var rawRequest string
	if strings.EqualFold(strings.TrimSpace(tool), "http_analyze") {
		var original map[string]any
		if json.Unmarshal([]byte(raw), &original) == nil {
			rawRequest, _ = original["raw_request"].(string)
		}
	}
	values := parseArgs(raw)
	if values == nil {
		return nil
	}
	redactRecordedValues(values)
	if rawRequest != "" {
		digest := sha256.Sum256([]byte(rawRequest))
		values["raw_request"] = fmt.Sprintf("[REDACTED HTTP REQUEST sha256=%x bytes=%d]", digest[:12], len(rawRequest))
	}
	return values
}

func redactRecordedValues(values map[string]any) {
	for key, value := range values {
		if sensitiveDebugKey(key) {
			values[key] = "[REDACTED]"
			continue
		}
		switch typed := value.(type) {
		case string:
			values[key] = redactRecordedText(typed)
		case map[string]any:
			redactRecordedValues(typed)
		case []any:
			for index, item := range typed {
				switch child := item.(type) {
				case map[string]any:
					redactRecordedValues(child)
				case string:
					typed[index] = redactRecordedText(child)
				}
			}
		}
	}
}

func redactRecordedText(value string) string {
	trimmed := strings.TrimSpace(value)
	var structured any
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Unmarshal([]byte(trimmed), &structured) == nil {
		structured = redactRecordedJSON(structured)
		if body, err := json.Marshal(structured); err == nil {
			value = string(body)
		}
	}
	if !mightContainSensitiveText(value) {
		return value
	}
	value = review.RedactSensitiveText(value)
	return policy.RedactText(value)
}

func mightContainSensitiveText(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{
		"key", "token", "secret", "pass", "auth", "cookie", "credential", "private", "jwt", "session",
		"csrf", "xsrf", "signature", "bearer", "otp", "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "akia", "aiza", "eyj", "--", "/private",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func redactRecordedJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if sensitiveDebugKey(key) {
				typed[key] = "[REDACTED]"
			} else {
				typed[key] = redactRecordedJSON(child)
			}
		}
		return typed
	case []any:
		for index := range typed {
			typed[index] = redactRecordedJSON(typed[index])
		}
		return typed
	case string:
		return policy.RedactText(review.RedactSensitiveText(typed))
	default:
		return value
	}
}

func (r *RunRecorder) Finish(final string, runErr error) error {
	if r == nil {
		return nil
	}
	var errs []error
	final = redactRecordedText(final)
	status := "finished"
	text := final
	if runErr != nil {
		status = "error"
		text = runErr.Error()
		if _, err := r.append(Event{Type: EventTaskError, Text: runErr.Error()}); err != nil {
			errs = append(errs, fmt.Errorf("append task error: %w", err))
		}
	}
	if _, err := r.append(Event{Type: EventTaskFinished, Text: text}); err != nil {
		errs = append(errs, fmt.Errorf("append task finished: %w", err))
	}
	if err := r.threads.FinishThread(r.ThreadID, status, final); err != nil {
		errs = append(errs, fmt.Errorf("finish thread: %w", err))
	}
	if err := r.rollouts.Save(r.ThreadID, r.TaskID, r.events); err != nil {
		errs = append(errs, fmt.Errorf("save rollout: %w", err))
	}
	if _, err := NewContextStore(r.Root).AutoCompact(r.ThreadID, 500); err != nil {
		errs = append(errs, fmt.Errorf("compact context: %w", err))
	}
	if err := r.recordingError(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (r *RunRecorder) noteError(err error) {
	if r == nil || err == nil {
		return
	}
	r.errorMu.Lock()
	defer r.errorMu.Unlock()
	if r.firstErr == nil {
		r.firstErr = err
	}
}

func (r *RunRecorder) recordingError() error {
	if r == nil {
		return nil
	}
	r.errorMu.Lock()
	defer r.errorMu.Unlock()
	return r.firstErr
}

func (r *RunRecorder) append(ev Event) (Event, error) {
	ev.Text = redactRecordedText(ev.Text)
	if ev.Args != nil {
		redactDebugMap(ev.Args)
	}
	ev.ThreadID = r.ThreadID
	ev.TaskID = r.TaskID
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	ev, err := r.eventsDB.Append(ev)
	if err != nil {
		r.noteError(fmt.Errorf("append event: %w", err))
		return ev, err
	}
	r.events = append(r.events, ev)
	if err := r.graphs.AddEvent(r.ThreadID, ev); err != nil {
		r.noteError(fmt.Errorf("append graph event: %w", err))
	}
	if err := r.debug.Append(r.ThreadID, ev); err != nil && !errors.Is(err, os.ErrNotExist) {
		r.noteError(fmt.Errorf("append debug event: %w", err))
	}
	role := roleForEvent(ev.Type)
	if role != "" {
		if err := r.threads.AppendMessage(r.ThreadID, Message{Role: role, Content: ev.Text, Tool: ev.Tool, EventID: ev.ID, CreatedAt: ev.CreatedAt}); err != nil {
			r.noteError(fmt.Errorf("append thread message: %w", err))
		}
	}
	return ev, nil
}

func roleForEvent(t EventType) string {
	switch t {
	case EventModelThought, EventTaskFinal:
		return "assistant"
	case EventToolCall:
		return "tool_call"
	case EventToolResult, EventToolBlocked:
		return "tool"
	case EventTaskError:
		return "error"
	default:
		return ""
	}
}

func normalizeRuntimeRoot(root string) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return filepath.Clean(filepath.Join(".agent", "data"))
	}
	base := filepath.Base(filepath.Clean(root))
	if base == "sessions" {
		return filepath.Dir(root)
	}
	return filepath.Clean(root)
}
