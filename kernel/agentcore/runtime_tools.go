package agentcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	agentloop "xbai/harness"
	"xbai/llm"
	models "xbai/scope"
)

func RegisterRuntimeTools(reg *agentloop.Registry, root, currentThreadID string) {
	if reg == nil || strings.TrimSpace(root) == "" {
		return
	}
	base := runtimeTool{Root: root, CurrentThreadID: currentThreadID}
	reg.Register(&ThreadListTool{base})
	reg.Register(&ThreadReadTool{base})
	reg.Register(&ThreadUpdateTool{base})
	reg.Register(&ThreadEventsTool{base})
	reg.Register(&ThreadForkTool{base})
	reg.Register(&ThreadHandoffTool{base})
	reg.Register(&ThreadCompareTool{base})
	reg.Register(&ThreadRequeueTool{base})
	reg.Register(&ThreadContinueHintTool{base})
	reg.Register(&RolloutReadTool{base})
	reg.Register(&DebugReadTool{base})
	reg.Register(&GraphReadTool{base})
	reg.Register(&GraphSearchTool{base})
	reg.Register(&EvidenceExportTool{base})
	reg.Register(&EvidenceAnalyzeTool{base})
	reg.Register(&EvidenceCompareTool{base})
	reg.Register(&EvidenceAddTool{base})
	reg.Register(&PlanReadTool{base})
	reg.Register(&PlanUpdateTool{base})
	reg.Register(&ContextReadTool{base})
	reg.Register(&ContextUpdateTool{base})
	reg.Register(&ContextCompactTool{base})
	reg.Register(&ContextFragmentListTool{base})
	reg.Register(&ContextFragmentUpsertTool{base})
	reg.Register(&ContextFragmentRemoveTool{base})
	reg.Register(&ExternalSessionListTool{base})
	reg.Register(&ExternalSessionUpsertTool{base})
	reg.Register(&ExternalSessionAppendTool{base})
	reg.Register(&ExternalSessionArtifactsTool{base})
	reg.Register(&ExternalSessionResultTool{base})
	reg.Register(&ExternalSessionReadTool{base})
	reg.Register(&CapabilityStatusTool{base})
}

type runtimeTool struct {
	Root            string
	CurrentThreadID string
	StrictThread    bool
}

func (t runtimeTool) threadID(id string) (string, error) {
	raw := strings.TrimSpace(id)
	current := safeID(strings.TrimSpace(t.CurrentThreadID))
	if t.StrictThread && current != "" && raw != "" && safeID(raw) != current {
		return "", errors.New("thread_id must match the current task")
	}
	if raw == "" {
		raw = current
	}
	id = safeID(raw)
	if id == "" {
		return "", errors.New("thread_id required")
	}
	return id, nil
}

type ThreadListTool struct{ runtimeTool }
type ThreadReadTool struct{ runtimeTool }
type ThreadUpdateTool struct{ runtimeTool }
type ThreadEventsTool struct{ runtimeTool }
type ThreadForkTool struct{ runtimeTool }
type ThreadHandoffTool struct{ runtimeTool }
type ThreadCompareTool struct{ runtimeTool }
type ThreadRequeueTool struct{ runtimeTool }
type ThreadContinueHintTool struct{ runtimeTool }
type RolloutReadTool struct{ runtimeTool }
type DebugReadTool struct{ runtimeTool }
type GraphReadTool struct{ runtimeTool }
type GraphSearchTool struct{ runtimeTool }
type EvidenceExportTool struct{ runtimeTool }
type EvidenceAnalyzeTool struct{ runtimeTool }
type EvidenceCompareTool struct{ runtimeTool }
type EvidenceAddTool struct{ runtimeTool }
type PlanReadTool struct{ runtimeTool }
type PlanUpdateTool struct{ runtimeTool }
type ContextReadTool struct{ runtimeTool }
type ContextUpdateTool struct{ runtimeTool }
type ContextCompactTool struct{ runtimeTool }
type ContextFragmentListTool struct{ runtimeTool }
type ContextFragmentUpsertTool struct{ runtimeTool }
type ContextFragmentRemoveTool struct{ runtimeTool }
type ExternalSessionListTool struct{ runtimeTool }
type ExternalSessionUpsertTool struct{ runtimeTool }
type ExternalSessionAppendTool struct{ runtimeTool }
type ExternalSessionArtifactsTool struct{ runtimeTool }
type ExternalSessionResultTool struct{ runtimeTool }
type ExternalSessionReadTool struct{ runtimeTool }
type CapabilityStatusTool struct{ runtimeTool }

func (t *ThreadListTool) Active() bool               { return false }
func (t *ThreadReadTool) Active() bool               { return false }
func (t *ThreadUpdateTool) Active() bool             { return false }
func (t *ThreadEventsTool) Active() bool             { return false }
func (t *ThreadForkTool) Active() bool               { return false }
func (t *ThreadHandoffTool) Active() bool            { return false }
func (t *ThreadCompareTool) Active() bool            { return false }
func (t *ThreadRequeueTool) Active() bool            { return false }
func (t *ThreadContinueHintTool) Active() bool       { return false }
func (t *RolloutReadTool) Active() bool              { return false }
func (t *DebugReadTool) Active() bool                { return false }
func (t *GraphReadTool) Active() bool                { return false }
func (t *GraphSearchTool) Active() bool              { return false }
func (t *EvidenceExportTool) Active() bool           { return false }
func (t *EvidenceAnalyzeTool) Active() bool          { return false }
func (t *EvidenceCompareTool) Active() bool          { return false }
func (t *EvidenceAddTool) Active() bool              { return false }
func (t *PlanReadTool) Active() bool                 { return false }
func (t *PlanUpdateTool) Active() bool               { return false }
func (t *ContextReadTool) Active() bool              { return false }
func (t *ContextUpdateTool) Active() bool            { return false }
func (t *ContextCompactTool) Active() bool           { return false }
func (t *ContextFragmentListTool) Active() bool      { return false }
func (t *ContextFragmentUpsertTool) Active() bool    { return false }
func (t *ContextFragmentRemoveTool) Active() bool    { return false }
func (t *ExternalSessionListTool) Active() bool      { return false }
func (t *ExternalSessionUpsertTool) Active() bool    { return false }
func (t *ExternalSessionAppendTool) Active() bool    { return false }
func (t *ExternalSessionArtifactsTool) Active() bool { return false }
func (t *ExternalSessionResultTool) Active() bool    { return false }
func (t *ExternalSessionReadTool) Active() bool      { return false }
func (t *CapabilityStatusTool) Active() bool         { return false }

func (t *ThreadListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_list", Description: "List saved x-bai task threads for continuation, handoff, or audit.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}}}}
}

func (t *ThreadListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Limit int `json:"limit"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	rows, err := NewThreadStore(t.Root).ListThreads(a.Limit)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rows, 20000)
}

func (t *ThreadReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_read", Description: "Read one x-bai thread record. Defaults to the current task thread when thread_id is omitted.", Parameters: threadIDSchema()}
}

func (t *ThreadReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	id, err := t.parseThreadArg(args)
	if err != nil {
		return "", err
	}
	rec, err := NewThreadStore(t.Root).ReadThread(id)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 20000)
}

func (t *ThreadUpdateTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_update", Description: "Update local thread manager metadata: rename, pin, archive, status, branch name, handoff external id, or failure note.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"}, "status": map[string]any{"type": "string"}, "branch_name": map[string]any{"type": "string"}, "handoff_external_id": map[string]any{"type": "string"}, "failure": map[string]any{"type": "string"}, "pinned": map[string]any{"type": "boolean"}, "archived": map[string]any{"type": "boolean"}, "note": map[string]any{"type": "string"}}}}
}

func (t *ThreadUpdateTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(args), &raw); err != nil {
		return "", err
	}
	threadID := ""
	if v, ok := raw["thread_id"]; ok {
		threadID = fmt.Sprint(v)
	}
	id, err := t.threadID(threadID)
	if err != nil {
		return "", err
	}
	strPtr := func(key string) *string {
		v, ok := raw[key]
		if !ok {
			return nil
		}
		s := strings.TrimSpace(fmt.Sprint(v))
		return &s
	}
	boolPtr := func(key string) *bool {
		v, ok := raw[key]
		if !ok {
			return nil
		}
		b, ok := v.(bool)
		if !ok {
			return nil
		}
		return &b
	}
	note := ""
	if v, ok := raw["note"]; ok {
		note = strings.TrimSpace(fmt.Sprint(v))
	}
	rec, err := UpdateThreadMeta(t.Root, id, ThreadMetaUpdate{
		Title:             strPtr("title"),
		Status:            strPtr("status"),
		BranchName:        strPtr("branch_name"),
		HandoffExternalID: strPtr("handoff_external_id"),
		Failure:           strPtr("failure"),
		Pinned:            boolPtr("pinned"),
		Archived:          boolPtr("archived"),
		Note:              note,
	})
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 16000)
}

func (t *ThreadEventsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_events", Description: "Read recent event stream entries for a x-bai thread: model thoughts, tool calls, tool results, files touched, and final state.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"}}}}
}

func (t *ThreadEventsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		Limit    int    `json:"limit"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	rows, err := NewEventStore(t.Root).List(id, a.Limit)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rows, 24000)
}

func (t *ThreadForkTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_fork", Description: "Fork a thread locally, optionally truncating copied events/messages at event_id. The fork stores parent_id, branch_name, and forked_from_event_id metadata.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "new_id": map[string]any{"type": "string"}, "event_id": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"}}}}
}

func (t *ThreadForkTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		NewID    string `json:"new_id"`
		EventID  string `json:"event_id"`
		Title    string `json:"title"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	rec, err := ForkThread(t.Root, id, a.NewID, a.EventID, a.Title)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 12000)
}

func (t *ThreadHandoffTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_handoff", Description: "Record a handoff from a x-bai thread to an external Agent session. With start_task=true, call the external Agent protocol /start_task endpoint and archive the returned task/status.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "external_id": map[string]any{"type": "string"}, "note": map[string]any{"type": "string"}, "start_task": map[string]any{"type": "boolean"}, "task": map[string]any{"type": "object"}, "payload": map[string]any{"type": "object"}, "timeout": map[string]any{"type": "integer"}}, "required": []string{"external_id"}}}
}

func (t *ThreadHandoffTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID   string         `json:"thread_id"`
		ExternalID string         `json:"external_id"`
		Note       string         `json:"note"`
		StartTask  bool           `json:"start_task"`
		Task       map[string]any `json:"task"`
		Payload    map[string]any `json:"payload"`
		Timeout    int            `json:"timeout"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	note := firstNonEmpty(a.Note, "handoff from thread "+id)
	status := "handoff"
	rec, err := UpdateThreadMeta(t.Root, id, ThreadMetaUpdate{Status: &status, HandoffExternalID: &a.ExternalID, Note: note})
	if err != nil {
		return "", err
	}
	store := NewExternalSessionStore(t.Root)
	_, _ = store.Append(a.ExternalID, ExternalSessionEvent{Type: "handoff", Text: note, Data: map[string]any{"thread_id": id, "start_task": a.StartTask}})
	if !a.StartTask {
		return marshalToolJSON(rec, 12000)
	}
	if !sc.ActiveAllowed {
		return "", errors.New("start_task handoff requires active_allowed=true because it invokes an external Agent")
	}
	started, err := startExternalHandoffTask(ctx, store, a.ExternalID, id, note, a.Task, a.Payload, a.Timeout, sc)
	if err != nil {
		_, _ = store.Append(a.ExternalID, ExternalSessionEvent{Type: "handoff_start_error", Text: err.Error(), Data: map[string]any{"thread_id": id}})
		return "", err
	}
	return marshalToolJSON(map[string]any{"thread": rec, "external_id": a.ExternalID, "started": started}, 20000)
}

func startExternalHandoffTask(ctx context.Context, store ExternalSessionStore, externalID, threadID, note string, task, payload map[string]any, timeout int, scope models.Scope) (map[string]any, error) {
	sess, err := store.Read(externalID)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(sess.Endpoint), "/")
	if endpoint == "" {
		return nil, fmt.Errorf("external session %q has no endpoint", externalID)
	}
	if timeout <= 0 || timeout > 300 {
		timeout = 60
	}
	if payload == nil {
		payload = map[string]any{}
	}
	if task == nil {
		task = map[string]any{}
	}
	task["thread_id"] = threadID
	if note != "" {
		task["note"] = note
	}
	payload["task"] = task
	payload["source"] = "xbai"
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	target, allowed := agentloop.URLInScope(endpoint+"/start_task", scope)
	if !allowed {
		return nil, fmt.Errorf("external handoff endpoint is outside the authorized scope: %s", endpoint)
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	out := map[string]any{
		"endpoint": target,
		"status":   resp.StatusCode,
		"body":     string(rb),
	}
	var parsed map[string]any
	if json.Unmarshal(rb, &parsed) == nil {
		out["parsed"] = parsed
		if taskID := firstJSONField(parsed, "task_id", "id", "session_id"); taskID != "" {
			out["task_id"] = taskID
		}
		if status := firstJSONField(parsed, "status", "state", "phase"); status != "" {
			out["external_status"] = status
			_, _ = store.Upsert(ExternalSession{ID: externalID, Status: status})
		}
		if msg := firstJSONField(parsed, "message", "summary", "text"); msg != "" {
			out["message"] = msg
		}
	}
	text := fmt.Sprintf("POST %s -> %d", target, resp.StatusCode)
	_, _ = store.Append(externalID, ExternalSessionEvent{Type: "handoff_start_task", Text: text, Data: out})
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return out, fmt.Errorf("external start_task returned HTTP %d", resp.StatusCode)
	}
	return out, nil
}

func firstJSONField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func (t *ThreadCompareTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_compare", Description: "Compare two thread branches by message/event/evidence graph counts.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"left_id": map[string]any{"type": "string"}, "right_id": map[string]any{"type": "string"}}, "required": []string{"left_id", "right_id"}}}
}

func (t *ThreadCompareTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		LeftID  string `json:"left_id"`
		RightID string `json:"right_id"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	out, err := CompareThreads(t.Root, a.LeftID, a.RightID)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 12000)
}

func (t *ThreadRequeueTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_requeue", Description: "Mark a failed/stopped thread as queued for continuation and increment its requeue counter. This is a local thread-state operation; the Agent can then continue from its stored context.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "note": map[string]any{"type": "string"}, "failure": map[string]any{"type": "string"}}}}
}

func (t *ThreadRequeueTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		Note     string `json:"note"`
		Failure  string `json:"failure"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	status := "queued"
	failure := strings.TrimSpace(a.Failure)
	rec, err := UpdateThreadMeta(t.Root, id, ThreadMetaUpdate{Status: &status, Failure: &failure, Note: firstNonEmpty(a.Note, "queued for continuation"), IncrementRequeue: true})
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 12000)
}

func (t *ThreadContinueHintTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_thread_continue_hint", Description: "Build a compact continuation hint from a thread, optionally starting at an event_id.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "event_id": map[string]any{"type": "string"}}}}
}

func (t *ThreadContinueHintTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		EventID  string `json:"event_id"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	return ThreadContinuationHint(t.Root, id, a.EventID), nil
}

func (t *RolloutReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_rollout_read", Description: "Read the compact rollout/audit trail for a x-bai thread. Defaults to current thread.", Parameters: threadIDSchema()}
}

func (t *RolloutReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	id, err := t.parseThreadArg(args)
	if err != nil {
		return "", err
	}
	rec, err := NewRolloutStore(t.Root).Read(id)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 24000)
}

func (t *DebugReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_debug_read", Description: "Read model debug context for a thread, or action=diagnose to export a single-step diagnosis with model call, tool schema, tool args/result, and evidence references.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "action": map[string]any{"type": "string", "description": "read or diagnose"}, "step_no": map[string]any{"type": "integer"}, "tool": map[string]any{"type": "string"}, "include_prompt": map[string]any{"type": "boolean"}}}}
}

func (t *DebugReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID      string `json:"thread_id"`
		Action        string `json:"action"`
		StepNo        int    `json:"step_no"`
		Tool          string `json:"tool"`
		IncludePrompt bool   `json:"include_prompt"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "diagnose" {
		out, err := NewDebugStore(t.Root).Diagnose(id, DebugDiagnoseOptions{StepNo: a.StepNo, Tool: a.Tool, IncludePrompt: a.IncludePrompt})
		if err != nil {
			return "", err
		}
		return marshalToolJSON(out, 30000)
	}
	if action != "" && action != "read" {
		return "", fmt.Errorf("unknown debug action %q", a.Action)
	}
	rec, err := NewDebugStore(t.Root).Read(id)
	if err != nil {
		return "", err
	}
	rec.SystemPrompt = clampString(rec.SystemPrompt, 8000)
	return marshalToolJSON(rec, 30000)
}

func (t *GraphReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_graph_read", Description: "Read a thread evidence graph. The graph can contain feature, request, response, parameter, vulnerability, retest, file, and event nodes.", Parameters: threadIDSchema()}
}

func (t *GraphReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	id, err := t.parseThreadArg(args)
	if err != nil {
		return "", err
	}
	rec, err := NewGraphStore(t.Root).Read(id)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 30000)
}

func (t *GraphSearchTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_graph_search", Description: "Search a thread evidence graph by node type or text in id/label/data.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "query": map[string]any{"type": "string"}, "type": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"}}}}
}

func (t *GraphSearchTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		Query    string `json:"query"`
		Type     string `json:"type"`
		Limit    int    `json:"limit"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	rows, err := NewGraphStore(t.Root).Search(id, a.Query, a.Type, a.Limit)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rows, 24000)
}

func (t *EvidenceExportTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_evidence_export", Description: "Export a focused evidence chain from the graph around a start node, including connected request/response/parameter/vulnerability/retest nodes.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "start_id": map[string]any{"type": "string"}, "depth": map[string]any{"type": "integer"}}}}
}

func (t *EvidenceExportTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		StartID  string `json:"start_id"`
		Depth    int    `json:"depth"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	out, err := NewGraphStore(t.Root).ExportChain(id, a.StartID, a.Depth)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 30000)
}

func (t *EvidenceAnalyzeTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_evidence_analyze", Description: "Analyze whether a thread evidence graph has enough feature/request/response/parameter/vulnerability/retest evidence for a reliable vulnerability judgment.", Parameters: threadIDSchema()}
}

func (t *EvidenceAnalyzeTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	id, err := t.parseThreadArg(args)
	if err != nil {
		return "", err
	}
	out, err := NewGraphStore(t.Root).Analyze(id)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 20000)
}

func (t *EvidenceCompareTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "xbai_evidence_compare",
		Description: "Compare two evidence graph nodes and summarize status, URL parameter, auth/cookie, body hash, and data-key differences for vulnerability evidence chains.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"thread_id": map[string]any{"type": "string", "description": "Optional; defaults to the current task thread."},
				"left_id":   map[string]any{"type": "string"},
				"right_id":  map[string]any{"type": "string"},
			},
			"required": []string{"left_id", "right_id"},
		},
	}
}

func (t *EvidenceCompareTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
		LeftID   string `json:"left_id"`
		RightID  string `json:"right_id"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	out, err := NewGraphStore(t.Root).CompareEvidence(id, a.LeftID, a.RightID)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 24000)
}

func (t *EvidenceAddTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "xbai_evidence_add",
		Description: "Append local evidence-chain graph nodes/edges for the current task. Use it to connect feature -> request -> response -> parameter -> vulnerability -> retest evidence. This writes only local audit metadata.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"thread_id": map[string]any{"type": "string", "description": "Optional; defaults to the current task thread."},
				"nodes": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
					"id":    map[string]any{"type": "string"},
					"type":  map[string]any{"type": "string", "description": "feature/request/response/parameter/vulnerability/retest/file/event/etc."},
					"label": map[string]any{"type": "string"},
					"data":  map[string]any{"type": "object"},
				}}},
				"edges": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
					"from":  map[string]any{"type": "string"},
					"to":    map[string]any{"type": "string"},
					"label": map[string]any{"type": "string"},
				}}},
			},
		},
	}
}

func (t *EvidenceAddTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string      `json:"thread_id"`
		Nodes    []GraphNode `json:"nodes"`
		Edges    []GraphEdge `json:"edges"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	if len(a.Nodes) == 0 && len(a.Edges) == 0 {
		return "", errors.New("nodes or edges required")
	}
	store := NewGraphStore(t.Root)
	rec, readErr := store.Read(id)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return "", fmt.Errorf("read existing evidence graph: %w", readErr)
	}
	if rec == nil {
		rec = &GraphRecord{ThreadID: id, Nodes: []GraphNode{{ID: "thread:" + id, Type: "thread", Label: id}}}
	}
	nodeIDs := map[string]bool{}
	for _, n := range rec.Nodes {
		nodeIDs[n.ID] = true
	}
	for i, n := range a.Nodes {
		n.Type = strings.TrimSpace(n.Type)
		n.Label = strings.TrimSpace(n.Label)
		if n.Type == "" {
			n.Type = "evidence"
		}
		if n.Label == "" {
			n.Label = n.Type
		}
		if strings.TrimSpace(n.ID) == "" {
			n.ID = fmt.Sprintf("%s:%s:%d", safeGraphPart(n.Type), safeGraphPart(n.Label), time.Now().UnixNano()+int64(i))
		}
		if n.Data == nil {
			n.Data = map[string]any{}
		}
		// Model-added graph structure is useful for hypotheses and links, but it
		// is not itself proof for the pentest completion gate.
		n.Data["provenance"] = "model_asserted"
		rec.Nodes = appendUniqueNode(rec.Nodes, n)
		nodeIDs[n.ID] = true
	}
	for _, e := range a.Edges {
		e.From = strings.TrimSpace(e.From)
		e.To = strings.TrimSpace(e.To)
		if e.From == "" || e.To == "" {
			continue
		}
		e.Label = "model_asserted:" + strings.TrimSpace(e.Label)
		if !nodeIDs[e.From] || !nodeIDs[e.To] {
			continue
		}
		rec.Edges = append(rec.Edges, e)
	}
	rec.UpdatedAt = time.Now().UTC()
	if err := store.write(rec); err != nil {
		return "", err
	}
	return marshalToolJSON(map[string]any{"thread_id": id, "nodes": len(rec.Nodes), "edges": len(rec.Edges)}, 4000)
}

func (t *PlanReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_plan_read", Description: "Read the saved task plan for the current or supplied thread.", Parameters: threadIDSchema()}
}

func (t *PlanReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	id, err := t.parseThreadArg(args)
	if err != nil {
		return "", err
	}
	rec, err := NewPlanStore(t.Root).Read(id)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 12000)
}

func (t *PlanUpdateTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "xbai_plan_update",
		Description: "Create or update the persistent task plan for this Agent thread. Keep exactly one item in_progress when possible; use completed/blocked/pending to make continuation reliable.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"thread_id": map[string]any{"type": "string", "description": "Optional; defaults to current thread."},
				"mode":      map[string]any{"type": "string", "description": "replace or patch. replace overwrites the plan; patch updates/adds items by id."},
				"items": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
					"id":     map[string]any{"type": "string"},
					"step":   map[string]any{"type": "string"},
					"status": map[string]any{"type": "string", "description": "pending/in_progress/completed/blocked/cancelled"},
					"note":   map[string]any{"type": "string"},
				}}},
			},
			"required": []string{"items"},
		},
	}
}

func (t *PlanUpdateTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string     `json:"thread_id"`
		Mode     string     `json:"mode"`
		Items    []PlanItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	if len(a.Items) == 0 {
		return "", errors.New("items required")
	}
	store := NewPlanStore(t.Root)
	var rec *PlanRecord
	if strings.EqualFold(strings.TrimSpace(a.Mode), "patch") {
		rec, err = store.Patch(id, a.Items)
	} else {
		rec, err = store.Save(id, a.Items)
	}
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 12000)
}

func (t *ContextReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_context_read", Description: "Read persistent compressed context for the current thread: summary, important facts, and file summaries.", Parameters: threadIDSchema()}
}

func (t *ContextReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	id, err := t.parseThreadArg(args)
	if err != nil {
		return "", err
	}
	rec, err := NewContextStore(t.Root).Read(id)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 16000)
}

func (t *ContextUpdateTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_context_update", Description: "Update persistent compressed context for long tasks. Store task summary, important facts, and per-file summaries so continuation has compact state.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "summary": map[string]any{"type": "string"}, "facts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "files": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}, "replace": map[string]any{"type": "boolean"}}}}
}

func (t *ContextUpdateTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID string            `json:"thread_id"`
		Summary  string            `json:"summary"`
		Facts    []string          `json:"facts"`
		Files    map[string]string `json:"files"`
		Replace  bool              `json:"replace"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	rec, err := NewContextStore(t.Root).Update(id, a.Summary, a.Facts, a.Files, a.Replace)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 16000)
}

func (t *ContextCompactTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_context_compact", Description: "Automatically compact a thread's recent event stream into persistent continuation context: summary, facts, and touched-file notes.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}, "max_events": map[string]any{"type": "integer"}}}}
}

func (t *ContextCompactTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ThreadID  string `json:"thread_id"`
		MaxEvents int    `json:"max_events"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id, err := t.threadID(a.ThreadID)
	if err != nil {
		return "", err
	}
	rec, err := NewContextStore(t.Root).AutoCompact(id, a.MaxEvents)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 16000)
}

func (t *ContextFragmentListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_context_fragment_list", Description: "List reusable context/prompt fragments for project rules, task constraints, and continuation memory. Enabled global/project/prompt/memory fragments are injected into resume context; thread fragments only apply to that thread.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}, "scope": map[string]any{"type": "string"}, "thread_id": map[string]any{"type": "string"}, "enabled_only": map[string]any{"type": "boolean"}, "limit": map[string]any{"type": "integer"}}}}
}

func (t *ContextFragmentListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Query       string `json:"query"`
		Scope       string `json:"scope"`
		ThreadID    string `json:"thread_id"`
		EnabledOnly bool   `json:"enabled_only"`
		Limit       int    `json:"limit"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	requestedThreadID := a.ThreadID
	if t.StrictThread {
		id, err := t.threadID(a.ThreadID)
		if err != nil {
			return "", err
		}
		requestedThreadID = id
	}
	listThreadID := requestedThreadID
	if t.StrictThread {
		// Load global/project fragments plus current-thread fragments, then
		// exclude thread-scoped records belonging to any other task.
		listThreadID = ""
	}
	rows, err := NewContextFragmentStore(t.Root).List(a.Query, a.Scope, listThreadID, a.EnabledOnly, a.Limit)
	if err != nil {
		return "", err
	}
	if t.StrictThread {
		filtered := rows[:0]
		for _, row := range rows {
			if strings.EqualFold(row.Scope, "thread") && safeID(row.ThreadID) != requestedThreadID {
				continue
			}
			filtered = append(filtered, row)
		}
		rows = filtered
	}
	return marshalToolJSON(rows, 20000)
}

func (t *ContextFragmentUpsertTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_context_fragment_upsert", Description: "Create or update a reusable context/prompt fragment. Use for project rules, preferred commands, threat-model notes, long-task facts, or prompt guidance that should survive compaction.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"}, "kind": map[string]any{"type": "string", "description": "context/prompt/rule/memory"}, "scope": map[string]any{"type": "string", "description": "global/project/thread/prompt/memory"}, "thread_id": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}, "tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "priority": map[string]any{"type": "integer"}, "enabled": map[string]any{"type": "boolean"}}, "required": []string{"content"}}}
}

func (t *ContextFragmentUpsertTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var rec ContextFragmentRecord
	if err := json.Unmarshal([]byte(args), &rec); err != nil {
		return "", err
	}
	out, err := NewContextFragmentStore(t.Root).Upsert(rec)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 12000)
}

func (t *ContextFragmentRemoveTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_context_fragment_remove", Description: "Remove a reusable context/prompt fragment by id.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *ContextFragmentRemoveTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if err := NewContextFragmentStore(t.Root).Remove(a.ID); err != nil {
		return "", err
	}
	return marshalToolJSON(map[string]any{"removed": safeID(a.ID)}, 4000)
}

func (t *ExternalSessionListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "external_agent_session_list", Description: "List registered external agent sessions, such as scanner/browser/js-reverse/app-test agents.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}}}}
}

func (t *ExternalSessionListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Limit int `json:"limit"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	rows, err := NewExternalSessionStore(t.Root).List(a.Limit)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rows, 16000)
}

func (t *ExternalSessionUpsertTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "external_agent_session_upsert",
		Description: "Register or update an external Agent session endpoint/status so the main Agent can coordinate scanners, browser agents, JS reverse agents, or app testing agents.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"id":       map[string]any{"type": "string"},
			"kind":     map[string]any{"type": "string"},
			"name":     map[string]any{"type": "string"},
			"endpoint": map[string]any{"type": "string"},
			"status":   map[string]any{"type": "string"},
			"meta":     map[string]any{"type": "object"},
		}},
	}
}

func (t *ExternalSessionUpsertTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var rec ExternalSession
	if err := json.Unmarshal([]byte(args), &rec); err != nil {
		return "", err
	}
	if endpoint := strings.TrimRight(strings.TrimSpace(rec.Endpoint), "/"); endpoint != "" {
		normalized, ok := agentloop.URLInScope(endpoint, sc)
		if !ok {
			return "", fmt.Errorf("external Agent endpoint is outside the authorized scope: %s", endpoint)
		}
		rec.Endpoint = normalized
	}
	out, err := NewExternalSessionStore(t.Root).Upsert(rec)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 12000)
}

func (t *ExternalSessionAppendTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "external_agent_session_append",
		Description: "Append an event/result/status update to an external Agent session.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"id":   map[string]any{"type": "string"},
			"type": map[string]any{"type": "string"},
			"text": map[string]any{"type": "string"},
			"data": map[string]any{"type": "object"},
		}, "required": []string{"id"}},
	}
}

func (t *ExternalSessionAppendTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID   string         `json:"id"`
		Type string         `json:"type"`
		Text string         `json:"text"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	rec, err := NewExternalSessionStore(t.Root).Append(a.ID, ExternalSessionEvent{Type: a.Type, Text: a.Text, Data: a.Data})
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 16000)
}

func (t *ExternalSessionArtifactsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "external_agent_session_artifacts",
		Description: "Append standardized artifacts to an external Agent session: files, screenshots, reports, traces, packets, or URLs.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"id": map[string]any{"type": "string"},
			"artifacts": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
				"id":      map[string]any{"type": "string"},
				"kind":    map[string]any{"type": "string"},
				"name":    map[string]any{"type": "string"},
				"path":    map[string]any{"type": "string"},
				"url":     map[string]any{"type": "string"},
				"mime":    map[string]any{"type": "string"},
				"size":    map[string]any{"type": "integer"},
				"sha256":  map[string]any{"type": "string"},
				"summary": map[string]any{"type": "string"},
				"data":    map[string]any{"type": "object"},
			}}},
		}, "required": []string{"id", "artifacts"}},
	}
}

func (t *ExternalSessionArtifactsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID        string             `json:"id"`
		Artifacts []ExternalArtifact `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if len(a.Artifacts) == 0 {
		return "", errors.New("artifacts required")
	}
	rec, err := NewExternalSessionStore(t.Root).AddArtifacts(a.ID, a.Artifacts)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(map[string]any{"id": rec.ID, "artifacts": len(rec.Artifacts), "events": len(rec.Events)}, 8000)
}

func (t *ExternalSessionResultTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "external_agent_session_result",
		Description: "Set a standardized external Agent task result with status, summary, findings, artifacts, and metrics.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"id":      map[string]any{"type": "string"},
			"status":  map[string]any{"type": "string"},
			"summary": map[string]any{"type": "string"},
			"findings": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
				"id":         map[string]any{"type": "string"},
				"title":      map[string]any{"type": "string"},
				"severity":   map[string]any{"type": "string"},
				"url":        map[string]any{"type": "string"},
				"evidence":   map[string]any{"type": "string"},
				"confidence": map[string]any{"type": "number"},
				"data":       map[string]any{"type": "object"},
			}}},
			"artifacts": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"metrics":   map[string]any{"type": "object"},
			"raw":       map[string]any{"type": "object"},
		}, "required": []string{"id"}},
	}
}

func (t *ExternalSessionResultTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
		ExternalResult
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	res := a.ExternalResult
	rec, err := NewExternalSessionStore(t.Root).SetResult(a.ID, res)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(map[string]any{"id": rec.ID, "status": rec.Status, "findings": len(res.Findings), "artifacts": len(rec.Artifacts)}, 8000)
}

func (t *ExternalSessionReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "external_agent_session_read", Description: "Read one external Agent session with full event history.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *ExternalSessionReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	rec, err := NewExternalSessionStore(t.Root).Read(a.ID)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(rec, 24000)
}

func (t runtimeTool) parseThreadArg(args string) (string, error) {
	var a struct {
		ThreadID string `json:"thread_id"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	return t.threadID(a.ThreadID)
}

func threadIDSchema() map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{"thread_id": map[string]any{"type": "string"}}}
}

func marshalToolJSON(v any, max int) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return clampString(string(b), max), nil
}

func safeGraphPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "node"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "node"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}
