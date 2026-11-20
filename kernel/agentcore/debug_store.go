package agentcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type DebugStore struct {
	Root string
}

type DebugContext struct {
	ThreadID     string           `json:"thread_id"`
	TaskID       string           `json:"task_id,omitempty"`
	Goal         string           `json:"goal"`
	SystemPrompt string           `json:"system_prompt,omitempty"`
	Scope        models.Scope     `json:"scope"`
	Tools        []llm.ToolSpec   `json:"tools,omitempty"`
	ModelCalls   []DebugModelCall `json:"model_calls,omitempty"`
	ModelOutputs []DebugOutput    `json:"model_outputs,omitempty"`
	ToolTrace    []DebugOutput    `json:"tool_trace,omitempty"`
	Evidence     []string         `json:"evidence,omitempty"`
	CreatedAt    time.Time        `json:"created_at"`
	UpdatedAt    time.Time        `json:"updated_at"`
}

type DebugOutput struct {
	Type      string         `json:"type"`
	StepNo    int            `json:"step_no,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	Args      map[string]any `json:"args,omitempty"`
	Text      string         `json:"text,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

type DebugModelCall struct {
	StepNo        int             `json:"step_no"`
	Attempt       int             `json:"attempt"`
	MessageCount  int             `json:"message_count"`
	InputMessages []DebugMessage  `json:"input_messages,omitempty"`
	ToolCount     int             `json:"tool_count"`
	Model         string          `json:"model,omitempty"`
	Usage         map[string]any  `json:"usage,omitempty"`
	Content       string          `json:"content,omitempty"`
	ToolCalls     []DebugToolCall `json:"tool_calls,omitempty"`
	Tools         []llm.ToolSpec  `json:"tools,omitempty"`
	Error         string          `json:"error,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

type DebugMessage struct {
	Role       string          `json:"role"`
	Content    string          `json:"content,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	ToolCalls  []DebugToolCall `json:"tool_calls,omitempty"`
}

type DebugToolCall struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

type DebugDiagnoseOptions struct {
	StepNo        int
	Tool          string
	IncludePrompt bool
}

func NewDebugStore(root string) DebugStore {
	return DebugStore{Root: filepath.Clean(root)}
}

func (s DebugStore) Start(threadID, taskID, goal, systemPrompt string, scope models.Scope, tools []llm.ToolSpec) error {
	threadID = safeID(threadID)
	if threadID == "" {
		return errors.New("thread id required")
	}
	now := time.Now().UTC()
	ctx := DebugContext{
		ThreadID:     threadID,
		TaskID:       taskID,
		Goal:         redactRecordedText(goal),
		SystemPrompt: redactRecordedText(systemPrompt),
		Scope:        scope,
		Tools:        tools,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	return s.write(&ctx)
}

func (s DebugStore) Append(threadID string, ev Event) error {
	ctx, err := s.Read(threadID)
	if err != nil {
		return err
	}
	args := cloneDebugMap(ev.Args)
	redactDebugMap(args)
	out := DebugOutput{Type: string(ev.Type), StepNo: ev.StepNo, Tool: ev.Tool, Args: args, Text: redactRecordedText(ev.Text), CreatedAt: ev.CreatedAt}
	switch ev.Type {
	case EventModelThought, EventTaskFinal, EventTaskError:
		ctx.ModelOutputs = append(ctx.ModelOutputs, out)
	case EventToolCall, EventToolResult, EventToolBlocked:
		ctx.ToolTrace = append(ctx.ToolTrace, out)
	}
	for _, f := range ev.Files {
		if strings.TrimSpace(f) != "" {
			ctx.Evidence = append(ctx.Evidence, f)
		}
	}
	ctx.UpdatedAt = time.Now().UTC()
	return s.write(ctx)
}

func (s DebugStore) AppendModelCall(threadID string, call DebugModelCall) error {
	ctx, err := s.Read(threadID)
	if err != nil {
		return err
	}
	if call.CreatedAt.IsZero() {
		call.CreatedAt = time.Now().UTC()
	}
	call.Content = redactRecordedText(clampString(call.Content, 8000))
	call.Error = redactRecordedText(call.Error)
	call.InputMessages = clampDebugMessages(call.InputMessages, 80)
	for i := range call.ToolCalls {
		call.ToolCalls[i].Arguments = policy.RedactArgs(clampString(call.ToolCalls[i].Arguments, 4000))
	}
	call.Usage = cloneDebugMap(call.Usage)
	redactDebugMap(call.Usage)
	ctx.ModelCalls = append(ctx.ModelCalls, call)
	ctx.UpdatedAt = time.Now().UTC()
	return s.write(ctx)
}

func clampDebugMessages(rows []DebugMessage, limit int) []DebugMessage {
	if len(rows) == 0 {
		return nil
	}
	if limit <= 0 {
		limit = 80
	}
	if len(rows) > limit {
		rows = rows[len(rows)-limit:]
	}
	out := make([]DebugMessage, len(rows))
	for i, row := range rows {
		row.Content = redactRecordedText(clampString(row.Content, 4000))
		for j := range row.ToolCalls {
			row.ToolCalls[j].Arguments = policy.RedactArgs(clampString(row.ToolCalls[j].Arguments, 2000))
		}
		out[i] = row
	}
	return out
}

func (s DebugStore) Read(threadID string) (*DebugContext, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	var out DebugContext
	if err := readJSONFile(filepath.Join(s.Root, "debug", threadID+".json"), &out); err != nil {
		return nil, err
	}
	redactDebugContext(&out)
	return &out, nil
}

func (s DebugStore) Diagnose(threadID string, opts DebugDiagnoseOptions) (map[string]any, error) {
	ctx, err := s.Read(threadID)
	if err != nil {
		return nil, err
	}
	toolName := strings.TrimSpace(opts.Tool)
	stepNo := opts.StepNo
	callEvent := findDebugOutput(ctx.ToolTrace, stepNo, toolName, string(EventToolCall))
	if callEvent == nil && stepNo == 0 && toolName != "" {
		callEvent = findLatestDebugOutput(ctx.ToolTrace, toolName, string(EventToolCall))
	}
	if callEvent != nil {
		stepNo = callEvent.StepNo
		if toolName == "" {
			toolName = callEvent.Tool
		}
	}
	resultEvent := findDebugOutput(ctx.ToolTrace, stepNo, toolName, string(EventToolResult))
	blockedEvent := findDebugOutput(ctx.ToolTrace, stepNo, toolName, string(EventToolBlocked))
	modelCall := findDebugModelCall(ctx.ModelCalls, stepNo, toolName)
	schema := findDebugToolSchema(ctx.Tools, toolName)
	if modelCall != nil {
		if callSchema := findDebugToolSchema(modelCall.Tools, toolName); callSchema != nil {
			schema = callSchema
		}
	}
	out := map[string]any{
		"thread_id": ctx.ThreadID,
		"task_id":   ctx.TaskID,
		"goal":      ctx.Goal,
		"step_no":   stepNo,
		"tool":      toolName,
		"scope":     ctx.Scope,
		"summary":   debugDiagnosisSummary(modelCall, callEvent, resultEvent, blockedEvent),
	}
	if opts.IncludePrompt {
		out["system_prompt"] = clampString(ctx.SystemPrompt, 12000)
	}
	if modelCall != nil {
		out["model_call"] = modelCall
	}
	if schema != nil {
		out["tool_schema"] = schema
	}
	if callEvent != nil {
		out["tool_call_event"] = callEvent
	}
	if resultEvent != nil {
		out["tool_result_event"] = resultEvent
	}
	if blockedEvent != nil {
		out["tool_blocked_event"] = blockedEvent
	}
	if len(ctx.Evidence) > 0 {
		out["evidence"] = uniqueDebugStrings(ctx.Evidence, 50)
	}
	return out, nil
}

func findDebugOutput(rows []DebugOutput, stepNo int, tool, typ string) *DebugOutput {
	tool = strings.TrimSpace(tool)
	for i := range rows {
		row := rows[i]
		if typ != "" && row.Type != typ {
			continue
		}
		if stepNo > 0 && row.StepNo != stepNo {
			continue
		}
		if tool != "" && row.Tool != tool {
			continue
		}
		return &rows[i]
	}
	return nil
}

func findLatestDebugOutput(rows []DebugOutput, tool, typ string) *DebugOutput {
	tool = strings.TrimSpace(tool)
	for i := len(rows) - 1; i >= 0; i-- {
		row := rows[i]
		if typ != "" && row.Type != typ {
			continue
		}
		if tool != "" && row.Tool != tool {
			continue
		}
		return &rows[i]
	}
	return nil
}

func findDebugModelCall(rows []DebugModelCall, stepNo int, tool string) *DebugModelCall {
	tool = strings.TrimSpace(tool)
	var best *DebugModelCall
	for i := range rows {
		row := rows[i]
		if stepNo > 0 && row.StepNo > stepNo {
			continue
		}
		if tool != "" {
			matched := false
			for _, tc := range row.ToolCalls {
				if tc.Name == tool {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if best == nil || row.StepNo >= best.StepNo {
			best = &rows[i]
		}
	}
	return best
}

func findDebugToolSchema(rows []llm.ToolSpec, tool string) *llm.ToolSpec {
	tool = strings.TrimSpace(tool)
	if tool == "" {
		return nil
	}
	for i := range rows {
		if rows[i].Name == tool {
			return &rows[i]
		}
	}
	return nil
}

func debugDiagnosisSummary(model *DebugModelCall, call, result, blocked *DebugOutput) string {
	var parts []string
	if model != nil {
		parts = append(parts, fmt.Sprintf("model step=%d attempt=%d model=%s requested %d tool call(s)", model.StepNo, model.Attempt, firstNonEmpty(model.Model, "unknown"), len(model.ToolCalls)))
	}
	if call != nil {
		parts = append(parts, fmt.Sprintf("tool_call step=%d tool=%s", call.StepNo, call.Tool))
	}
	if result != nil {
		parts = append(parts, fmt.Sprintf("tool_result bytes=%d", len(result.Text)))
	}
	if blocked != nil {
		parts = append(parts, "tool_blocked: "+clampString(blocked.Text, 300))
	}
	if len(parts) == 0 {
		return "no matching model/tool debug records found"
	}
	return strings.Join(parts, "; ")
}

func uniqueDebugStrings(rows []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, row := range rows {
		row = strings.TrimSpace(row)
		if row == "" || seen[row] {
			continue
		}
		seen[row] = true
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (s DebugStore) write(ctx *DebugContext) error {
	redactDebugContext(ctx)
	dir := filepath.Join(s.Root, "debug")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(dir, safeID(ctx.ThreadID)+".json"), ctx)
}

func redactDebugContext(ctx *DebugContext) {
	if ctx == nil {
		return
	}
	ctx.Goal = redactRecordedText(ctx.Goal)
	ctx.SystemPrompt = redactRecordedText(ctx.SystemPrompt)
	ctx.Tools = redactDebugToolSpecs(ctx.Tools)
	for i := range ctx.ModelOutputs {
		ctx.ModelOutputs[i].Text = redactRecordedText(ctx.ModelOutputs[i].Text)
		redactDebugMap(ctx.ModelOutputs[i].Args)
	}
	for i := range ctx.ToolTrace {
		ctx.ToolTrace[i].Text = redactRecordedText(ctx.ToolTrace[i].Text)
		redactDebugMap(ctx.ToolTrace[i].Args)
	}
	for i := range ctx.ModelCalls {
		ctx.ModelCalls[i].Content = redactRecordedText(ctx.ModelCalls[i].Content)
		ctx.ModelCalls[i].Error = redactRecordedText(ctx.ModelCalls[i].Error)
		ctx.ModelCalls[i].InputMessages = clampDebugMessages(ctx.ModelCalls[i].InputMessages, 80)
		for j := range ctx.ModelCalls[i].ToolCalls {
			ctx.ModelCalls[i].ToolCalls[j].Arguments = policy.RedactArgs(ctx.ModelCalls[i].ToolCalls[j].Arguments)
		}
		redactDebugMap(ctx.ModelCalls[i].Usage)
		ctx.ModelCalls[i].Tools = redactDebugToolSpecs(ctx.ModelCalls[i].Tools)
	}
}

func redactDebugToolSpecs(specs []llm.ToolSpec) []llm.ToolSpec {
	if len(specs) == 0 {
		return nil
	}
	out := make([]llm.ToolSpec, len(specs))
	for i, spec := range specs {
		spec.Description = redactRecordedText(spec.Description)
		spec.Parameters = cloneDebugMap(spec.Parameters)
		redactDebugMap(spec.Parameters)
		out[i] = spec
	}
	return out
}

func cloneDebugMap(input map[string]any) map[string]any {
	if input == nil {
		return nil
	}
	body, err := json.Marshal(input)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if json.Unmarshal(body, &out) != nil {
		return map[string]any{}
	}
	return out
}
