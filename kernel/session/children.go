package session

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/permission"
	"xbai/subagent"
	"xbai/tool"
	"xbai/transcript"
)

type childSubagentKey struct{}

// WithChildSubagent tags ctx as executing inside a delegated child subagent.
func WithChildSubagent(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, childSubagentKey{}, true)
}

// InChildSubagent reports whether ctx belongs to a delegated child subagent
// spawned via subagent_run / parallel_subagents / subagent_start.
func InChildSubagent(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(childSubagentKey{}).(bool)
	return v
}

func (s *invocation) addChildren(registry *tool.Registry) {
	if s.runtime == nil || !s.runtime.Subagents {
		return
	}
	options := s.runtime
	registry.Register(subagent.NewSubagentTool(s.spawn, options.MaxDepth))
	registry.Register(&subagent.ParallelTool{Coordinator: &subagent.Coordinator{Spawn: s.spawn, MaxParallel: options.MaxParallel, MaxDepth: options.MaxDepth}})
	for _, name := range []string{"subagent_start", "subagent_status", "subagent_wait", "subagent_cancel"} {
		registry.Register(&subagent.ControlTool{Kind: name, Spawn: s.spawn, MaxDepth: options.MaxDepth, AsyncStart: func() { s.children.Add(1) }, AsyncEnd: s.children.Done})
	}
}
func (s *invocation) spawn(ctx context.Context, request subagent.SubagentRequest) (string, error) {
	s.children.Add(1)
	defer s.children.Done()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := request.Acceptance.Validate(); err != nil {
		return "", err
	}
	roles := subagent.DefaultRoles()
	name := request.Role
	if name == "" {
		name = "worker"
	}
	role, ok := roles[name]
	if !ok {
		return "", fmt.Errorf("unknown child role")
	}
	parent := dispatch.Current(ctx)
	if parent == nil {
		return "", fmt.Errorf("parent runtime unavailable")
	}
	id := request.ID
	if id == "" {
		id = transcript.NewID()
	}
	if request.SessionID != "" {
		id = request.SessionID
	}
	child := s.in
	child.AgentID = id
	child.SessionID = id
	child.ChildName = request.Name
	child.ChildRole = name
	child.acceptance = &request.Acceptance
	child.ReadOnly = s.in.ReadOnly || role.ReadOnly
	if child.ReadOnly {
		child.PermissionMode = permission.ModeReadonly
	}
	child.SystemPrompt = append(append([]string(nil), s.in.SystemPrompt...), role.Prompt, "You are a delegated child. Work only on the supplied goal, within the parent's existing scope, tools and permissions. Return concrete evidence and limitations.")
	// Do not inherit parent's stateful NativeHooks (e.g. parent evidence settle
	// gates, step-budget trackers, or evolution observers) into child subagents.
	child.NativeHooks = nil
	if len(request.OutputSchema) > 0 {
		child.SystemPrompt = append(child.SystemPrompt, strings.TrimSpace(subagent.OutputSchemaPrompt(request.OutputSchema)))
		child.NativeHooks = subagent.WrapHooksWithOutputSchema(child.NativeHooks, request.OutputSchema, 2)
	}
	child.Messages = nil
	child.Todos = nil
	child.Compactor = nil
	child.Control = nil
	child.TokenBudget = 0
	var disabledForSettlement []string
	for _, tl := range child.Tools {
		disabledForSettlement = append(disabledForSettlement, tl.Spec().Name)
	}
	disabledForSettlement = append(disabledForSettlement, tool.SearchExtraToolsName, tool.ExecuteExtraToolName, "subagent_run", "subagent_status", "subagent_cancel")
	child.Settlement = &Settlement{
		MaxTurns:      1,
		DisabledTools: disabledForSettlement,
		Prompt:        "Delegated subagent turn or time budget reached. Without calling any tools, concisely synthesize all concrete findings, evidence, and remaining gaps gathered so far.",
	}
	child.writer = nil
	child.MaxTurns = s.runtime.ChildMaxTurns
	if request.MaxSteps > 0 {
		child.MaxTurns = min(child.MaxTurns, request.MaxSteps)
	}
	if role.MaxSteps > 0 {
		child.MaxTurns = min(child.MaxTurns, role.MaxSteps)
	}
	if s.in.MaxDuration > 0 {
		child.MaxDuration = time.Until(s.started.Add(s.in.MaxDuration))
		if child.MaxDuration <= 0 {
			return "", errDuration
		}
	}
	child.jobs = tool.NewProcessManager(id)
	defer child.jobs.Close()
	if s.in.WorkingDir != "" {
		store := transcript.NewConversationStore(filepath.Join(s.in.WorkingDir, ".xbai", "child-transcripts"))
		release, err := store.Acquire(id)
		if err != nil {
			return "", err
		}
		defer release()
		child.writer = store.Writer(id, parent.ID, request.Name)
		if request.SessionID != "" {
			records, err := store.Load(id, parent.ID)
			if err != nil {
				return "", fmt.Errorf("child does not belong to this parent: %w", err)
			}
			messages := llm.ExpandMessages(transcript.Messages(records))
			child.writer.SetLeaf(transcript.BuildTree(records).LeafID(), len(messages))
			child.Messages = llm.RepairPendingToolTail(messages)
		}
	} else if request.SessionID != "" {
		return "", fmt.Errorf("persistent workspace required to resume child")
	}
	child.Messages = append(child.Messages, llm.UserText(request.Goal))
	if child.writer != nil {
		if err := child.writer.Checkpoint(child.Messages); err != nil {
			return "", err
		}
	}
	childCtx := context.WithValue(ctx, childSubagentKey{}, true)
	var terminal *Terminal
	for event, err := range Query(childCtx, child, s.deps) {
		if err != nil {
			return "", err
		}
		if event.Terminal != nil {
			terminal = event.Terminal
		}
		if event.ToolUse != nil {
			s.send(Event{Kind: KindProgress, Text: "child " + id + ": " + event.ToolUse.Name})
		}
	}
	if terminal == nil {
		return "", fmt.Errorf("child returned no terminal state")
	}
	s.mu.Lock()
	s.childUsage = s.childUsage.Add(terminal.Usage)
	s.mu.Unlock()
	if terminal.Err != nil {
		return "", terminal.Err
	}
	hasAcceptance := len(request.Acceptance.Files) > 0 || len(request.Acceptance.Checks) > 0 || request.Acceptance.OutputContains != "" || len(request.Acceptance.OutputJSON) > 0
	if terminal.Reason != ReasonCompleted {
		if (terminal.Reason == ReasonMaxTurns || terminal.Reason == ReasonTimeout) && !hasAcceptance && strings.TrimSpace(terminal.Text) != "" {
			record, _ := dispatch.FromContext(ctx).Registry.Get(id)
			raw, err := json.Marshal(map[string]any{"id": id, "state": record.State, "partial": true, "terminal_reason": string(terminal.Reason), "output": terminal.Text, "verified": record.Verified})
			return string(raw), err
		}
		return "", fmt.Errorf("child ended with %s", terminal.Reason)
	}
	record, _ := dispatch.FromContext(ctx).Registry.Get(id)
	raw, err := json.Marshal(map[string]any{"id": id, "state": record.State, "output": terminal.Text, "verified": record.Verified})
	return string(raw), err
}
