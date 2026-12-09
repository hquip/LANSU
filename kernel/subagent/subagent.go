package subagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"xbai/harness"
	"xbai/hook"
	"xbai/tool"
	"xbai/transcript"

	"xbai/acceptance"
	"xbai/config"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/operation"
	policy "xbai/permission"
	models "xbai/scope"
)

const defaultSubagentMaxDepth = 2
const defaultChildMaxSteps = 8

const defaultSubagentSystemPrompt = `You are a focused subagent delegated a single, well-scoped subtask by a parent agent.
Complete only the delegated task using the available tools.
When done, reply with a concise result the parent can act on: the answer plus key evidence or file references. Do not ask the parent questions.`

// SubagentRequest describes a delegated subtask.
type SubagentRequest struct {
	TaskID       string
	DependsOn    []string
	Priority     int
	MaxAttempts  int
	ID           string
	Acceptance   acceptance.Spec
	OutputSchema map[string]any
	Role         string
	SessionID    string
	Name         string
	Goal         string
	SystemPrompt string
	Scope        models.Scope
	MaxSteps     int
}

type subagentDepthKey struct{}

func subagentDepth(ctx context.Context) int {
	if ctx == nil {
		return 0
	}
	d, _ := ctx.Value(subagentDepthKey{}).(int)
	return d
}

func withSubagentDepth(ctx context.Context, depth int) context.Context {
	return context.WithValue(ctx, subagentDepthKey{}, depth)
}

// SubagentTool lets the parent agent delegate a scoped subtask to a nested
// agent run. Recursion is bounded by MaxDepth using a context-carried counter.
type SubagentTool struct {
	Spawn    func(ctx context.Context, req SubagentRequest) (string, error)
	MaxDepth int
}

// NewSubagentTool constructs the subagent_run tool.
func NewSubagentTool(spawn func(ctx context.Context, req SubagentRequest) (string, error), maxDepth int) *SubagentTool {
	if maxDepth <= 0 {
		maxDepth = defaultSubagentMaxDepth
	}
	return &SubagentTool{Spawn: spawn, MaxDepth: maxDepth}
}

func (t *SubagentTool) Active() bool         { return false }
func (t *SubagentTool) DelegatesTools() bool { return true }

// Effects marks delegation itself as read-equivalent: the subagent's own tool
// calls are gated individually by the same approver, so gating the delegation
// too would double-prompt for the same work.
func (t *SubagentTool) Effects() policy.Effects { return policy.Effects{policy.EffectRead} }

func (t *SubagentTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "subagent_run",
		Description: "Delegate a focused subtask to a nested agent and return its result. Use for self-contained investigations or parallel-decomposable work. Provide a clear, complete goal; the subagent does not share your conversation.",
		Parameters: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"name":       map[string]any{"type": "string", "description": "Short label for the subtask."},
				"goal":       map[string]any{"type": "string", "description": "Self-contained instruction for the subagent."},
				"max_steps":  map[string]any{"type": "integer", "description": "Optional step budget for the subagent."},
				"session_id":    map[string]any{"type": "string", "description": "Resume an existing child session belonging to this parent."},
				"acceptance":    AcceptanceSchema(),
				"output_schema": map[string]any{"type": "object", "description": "Optional JSON Schema that the subagent final output must satisfy."},
				"role":          map[string]any{"type": "string", "description": "Host-defined role: worker, auditor, researcher, reviewer, or a configured role."},
			},
			"required": []string{"goal"},
		},
	}
}

func (t *SubagentTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	if t.Spawn == nil {
		return "", errors.New("subagent spawner is not configured")
	}
	maxDepth := t.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultSubagentMaxDepth
	}
	if depth := subagentDepth(ctx); depth >= maxDepth {
		return "", fmt.Errorf("subagent depth limit %d reached; cannot nest further", maxDepth)
	}
	var input struct {
		Name         string          `json:"name"`
		Goal         string          `json:"goal"`
		MaxSteps     int             `json:"max_steps"`
		SessionID    string          `json:"session_id"`
		Role         string          `json:"role"`
		Acceptance   acceptance.Spec `json:"acceptance"`
		OutputSchema map[string]any  `json:"output_schema"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if strings.TrimSpace(input.Goal) == "" {
		return "", errors.New("goal is required")
	}
	childCtx := withSubagentDepth(ctx, subagentDepth(ctx)+1)
	var final string
	err := dispatch.Suspend(ctx, func() error {
		var runErr error
		final, runErr = t.Spawn(childCtx, SubagentRequest{
			Name:         strings.TrimSpace(input.Name),
			Goal:         input.Goal,
			Scope:        scope,
			MaxSteps:     input.MaxSteps,
			SessionID:    input.SessionID,
			Role:         input.Role,
			Acceptance:   input.Acceptance,
			OutputSchema: input.OutputSchema,
		})
		return runErr
	})
	if err != nil {
		return "", fmt.Errorf("subagent %q failed: %w", input.Name, err)
	}
	return formatSubagentResult(input.Name, final), nil
}

func formatSubagentResult(name, final string) string {
	name = strings.TrimSpace(name)
	final = strings.TrimSpace(final)
	if final == "" {
		final = "(subagent returned no final answer)"
	}
	if name == "" {
		name = "subagent"
	}
	return fmt.Sprintf("[subagent %s result]\n%s", name, final)
}

// InProcessSpawner runs subagents in the same process using a nested Runner. It
// is stateless with respect to depth (depth travels in the context), so a
// single instance can be shared across all nesting levels.
type InProcessSpawner struct {
	CheckRunner          acceptance.CheckRunner
	WorkspaceRoot        string
	WorkspaceFactory     func(context.Context, string, string, *tool.Registry) (*tool.Registry, string, func(context.Context, bool) (string, error), error)
	OperationJournal     *operation.Store
	Roles                map[string]config.SubagentRole
	Planning             *policy.Planning
	SkillToolGates       map[string][]string
	OutputRecoveryTurns  int
	Notifications        func(context.Context) []string
	ContextBackend       string
	ContextRoot          string
	AllowedTools         []string
	Hooks                *hook.Hooks
	Store                *transcript.Store
	ParentSessionID      string
	OutputRoot           string
	ContextWindowTokens  int
	MaxConcurrency       int
	PrepareToolArguments func(context.Context, string, string) (string, error)
	BeforeTool           func(context.Context, string, string) (context.Context, error)
	ToolSpecTransform    func(llm.ToolSpec) llm.ToolSpec
	VisibleToolNames     func(context.Context) ([]string, error)
	Cfg                  config.LLMConfig
	Provider             llm.Provider
	Tools                *tool.Registry
	Approver             policy.Approver
	MaxSteps             int
	DeferredToolNames    []string
	SettlementTurns      int
	StreamRules          []harness.StreamRule
	MaxStreamRollbacks   int
	SystemPrompt         string
	// Emit optionally observes each subagent step, tagged with the subtask name.
	Emit func(name string, step harness.Step)
}

// Spawn starts a nested run and returns its final answer.
func (s *InProcessSpawner) Spawn(ctx context.Context, req SubagentRequest) (final string, runErr error) {
	if s == nil || s.Provider == nil {
		return "", errors.New("subagent provider is not configured")
	}
	role, roleErr := s.role(req.Role)
	if roleErr != nil {
		return "", roleErr
	}
	parentTools, parentApprover, parentProvider := s.Tools, s.Approver, s.Provider
	parentLimit := s.MaxSteps
	workspaceRoot := s.WorkspaceRoot
	if inherited, ok := ctx.Value(roleKey{}).(inheritedRole); ok {
		if inherited.workspace != "" {
			workspaceRoot = inherited.workspace
		}
		parentTools, parentApprover, parentProvider = inherited.tools, inherited.approver, inherited.provider
		role.ReadOnly = role.ReadOnly || inherited.readonly
		if inherited.maxSteps > 0 && (parentLimit <= 0 || inherited.maxSteps < parentLimit) {
			parentLimit = inherited.maxSteps
		}
	}
	selectedTools := roleTools(parentTools, role.Tools)
	if len(role.Tools) > 0 && selectedTools.Len() == 0 {
		return "", fmt.Errorf("child role has no tools available inside its parent allowlist")
	}
	selectedApprover := roleApprover{parent: parentApprover, readonly: role.ReadOnly}
	if role.ReadOnly {
		selectedTools.Unregister("exit_plan_mode")
	}
	selectedProvider := parentProvider
	selectedCfg := s.Cfg
	selectedWindow := s.ContextWindowTokens
	if role.ModelRoute != nil {
		var err error
		selectedProvider, selectedCfg, err = routedProvider(s.Cfg, role.ModelRoute)
		if err != nil {
			return "", err
		}
		selectedProvider = &roleProvider{base: selectedProvider, prior: parentProvider}
		selectedWindow = selectedCfg.ContextWindowTokens
	}
	if role.MaxModelCalls > 0 {
		selectedProvider = &roleProvider{base: selectedProvider, max: role.MaxModelCalls}
	}
	system := strings.TrimSpace(req.SystemPrompt)
	if system == "" {
		system = strings.TrimSpace(s.SystemPrompt)
	}
	if system == "" {
		system = defaultSubagentSystemPrompt
	}
	if role.Prompt != "" {
		system += "\n\n[host-defined child role]\n" + role.Prompt
	}
	if len(req.OutputSchema) > 0 {
		system += OutputSchemaPrompt(req.OutputSchema)
	}
	maxSteps := req.MaxSteps
	if maxSteps <= 0 {
		maxSteps = s.MaxSteps
	}
	if maxSteps <= 0 {
		maxSteps = defaultChildMaxSteps
	}
	// A model-selected child budget may narrow, never exceed, its host limit.
	if s.MaxSteps > 0 && maxSteps > s.MaxSteps {
		maxSteps = s.MaxSteps
	}
	if role.MaxSteps > 0 && maxSteps > role.MaxSteps {
		maxSteps = role.MaxSteps
	}
	if parentLimit > 0 && maxSteps > parentLimit {
		maxSteps = parentLimit
	}
	name := req.Name
	parent := harness.SessionID(ctx)
	if parent == "" {
		parent = s.ParentSessionID
	}
	id := req.SessionID
	if id == "" {
		id = req.ID
		if id == "" {
			id = transcript.NewID()
		}
	}
	if !transcript.IsSafeName(id) {
		return "", fmt.Errorf("invalid child session ID")
	}
	if e := req.Acceptance.Validate(); e != nil {
		return "", e
	}
	if len(req.Acceptance.Checks) > 0 && role.ReadOnly {
		return "", fmt.Errorf("read-only child roles cannot execute acceptance checks")
	}
	if len(req.Acceptance.Checks) > 0 {
		if _, a := selectedTools.Get("workspace_run_command"); !a {
			if _, b := selectedTools.Get("workspace_verify"); !b {
				return "", fmt.Errorf("child tool allowlist does not permit test execution")
			}
		}
	}
	if len(req.Acceptance.Checks) > 0 && s.CheckRunner == nil {
		return "", fmt.Errorf("trusted acceptance checks are not configured")
	}
	runtime := dispatch.FromContext(ctx)
	if runtime == nil {
		runtime = dispatch.New(dispatch.Limits{}, "")
		ctx = dispatch.WithRuntime(ctx, runtime)
	}
	var lease *dispatch.Lease
	ctx, lease, roleErr = runtime.Enter(ctx, id, parent, name, req.Role, workspaceRoot)
	if roleErr != nil {
		return "", roleErr
	}
	defer func() {
		if e := runtime.Registry.Err(); e != nil {
			runErr = errors.Join(runErr, e)
		}
		lease.End(runErr)
	}()
	var finishWorkspace func(context.Context, bool) (string, error)
	if s.WorkspaceFactory != nil {
		var err error
		selectedTools, workspaceRoot, finishWorkspace, err = s.WorkspaceFactory(ctx, id, workspaceRoot, selectedTools)
		if err != nil {
			return "", err
		}
		defer func() {
			detail, e := finishWorkspace(ctx, runErr == nil)
			if detail != "" {
				final += "\n" + detail
			}
			if e != nil {
				runErr = errors.Join(runErr, e)
			}
		}()
	}
	var seed []llm.ChatMessage
	if req.SessionID != "" && s.Store == nil {
		return "", fmt.Errorf("child resume requires a transcript store")
	}
	var writer *transcript.Writer
	if s.Store != nil {
		release, err := s.Store.Acquire(id)
		if err != nil {
			return "", err
		}
		defer release()
		writer = s.Store.Writer(id, parent, name)
		if req.SessionID != "" {
			records, err := s.Store.Load(id, parent)
			if err != nil {
				return "", err
			}
			seed = transcript.Messages(records)
			if s.OperationJournal != nil {
				seed, err = s.OperationJournal.RecoverMessages(id, seed, req.Scope, func(name, args string) bool { t, ok := selectedTools.Get(name); return ok && tool.PureRead(t, args) })
				if err != nil {
					return "", err
				}
			}
			writer.SetLeaf(transcript.BuildTree(records).LeafID(), len(seed))
		}
		if err := writer.Append("start", req.Goal); err != nil {
			return "", err
		}
	}
	executionCtx := ctx
	if s.WorkspaceFactory != nil {
		executionCtx = harness.WithWorkspaceBoundary(ctx, workspaceRoot)
	}
	childCtx, cancel := context.WithCancel(executionCtx)
	childCtx = context.WithValue(childCtx, roleKey{}, inheritedRole{tools: selectedTools, approver: selectedApprover, provider: selectedProvider, readonly: role.ReadOnly, maxSteps: maxSteps, workspace: workspaceRoot})
	defer cancel()
	var checkpointErr error
	ev := hook.SessionEvent{SessionID: id, ParentID: parent, Name: name, Goal: req.Goal}
	harness.FireSubagentStart(ctx, s.Hooks, ev)
	defer func() {
		if runErr != nil {
			ev.Error = runErr.Error()
		}
		harness.FireSubagentEnd(ctx, s.Hooks, ev)
		if writer != nil {
			status := "completed"
			if runErr != nil {
				status = runErr.Error()
			}
			if err := writer.Append("end", status); err != nil {
				runErr = errors.Join(runErr, err)
			}
		}
	}()
	var outputs *tool.OutputStore
	if s.OutputRoot != "" {
		outputs = tool.NewOutputStore(filepath.Join(s.OutputRoot, id))
	}
	childHooks := WrapHooksWithOutputSchema(s.Hooks, req.OutputSchema, defaultOutputSchemaRepairs)
	child := &harness.Runner{
		OperationJournal: s.OperationJournal,
		Planning:         s.Planning, SkillToolGates: s.SkillToolGates, OutputRecoveryTurns: s.OutputRecoveryTurns, Notifications: s.Notifications, ContextBackend: s.ContextBackend,
		RuntimeToolAllowlist: append([]string(nil), s.AllowedTools...),
		SessionID:            id, ParentSessionID: parent, Hooks: childHooks,
		ContextWindowTokens: selectedWindow, MaxConcurrency: s.MaxConcurrency, OutputStore: outputs,
		SeedMessages: seed,
		FullCheckpoint: func(messages []llm.ChatMessage) {
			if writer != nil && checkpointErr == nil {
				checkpointErr = writer.Checkpoint(messages)
				if checkpointErr != nil {
					cancel()
				}
			}
		},
		Trace: func(trace harness.LLMTrace) {
			if writer != nil && checkpointErr == nil {
				var names []string
				for _, spec := range trace.Tools {
					names = append(names, spec.Name)
				}
				checkpointErr = writer.Model(transcript.ModelTrace{Purpose: trace.Purpose, Model: trace.Model, Step: trace.StepNo, Attempt: trace.Attempt, Messages: trace.Messages, Tools: names, FinishReason: trace.FinishReason, Error: trace.Error}, llm.NormalizeUsage(trace.Usage))
				if checkpointErr != nil {
					cancel()
				}
			}
		},
		DeferredToolNames:    append([]string(nil), s.DeferredToolNames...),
		SettlementTurns:      s.SettlementTurns,
		StreamRules:          append([]harness.StreamRule(nil), s.StreamRules...),
		MaxStreamRollbacks:   s.MaxStreamRollbacks,
		PrepareToolArguments: s.PrepareToolArguments,
		BeforeTool:           s.BeforeTool,
		ToolSpecTransform:    s.ToolSpecTransform,
		VisibleToolNames:     s.VisibleToolNames,
		Cfg:                  selectedCfg,
		Provider:             selectedProvider,
		Tools:                selectedTools,
		Approver:             selectedApprover,
		MaxSteps:             maxSteps,
		MaxContextChars:      s.Cfg.MaxContextChars,
		Emit: func(step harness.Step) {
			if s.Emit != nil {
				s.Emit(name, step)
			}
		},
	}
	if len(role.Tools) > 0 {
		child.RuntimeToolAllowlist = selectedTools.Names()
	}
	if s.ContextRoot != "" {
		child.ContextRoot = filepath.Join(s.ContextRoot, id)
	}
	if s.Cfg.CompactionLLMSummary {
		child.EnableModelSummary(selectedProvider)
	}
	childScope := req.Scope
	if role.ReadOnly {
		childScope.ActiveAllowed = false
	}
	final, runErr = child.Run(childCtx, system, req.Goal, childScope)
	if runErr == nil && len(req.OutputSchema) > 0 {
		if structured, err := ValidateStructuredOutput(req.OutputSchema, final); err != nil {
			runErr = fmt.Errorf("subagent output failed output_schema validation: %w", err)
		} else {
			final = string(structured)
		}
	}
	if runErr == nil {
		dispatch.Phase(ctx, "accepting", "")
		root := workspaceRoot
		result, e := acceptance.Check(childCtx, root, final, req.Acceptance, s.CheckRunner)
		runtime.Registry.Finish(id, final, result)
		if e != nil {
			runErr = e
		}

	}
	if checkpointErr != nil {
		runErr = errors.Join(runErr, checkpointErr)
	}
	if s.Store != nil {
		final = fmt.Sprintf("[child_session:%s parent:%s]\n%s", id, parent, final)
	}
	return final, runErr
}
