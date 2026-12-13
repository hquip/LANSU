package tool

import (
	"context"
	"encoding/json"
	"strings"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

// Tool retains the legacy Active method so existing tools migrate unchanged.
// New tools should also implement EffectsTool or DynamicEffectsTool.
type Tool interface {
	Spec() llm.ToolSpec
	Active() bool
	Call(context.Context, string, models.Scope) (string, error)
}

type EffectsTool interface {
	Effects() policy.Effects
}

type DynamicEffectsTool interface {
	EffectsFor(args string) policy.Effects
}

type RiskTool interface {
	Risk() policy.Risk
}

type DynamicRiskTool interface {
	RiskFor(args string) policy.Risk
}

// ConcurrencyTool is explicit opt-in; read-only effects alone never authorize
// parallel execution. Delegation tools gate their concrete child operations.
type ConcurrencyTool interface{ IsConcurrencySafe(string) bool }
type DelegationTool interface{ DelegatesTools() bool }
type StandingInstructionTool interface {
	StandingInstruction(string, string) (string, string)
}
type SkillIdentityTool interface{ SkillIdentities(string) []string }

func ConcurrencySafe(t Tool, args string) bool {
	if t == nil {
		return false
	}
	safe, ok := t.(ConcurrencyTool)
	if !ok || !safe.IsConcurrencySafe(args) {
		return false
	}
	for _, effect := range ToolEffects(t, args) {
		if effect != policy.EffectRead && effect != policy.EffectNetwork {
			return false
		}
	}
	return true
}

type Registry struct {
	tools map[string]Tool
	order []string
}

func NewRegistry(initial ...Tool) *Registry {
	r := &Registry{tools: map[string]Tool{}}
	for _, t := range initial {
		r.Register(t)
	}
	return r
}

func (r *Registry) Register(tool Tool) {
	if r == nil || tool == nil {
		return
	}
	name := strings.TrimSpace(tool.Spec().Name)
	if name == "" {
		return
	}
	if r.tools == nil {
		r.tools = make(map[string]Tool)
	}
	if _, exists := r.tools[name]; !exists {
		r.order = append(r.order, name)
	}
	r.tools[name] = tool
}

func (r *Registry) Unregister(name string) bool {
	if r == nil || name == "" {
		return false
	}
	if _, ok := r.tools[name]; !ok {
		return false
	}
	delete(r.tools, name)
	for i, existing := range r.order {
		if existing == name {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	return true
}

func (r *Registry) Get(name string) (Tool, bool) {
	if r == nil {
		return nil, false
	}
	tool, ok := r.tools[name]
	return tool, ok
}

func (r *Registry) Specs() []llm.ToolSpec {
	if r == nil {
		return nil
	}
	out := make([]llm.ToolSpec, 0, len(r.order))
	for _, name := range r.order {
		if tool := r.tools[name]; tool != nil {
			out = append(out, tool.Spec())
		}
	}
	return out
}

func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.order)
}

func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	return append([]string(nil), r.order...)
}

// ToolEffects resolves explicit metadata first, then conservatively classifies
// known legacy tool names. Unrecognized legacy tools remain unknown.
func ToolEffects(tool Tool, args string) policy.Effects {
	if tool == nil {
		return policy.Effects{policy.EffectUnknown}
	}
	if dynamic, ok := tool.(DynamicEffectsTool); ok {
		return dynamic.EffectsFor(args).Normalize()
	}
	if static, ok := tool.(EffectsTool); ok {
		return static.Effects().Normalize()
	}
	if effects := legacyToolEffects(tool.Spec().Name, args); len(effects) > 0 {
		return effects.Normalize()
	}
	if tool.Active() {
		// Active is legacy metadata, not a positive claim about the concrete
		// effect. Preserve the network hint but retain unknown so auto mode cannot
		// silently approve an unclassified extension.
		return policy.Effects{policy.EffectNetwork, policy.EffectUnknown}
	}
	return policy.Effects{policy.EffectUnknown}
}

type Unwrapper interface {
	Unwrap() Tool
}

// UnwrapAs walks a decorator chain (via Unwrap() Tool) and returns the first
// value satisfying T. Guarded at 16 hops to prevent cycles.
func UnwrapAs[T any](v any) (T, bool) {
	var zero T
	cur := v
	for i := 0; i < 16 && cur != nil; i++ {
		if matched, ok := cur.(T); ok {
			return matched, true
		}
		u, ok := cur.(Unwrapper)
		if !ok {
			break
		}
		next := u.Unwrap()
		if next == nil {
			break
		}
		cur = next
	}
	return zero, false
}

func ToolRisk(tool Tool, args string, effects policy.Effects) policy.Risk {
	risk := policy.AssessRisk(effects)
	if dynamic, ok := UnwrapAs[DynamicRiskTool](tool); ok {
		return policy.MaxRisk(risk, dynamic.RiskFor(args))
	}
	if static, ok := UnwrapAs[RiskTool](tool); ok {
		return policy.MaxRisk(risk, static.Risk())
	}
	return risk
}

func legacyToolEffects(name, args string) policy.Effects {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "workspace_patch_backup":
		var input struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal([]byte(args), &input)
		if strings.EqualFold(strings.TrimSpace(input.Action), "restore") {
			return policy.Effects{policy.EffectWrite}
		}
		return policy.Effects{policy.EffectRead}
	case "workspace_write_file", "workspace_apply_patch", "workspace_go_rename_symbol",
		"xbai_thread_update", "xbai_thread_fork", "xbai_thread_handoff", "xbai_thread_requeue",
		"xbai_evidence_add", "xbai_plan_update", "xbai_context_update", "xbai_context_compact",
		"xbai_context_fragment_upsert", "xbai_context_fragment_remove",
		"external_agent_session_upsert", "external_agent_session_append", "external_agent_session_result":
		return policy.Effects{policy.EffectWrite}
	case "workspace_run_command", "workspace_verify", "workspace_go_packages", "workspace_lsp_request",
		"workspace_lsp_session_start", "workspace_lsp_session_request", "workspace_lsp_session_stop",
		"shell_session_start", "shell_session_write", "shell_session_stop", "shell_session_remove":
		return policy.Effects{policy.EffectExec}
	case "git_stage", "git_commit", "git_branch", "git_checkout", "git_stash", "git_worktree", "git_tag":
		return legacyGitMutationEffects(name, args)
	case "git_restore":
		return policy.Effects{policy.EffectWrite, policy.EffectDestructive}
	case "git_push", "git_sync", "git_create_pr":
		return policy.Effects{policy.EffectGitRemote, policy.EffectNetwork}
	case "git_remote":
		return legacyGitRemoteEffects(args)
	case "http_get", "browser_get", "port_check":
		return policy.Effects{policy.EffectRead, policy.EffectNetwork}
	case "http_request":
		return legacyHTTPEffects(args)
	case "external_agent_session_artifacts", "external_agent_session_read":
		return policy.Effects{policy.EffectRead}
	case "workspace_lsp_session_list":
		return policy.Effects{policy.EffectRead}
	case "file_watch_start":
		return policy.Effects{policy.EffectExec}
	case "file_watch_stop":
		return policy.Effects{policy.EffectWrite}
	case "external_agent_session_list":
		return policy.Effects{policy.EffectRead}
	}

	if isKnownReadTool(name) {
		return policy.Effects{policy.EffectRead}
	}
	return nil
}

func isKnownReadTool(name string) bool {
	for _, prefix := range []string{
		"workspace_list_", "workspace_read_", "workspace_search_", "workspace_project_inspect",
		"workspace_symbols", "workspace_definition", "workspace_references", "workspace_call_graph",
		"workspace_go_outline", "workspace_go_definition", "workspace_go_call_graph_ast",
		"workspace_go_implements", "workspace_go_import_graph", "workspace_go_diagnostics",
		"workspace_diagnostics", "workspace_code_index", "workspace_patch_diagnose",
		"file_watch_read", "file_watch_snapshot", "file_watch_check", "file_watch_list",
		"git_status", "git_diff", "git_review", "git_branch_compare", "git_pr_summary",
		"git_log", "git_show", "git_blame", "git_conflicts",
		"xbai_session_list", "xbai_session_read", "xbai_thread_list", "xbai_thread_read",
		"xbai_thread_events", "xbai_thread_compare", "xbai_thread_continue_hint",
		"xbai_rollout_read", "xbai_debug_read", "xbai_graph_read", "xbai_graph_search",
		"xbai_evidence_export", "xbai_evidence_analyze", "xbai_evidence_compare",
		"xbai_plan_read", "xbai_context_read", "xbai_context_fragment_list", "xbai_capability_status",
		"shell_session_read", "shell_session_wait", "shell_session_list", "shell_session_status", "shell_session_probe",
	} {
		if name == prefix || strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func legacyHTTPEffects(args string) policy.Effects {
	var input struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal([]byte(args), &input)
	switch strings.ToUpper(strings.TrimSpace(input.Method)) {
	case "", "GET", "HEAD", "OPTIONS":
		return policy.Effects{policy.EffectRead, policy.EffectNetwork}
	case "DELETE":
		return policy.Effects{policy.EffectWrite, policy.EffectNetwork, policy.EffectDestructive}
	default:
		return policy.Effects{policy.EffectWrite, policy.EffectNetwork}
	}
}

func legacyGitMutationEffects(name, args string) policy.Effects {
	var input struct {
		Action string `json:"action"`
		Force  bool   `json:"force"`
	}
	_ = json.Unmarshal([]byte(args), &input)
	action := strings.ToLower(strings.TrimSpace(input.Action))
	if (name == "git_stash" && action == "drop") ||
		(name == "git_worktree" && action == "remove") ||
		(name == "git_tag" && (action == "delete" || action == "remove")) {
		return policy.Effects{policy.EffectWrite, policy.EffectDestructive}
	}
	return policy.Effects{policy.EffectWrite}
}

func legacyGitRemoteEffects(args string) policy.Effects {
	var input struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal([]byte(args), &input)
	switch strings.ToLower(strings.TrimSpace(input.Action)) {
	case "", "list":
		return policy.Effects{policy.EffectRead}
	case "show":
		return policy.Effects{policy.EffectRead, policy.EffectNetwork, policy.EffectGitRemote}
	case "remove":
		return policy.Effects{policy.EffectWrite, policy.EffectDestructive}
	default:
		return policy.Effects{policy.EffectWrite, policy.EffectGitRemote}
	}
}

func PureRead(t Tool, args string) bool {
	if d, ok := UnwrapAs[DelegationTool](t); ok && d.DelegatesTools() {
		if read, ok := UnwrapAs[interface{ ReadOnlyDelegation() bool }](t); !ok || !read.ReadOnlyDelegation() {
			return false
		}
	}
	effects := ToolEffects(t, args)
	if len(effects) == 0 {
		return false
	}
	for _, e := range effects {
		if e != policy.EffectRead {
			return false
		}
	}
	return true
}

func (r *Registry) Add(t Tool) { r.Register(t) }
func (r *Registry) List() []Tool {
	out := make([]Tool, 0, len(r.order))
	for _, name := range r.order {
		if t, ok := r.Get(name); ok {
			out = append(out, t)
		}
	}
	return out
}
