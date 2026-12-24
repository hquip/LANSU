package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"xbai/llm"
	policy "xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

const searchExtraTools = "SearchExtraTools"
const executeExtraTool = "ExecuteExtraTool"

type deferredTool struct {
	runner  *Runner
	execute bool
}

func (t *deferredTool) Spec() llm.ToolSpec {
	if t.execute {
		return llm.ToolSpec{Name: executeExtraTool, Description: "Invoke a discovered tool. Its current visibility, skill gate, scope and actual approval are rechecked.", Parameters: map[string]any{"type": "object", "required": []string{"tool_name"}, "properties": map[string]any{"tool_name": map[string]any{"type": "string"}, "params": map[string]any{"type": "object"}}}}
	}
	return llm.ToolSpec{Name: searchExtraTools, Description: "Discover permitted deferred tools by keywords or select:exact_name and inspect their input schemas.", Parameters: map[string]any{"type": "object", "required": []string{"query"}, "properties": map[string]any{"query": map[string]any{"type": "string"}}}}
}
func (*deferredTool) Active() bool            { return false }
func (*deferredTool) DelegatesTools() bool    { return true }
func (*deferredTool) Effects() policy.Effects { return policy.Effects{policy.EffectRead} }
func (t *deferredTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	specs, err := t.runner.availableToolSpecs(ctx)
	if err != nil {
		return "", err
	}
	available := map[string]llm.ToolSpec{}
	allPermitted := map[string]llm.ToolSpec{}
	for _, spec := range specs {
		if spec.Name != searchExtraTools && spec.Name != executeExtraTool {
			allPermitted[spec.Name] = spec
		}
		if t.runner.isDeferred(spec.Name) {
			available[spec.Name] = spec
		}
	}
	if t.execute {
		var in struct {
			ToolName  string          `json:"tool_name"`
			Params    json.RawMessage `json:"params"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal([]byte(args), &in); err != nil {
			return "", err
		}
		if len(in.Params) == 0 && len(in.Arguments) > 0 {
			in.Params = in.Arguments
		}
		spec, ok := available[in.ToolName]
		if !ok {
			// Also allow invoking an already-active permitted tool if the model wrapped
			// it in ExecuteExtraTool unnecessarily; BeforeTool still enforces UnlockSet.
			spec, ok = allPermitted[in.ToolName]
		}
		if !ok {
			return "", fmt.Errorf("unknown tool or tool is locked: %s (not permitted or does not exist in this session; call active tools directly or use SearchExtraTools with a keyword instead of guessing tool names)", in.ToolName)
		}
		if len(in.Params) == 0 {
			in.Params = json.RawMessage("{}")
		}
		target, _ := t.runner.Tools.Get(in.ToolName)
		if target != nil {
			if lazy, ok := target.(tool.LazySpecTool); ok {
				resolved, rerr := lazy.ResolveSpec(ctx)
				if rerr != nil {
					return "", rerr
				}
				spec = resolved
			}
		}
		if prepare, ok := target.(interface{ PreflightArguments(string) (string, error) }); ok {
			prepared, err := prepare.PreflightArguments(string(in.Params))
			if err != nil {
				return "", err
			}
			in.Params = json.RawMessage(prepared)
		}
		normSchema := tool.NormalizeSchema(spec.Parameters)
		// Raw-input tools repair and validate their own bytes.
		rawInput := target != nil && tool.AcceptsRawInput(target)
		if err := tool.ValidateInput(normSchema, in.Params); err != nil && !rawInput {
			if coerced, changed := tool.CoerceScalarArguments(normSchema, in.Params); changed && tool.ValidateInput(normSchema, coerced) == nil {
				in.Params = coerced
			} else {
				return "", err
			}
		}
		id := tool.CallFromContext(ctx).ID
		if id == "" {
			id = "deferred" // standalone helper calls outside a Runner
		}
		return t.runner.executeCall(ctx, llm.ToolCall{ID: id, Name: in.ToolName, Arguments: string(in.Params)}, sc, t.runner.stepsRun), nil
	}
	var in struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return "", err
	}
	query := strings.TrimSpace(in.Query)
	if query == "" {
		return "", fmt.Errorf("query is required")
	}
	if reply := t.runner.beforeDeferredSearch(query); reply != "" {
		return reply, nil
	}
	matchSpec := func(spec llm.ToolSpec) bool {
		if strings.HasPrefix(query, "select:") {
			for _, name := range strings.Split(strings.TrimPrefix(query, "select:"), ",") {
				name = strings.TrimSpace(name)
				if name == spec.Name || strings.HasSuffix(strings.ToLower(spec.Name), "__"+strings.ToLower(name)) {
					return true
				}
			}
			return false
		}
		haystack := strings.ToLower(spec.Name + " " + spec.Description)
		for _, word := range strings.Fields(strings.ToLower(query)) {
			if !strings.Contains(haystack, word) {
				return false
			}
		}
		return true
	}
	var matches []llm.ToolSpec
	for _, spec := range available {
		if !matchSpec(spec) {
			continue
		}
		if target, ok := t.runner.Tools.Get(spec.Name); ok {
			if lazy, ok := target.(tool.LazySpecTool); ok {
				resolved, rerr := lazy.ResolveSpec(ctx)
				if rerr != nil {
					return "", rerr
				}
				spec = resolved
			}
		}
		matches = append(matches, spec)
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Name < matches[j].Name })
	if len(matches) == 0 {
		// The query matched no deferred tool. If it instead names an already-active
		// (directly callable) tool, say so explicitly rather than returning a bare
		// "no match" — this stops the model from repeatedly SearchExtraTools-ing for
		// high-frequency core tools it already has inline (idle-retrieval churn).
		var active []string
		for name, spec := range allPermitted {
			if matchSpec(spec) {
				active = append(active, name)
			}
		}
		if len(active) > 0 {
			sort.Strings(active)
			reply := "No matching deferred tools. These tools are already directly available — call them directly without SearchExtraTools/ExecuteExtraTool: " + strings.Join(active, ", ") + "."
			// Do not count active-tool hits as empty misses (prevents premature session lockout).
			t.runner.afterDeferredSearch(query, reply, len(active))
			return reply, nil
		}
		const none = "No matching deferred tools."
		t.runner.afterDeferredSearch(query, none, 0)
		return none, nil
	}
	b, err := json.Marshal(matches)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m.Name)
	}
	t.runner.afterDeferredSearch(query, "Matched (schemas shown in the earlier result): "+strings.Join(names, ", "), len(matches))
	return string(b), nil
}
func (r *Runner) isDeferred(name string) bool {
	if name == searchExtraTools || name == executeExtraTool {
		return false
	}
	if _, ok := r.SkillToolGates[name]; ok {
		return true
	}
	for _, n := range r.DeferredToolNames {
		if n == name {
			return true
		}
	}
	return false
}
func (r *Runner) installDeferredTools() error {
	if len(r.DeferredToolNames) == 0 && len(r.SkillToolGates) == 0 {
		return nil
	}
	if r.Tools == nil {
		return fmt.Errorf("deferred tools require a registry")
	}
	needed := false
	for _, name := range r.Tools.Names() {
		if r.isDeferred(name) {
			needed = true
		}
	}
	if !needed {
		return nil
	}
	isolated := NewRegistry()
	for _, name := range r.Tools.Names() {
		t, _ := r.Tools.Get(name)
		if _, owned := t.(*deferredTool); !owned {
			isolated.Register(t)
		}
	}
	r.Tools = isolated
	for _, execute := range []bool{false, true} {
		t := &deferredTool{runner: r, execute: execute}
		if _, exists := r.Tools.Get(t.Spec().Name); exists {
			return fmt.Errorf("reserved deferred tool name already registered")
		}
		r.Tools.Register(t)
	}
	return nil
}
