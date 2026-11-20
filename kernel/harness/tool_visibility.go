package harness

import (
	"context"
	"fmt"

	"xbai/llm"
)

func (r *Runner) allowRuntimeTool(name string) bool {
	if len(r.RuntimeToolAllowlist) == 0 {
		return true
	}
	for _, allowed := range r.RuntimeToolAllowlist {
		if allowed == name {
			return true
		}
	}
	return false
}

func (r *Runner) availableToolSpecs(ctx context.Context) ([]llm.ToolSpec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	specs := r.Tools.Specs()
	filtered := make([]llm.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		if r.toolUnlocked(spec.Name) {
			filtered = append(filtered, spec)
		}
	}
	specs = filtered
	if r.ToolSpecTransform != nil {
		specs = cloneToolSpecs(specs)
		for i, spec := range specs {
			changed := r.ToolSpecTransform(spec)
			if changed.Name != spec.Name {
				return nil, fmt.Errorf("tool metadata cannot change registry names")
			}
			specs[i] = changed
		}
	}
	if r.VisibleToolNames == nil {
		return specs, nil
	}
	names, err := r.VisibleToolNames(ctx)
	if err != nil {
		return nil, err
	}
	visible := make(map[string]bool, len(names))
	for _, name := range names {
		visible[name] = true
	}
	out := make([]llm.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		if visible[spec.Name] || (r.OutputStore != nil && spec.Name == "read_tool_output") || (len(r.DeferredToolNames) > 0 && (spec.Name == "SearchExtraTools" || spec.Name == "ExecuteExtraTool")) {
			out = append(out, spec)
		}
	}
	return out, nil
}

func (r *Runner) visibleToolSpecs(ctx context.Context) ([]llm.ToolSpec, error) {
	specs, err := r.availableToolSpecs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]llm.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		if !r.isDeferred(spec.Name) {
			out = append(out, spec)
		}
	}
	return out, nil
}

func (r *Runner) requireVisibleTool(ctx context.Context, name string) error {
	if r.VisibleToolNames == nil {
		return ctx.Err()
	}
	specs, err := r.availableToolSpecs(ctx)
	if err != nil {
		return err
	}
	for _, spec := range specs {
		if spec.Name == name {
			return nil
		}
	}
	return fmt.Errorf("tool %q is not currently visible", name)
}
