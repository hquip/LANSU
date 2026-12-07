package agent

import (
	"context"
	"encoding/json"
	"fmt"

	acperm "xbai/permission"
	nativeScope "xbai/scope"
	actool "xbai/tool"
)

// DAPTools wraps the native xbai Debug Adapter Protocol (DAP) tools as LANSU
// domain tools so they can be cataloged, toggled per agent in the UI, and
// safely invoked during white-box dynamic reproduction or binary reverse
// engineering without panicking on nil stores or missing contexts.
func (t *ToolSet) DAPTools() []actool.Tool {
	raw := actool.DAPTools()
	out := make([]actool.Tool, 0, len(raw))
	for _, inner := range raw {
		toolImpl := inner
		spec := toolImpl.Spec()
		readOnly := acperm.IsReadOnly(actool.ToolEffects(toolImpl, "{}"))
		out = append(out, actool.Define(actool.Definition{
			Name:        spec.Name,
			Description: spec.Description,
			Schema:      spec.Parameters,
			ReadOnly:    func(json.RawMessage) bool { return readOnly },
			Concurrent:  func(json.RawMessage) bool { return readOnly },
			Execute: func(ctx context.Context, in json.RawMessage, tc *actool.ExecutionContext) (actool.Result, error) {
				if tc != nil {
					ctx = actool.WithExecutionContext(ctx, tc)
				}
				args := stringsOrEmptyJSON(in)
				text, err := toolImpl.Call(ctx, args, nativeScope.Scope{})
				if err != nil {
					return actool.Errorf(fmt.Sprintf("%s failed: %v", spec.Name, err)), nil
				}
				return actool.Text(text), nil
			},
		}))
	}
	return out
}

func stringsOrEmptyJSON(in json.RawMessage) string {
	if len(in) == 0 {
		return "{}"
	}
	return string(in)
}
