package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"xbai/permission"
	"xbai/scope"
)

// Invoke runs only after host policy approval. There is one native Tool
// contract and registry; no second permission pipeline can override the host.
func Invoke(ctx context.Context, t Tool, args string, sc scope.Scope) (out string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			out = ""
			err = fmt.Errorf("tool panic recovered: %v", recovered)
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	prepared, prepareErr := PrepareArguments(t, args)
	if prepareErr != nil {
		return "", prepareErr
	}
	args = prepared
	if err := ValidateInput(NormalizeSchema(t.Spec().Parameters), json.RawMessage(args)); !AcceptsRawInput(t) && err != nil {
		return "", fmt.Errorf("invalid tool input: %w", err)
	}
	if err := permission.CheckError(Inspect(ctx, t, args, permission.PolicyContext{WorkingDir: ExecutionFromContext(ctx).WorkingDir})); err != nil {
		return "", err
	}
	if checker, ok := t.(interface {
		Check(context.Context, string, scope.Scope) error
	}); ok {
		if err := checker.Check(ctx, args, sc); err != nil {
			return "", err
		}
	}
	return t.Call(ctx, args, sc)
}
func NormalizeSchema(schema map[string]any) map[string]any {
	if schema == nil {
		return map[string]any{"type": "object"}
	}
	b, err := json.Marshal(schema)
	if err != nil {
		return map[string]any{"type": "boolean"}
	}
	var normalized map[string]any
	if json.Unmarshal(b, &normalized) != nil {
		return map[string]any{"type": "boolean"}
	}
	return normalized
}
