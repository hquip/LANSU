package tool

import "context"

type callKey struct{}
type CallInfo struct{ ID, Name, SessionID, Arguments string }

func WithCallInfo(ctx context.Context, v CallInfo) context.Context {
	return context.WithValue(ctx, callKey{}, v)
}
func CallFromContext(ctx context.Context) CallInfo { v, _ := ctx.Value(callKey{}).(CallInfo); return v }

// RawInput is an explicit host contract for tools that repair untrusted bytes.
// All other tools keep the complete JSON/schema preflight boundary.
func AcceptsRawInput(t Tool) bool {
	v, ok := t.(interface{ AcceptsRawInput() bool })
	return ok && v.AcceptsRawInput()
}
