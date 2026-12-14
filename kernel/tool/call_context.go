package tool

import "context"

type callKey struct{}
type CallInfo struct{ ID, Name, SessionID, Arguments string }

func WithCallInfo(ctx context.Context, v CallInfo) context.Context {
	return context.WithValue(ctx, callKey{}, v)
}
func CallFromContext(ctx context.Context) CallInfo { v, _ := ctx.Value(callKey{}).(CallInfo); return v }

// RawInput is an explicit host contract for tools that repair untrusted bytes.
// All other tools keep the complete JSON/schema preflight boundary. Decorators
// that do not declare the contract themselves inherit it through Unwrap.
func AcceptsRawInput(t Tool) bool {
	v, ok := UnwrapAs[interface{ AcceptsRawInput() bool }](t)
	return ok && v.AcceptsRawInput()
}
