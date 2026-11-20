package agent

import "context"

// BusinessRun is server-owned routing/capability metadata. No model argument
// may grant these capabilities or choose the owning task.
type BusinessRun struct {
	Mode, Proxy, ProxyCA      string
	TaskID, FindingID, StepID int64
}
type businessRunKey struct{}

func WithBusinessRun(ctx context.Context, run BusinessRun) context.Context {
	return context.WithValue(ctx, businessRunKey{}, run)
}
func BusinessRunFrom(ctx context.Context) BusinessRun {
	value, _ := ctx.Value(businessRunKey{}).(BusinessRun)
	return value
}
func BusinessNoNetwork(ctx context.Context) bool {
	mode := BusinessRunFrom(ctx).Mode
	return mode == "review" || mode == "report"
}
