package session

import "context"

type settlementPhaseKey struct{}

// InSettlement is available to host stop hooks so budget wrap-up never starts
// another investigation. It does not change limits, cancellation or tool policy.
func InSettlement(ctx context.Context) bool {
	active, _ := ctx.Value(settlementPhaseKey{}).(bool)
	return active
}
