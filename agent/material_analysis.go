package agent

import "context"

type materialAnalysisContextKey struct{}
type controllerTaskModeContextKey struct{}
type executionSlotsContextKey struct{}

func WithExecutionSlots(ctx context.Context, slots int) context.Context {
	return context.WithValue(ctx, executionSlotsContextKey{}, slots)
}
func executionSlots(ctx context.Context) int {
	slots, _ := ctx.Value(executionSlotsContextKey{}).(int)
	return slots
}

func WithMaterialAnalysis(ctx context.Context) context.Context {
	return context.WithValue(ctx, materialAnalysisContextKey{}, true)
}
func MaterialAnalysis(ctx context.Context) bool {
	enabled, _ := ctx.Value(materialAnalysisContextKey{}).(bool)
	return enabled
}
func WithControllerTaskMode(ctx context.Context, mode string) context.Context {
	return context.WithValue(ctx, controllerTaskModeContextKey{}, mode)
}
func controllerMode(ctx context.Context) string {
	mode, _ := ctx.Value(controllerTaskModeContextKey{}).(string)
	return mode
}
