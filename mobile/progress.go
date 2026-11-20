package mobile

import "context"

type Progress struct {
	Phase string `json:"phase"`
	Done  int    `json:"done"`
	Total int    `json:"total"`
}
type progressKey struct{}

func WithProgress(ctx context.Context, callback func(Progress)) context.Context {
	return context.WithValue(ctx, progressKey{}, callback)
}
func emitProgress(ctx context.Context, phase string, done, total int) {
	if callback, ok := ctx.Value(progressKey{}).(func(Progress)); ok {
		callback(Progress{phase, done, total})
	}
}
