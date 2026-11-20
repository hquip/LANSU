package backgroundprocess

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
)

type memoryKey struct{}

func WithMemoryLimit(ctx context.Context, bytes int64) context.Context {
	return context.WithValue(ctx, memoryKey{}, bytes)
}
func MemoryLimit(ctx context.Context) int64 { n, _ := ctx.Value(memoryKey{}).(int64); return n }
func CheckMemorySupport(limit int64) error {
	if limit > 0 && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return fmt.Errorf("process memory limits are supported on Linux and Windows")
	}
	return nil
}

type MemoryWatch struct {
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
	exceeded atomic.Bool
}

func (w *MemoryWatch) Stop() {
	if w != nil && w.stop != nil {
		w.once.Do(func() { close(w.stop) })
		<-w.done
	}
}
func (w *MemoryWatch) Err() error {
	if w != nil && w.exceeded.Load() {
		return fmt.Errorf("process group exceeded its configured memory limit")
	}
	return nil
}
