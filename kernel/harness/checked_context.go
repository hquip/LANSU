package harness

import (
	"context"
	"xbai/dispatch"
	backgroundprocess "xbai/internal/process"
)

type contextOverlay struct {
	context.Context
	checked context.Context
	trusted context.Context
}

func (c contextOverlay) Value(key any) any {
	switch key.(type) {
	case executionKey, sessionKey, budgetKey, workspaceBoundaryKey:
		return c.trusted.Value(key)
	}
	if v := c.checked.Value(key); v != nil {
		return v
	}
	return c.trusted.Value(key)
}
func checkedContext(original, checked context.Context) (context.Context, func()) {
	base := original
	cleanup := func() {}
	if checked.Done() != nil && checked.Done() != original.Done() {
		combined, cancel := context.WithCancel(original)
		stop := context.AfterFunc(checked, cancel)
		base = combined
		cleanup = func() { stop(); cancel() }
	}
	merged := context.Context(contextOverlay{Context: base, checked: checked, trusted: original})
	limit := backgroundprocess.MemoryLimit(original)
	narrow := backgroundprocess.MemoryLimit(checked)
	if narrow > 0 && (limit <= 0 || narrow < limit) {
		limit = narrow
	}
	if limit > 0 {
		merged = backgroundprocess.WithMemoryLimit(merged, limit)
	}
	return dispatch.Preserve(original, merged), cleanup
}
