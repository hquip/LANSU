package harness

import (
	"context"
	"path/filepath"
	"sync"

	sdktool "xbai/tool"
)

type workspaceBoundaryKey struct{}

func WithWorkspaceBoundary(ctx context.Context, root string) context.Context {
	return context.WithValue(ctx, workspaceBoundaryKey{}, filepath.Clean(root))
}
func workspaceBoundary(ctx context.Context) string {
	v, _ := ctx.Value(workspaceBoundaryKey{}).(string)
	return v
}
func (s *executionState) workspaceGate(root string) *sync.RWMutex {
	value, _ := s.workspaces.LoadOrStore(root, &sync.RWMutex{})
	return value.(*sync.RWMutex)
}
func (s *executionState) contextGate(ctx context.Context) *sync.RWMutex {
	if root := workspaceBoundary(ctx); root != "" {
		return s.workspaceGate(root)
	}
	return &s.gate
}
func (s *executionState) toolGate(ctx context.Context, t any) *sync.RWMutex {
	root := workspaceBoundary(ctx)
	if root != "" {
		if bound, ok := sdktool.UnwrapAs[interface{ WorkspaceBoundary() string }](t); ok && filepath.Clean(bound.WorkspaceBoundary()) == root {
			return s.workspaceGate(root)
		}
	}
	return &s.gate
}
