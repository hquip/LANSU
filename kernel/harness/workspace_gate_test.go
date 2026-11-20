package harness

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type boundaryWriter struct {
	root         string
	active, peak *atomic.Int32
}

func (t *boundaryWriter) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "write_fixture", Parameters: map[string]any{"type": "object"}}
}
func (t *boundaryWriter) Active() bool { return false }
func (t *boundaryWriter) Effects() permission.Effects {
	return permission.Effects{permission.EffectWrite}
}
func (t *boundaryWriter) WorkspaceBoundary() string { return t.root }
func (t *boundaryWriter) Call(context.Context, string, scope.Scope) (string, error) {
	v := t.active.Add(1)
	for {
		p := t.peak.Load()
		if v <= p || t.peak.CompareAndSwap(p, v) {
			break
		}
	}
	time.Sleep(30 * time.Millisecond)
	t.active.Add(-1)
	return "saved", nil
}
func TestIsolatedWorkspaceWritesUseSeparateGates(t *testing.T) {
	for _, same := range []bool{false, true} {
		var active, peak atomic.Int32
		ctx := PrepareExecutionContext(context.Background())
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 2; i++ {
			root := "workspace-a"
			if i == 1 && !same {
				root = "workspace-b"
			}
			wg.Add(1)
			go func(root string) {
				defer wg.Done()
				reg := tool.NewRegistry()
				reg.Register(&boundaryWriter{root: root, active: &active, peak: &peak})
				turn := 0
				runner := &Runner{Cfg: config.LLMConfig{Model: "fixture"}, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
					turn++
					if turn == 1 {
						return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "c", Name: "write_fixture", Arguments: `{}`}}}, nil
					}
					return &llm.Turn{Content: "done"}, nil
				}), Tools: reg, MaxSteps: 3, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil)}
				<-start
				if _, e := runner.Run(WithWorkspaceBoundary(ctx, root), "system", "goal", scope.Scope{}); e != nil {
					t.Error(e)
				}
			}(root)
		}
		close(start)
		wg.Wait()
		want := int32(2)
		if same {
			want = 1
		}
		if peak.Load() != want {
			t.Fatalf("same=%v peak=%d want=%d", same, peak.Load(), want)
		}
	}
}
