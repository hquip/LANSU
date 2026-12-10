package harness

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type testLazyTool struct {
	name     string
	desc     string
	resolved atomic.Int32
	called   atomic.Int32
}

func (l *testLazyTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        l.name,
		Description: l.desc,
		Parameters:  map[string]any{"type": "object"},
	}
}

func (l *testLazyTool) ResolveSpec(context.Context) (llm.ToolSpec, error) {
	l.resolved.Add(1)
	return llm.ToolSpec{
		Name:        l.name,
		Description: l.desc,
		Parameters: map[string]any{
			"type":     "object",
			"required": []string{"target"},
			"properties": map[string]any{
				"target": map[string]any{"type": "string"},
			},
		},
	}, nil
}

func (*testLazyTool) Active() bool            { return false }
func (*testLazyTool) Effects() policy.Effects { return policy.Effects{policy.EffectRead} }
func (l *testLazyTool) Call(_ context.Context, args string, _ scope.Scope) (string, error) {
	l.called.Add(1)
	return "ok:" + args, nil
}

func TestDeferredToolsResolveLazySpecOnlyOnMatchAndExecute(t *testing.T) {
	browser := &testLazyTool{name: "mcp__browser__open", desc: "Open a URL in browser"}
	unrelated := &testLazyTool{name: "mcp__assetx__search", desc: "Search assets"}

	reg := NewRegistry()
	reg.Register(browser)
	reg.Register(unrelated)

	r := &Runner{
		Tools:             reg,
		DeferredToolNames: []string{browser.name, unrelated.name},
	}
	if err := r.installDeferredTools(); err != nil {
		t.Fatal(err)
	}

	// Listing visible specs for turn 1 must NOT resolve either lazy tool.
	visible, err := r.visibleToolSpecs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(visible) != 2 {
		t.Fatalf("expected SearchExtraTools + ExecuteExtraTool, got %d", len(visible))
	}
	if browser.resolved.Load() != 0 || unrelated.resolved.Load() != 0 {
		t.Fatalf("visibleToolSpecs resolved lazy tools prematurely")
	}

	// SearchExtraTools matching browser resolves ONLY browser, never unrelated.
	searchTool, _ := r.Tools.Get(searchExtraTools)
	out, err := searchTool.Call(context.Background(), `{"query":"browser"}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"target"`) {
		t.Fatalf("expected resolved required schema in SearchExtraTools output, got %s", out)
	}
	if browser.resolved.Load() != 1 || unrelated.resolved.Load() != 0 {
		t.Fatalf("unexpected resolve counts: browser=%d unrelated=%d", browser.resolved.Load(), unrelated.resolved.Load())
	}

	// ExecuteExtraTool validates against the resolved schema (rejects missing target).
	execTool, _ := r.Tools.Get(executeExtraTool)
	if _, err := execTool.Call(context.Background(), `{"tool_name":"mcp__browser__open","params":{}}`, scope.Scope{}); err == nil {
		t.Fatal("expected validation failure for missing required field 'target'")
	}

	// Valid params succeed via the normal Runner.runTool path (which initializes shared sync).
	validArgs, _ := json.Marshal(map[string]any{
		"tool_name": browser.name,
		"params":    map[string]any{"target": "https://example.test"},
	})
	execOut := r.runTool(context.Background(), llm.ToolCall{
		ID:        "exec-1",
		Name:      executeExtraTool,
		Arguments: string(validArgs),
	}, scope.Scope{}, 1)
	if !strings.Contains(execOut, "example.test") || browser.called.Load() != 1 {
		t.Fatalf("unexpected exec result=%q calls=%d", execOut, browser.called.Load())
	}
	var _ tool.LazySpecTool = browser
}
