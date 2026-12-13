package server

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"
	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
)

type stubMCPClient struct {
	tools  []actool.Tool
	closed atomic.Bool
}

func (c *stubMCPClient) Tools(context.Context) ([]actool.Tool, error) { return c.tools, nil }
func (c *stubMCPClient) Close() error {
	c.closed.Store(true)
	return nil
}

func TestLazyMCPServerDefersConnectAndSingleFlights(t *testing.T) {
	var dials atomic.Int32
	var calls atomic.Int32
	client := &stubMCPClient{
		tools: []actool.Tool{
			actool.Define(actool.Definition{
				Name:        "mcp__browser__browser_navigate",
				Description: "Live navigate description",
				Schema: map[string]any{
					"type":     "object",
					"required": []string{"url"},
					"properties": map[string]any{
						"url": map[string]any{"type": "string"},
					},
				},
				Execute: func(_ context.Context, raw json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
					calls.Add(1)
					return actool.Text("navigated:" + string(raw)), nil
				},
			}),
		},
	}

	srv := newLazyMCPServer(&db.MCPServer{Name: "browser"}, func(ctx context.Context, _ *db.MCPServer) (mcpClient, error) {
		dials.Add(1)
		time.Sleep(25 * time.Millisecond)
		return client, nil
	})
	defer srv.Close()

	lt := &lazyMCPTool{srv: srv, name: "mcp__browser__browser_navigate", desc: "Cached nav"}
	// Spec() must NOT trigger a connection.
	spec := lt.Spec()
	if spec.Name != "mcp__browser__browser_navigate" || spec.Description != "Cached nav" {
		t.Fatalf("unexpected cached spec: %+v", spec)
	}
	if dials.Load() != 0 {
		t.Fatalf("Spec() dialed eagerly: dials=%d", dials.Load())
	}

	// 8 concurrent ResolveSpec + Call must single-flight to exactly 1 dial.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				rs, err := lt.ResolveSpec(context.Background())
				if err != nil {
					errs <- err
					return
				}
				if rs.Description != "Live navigate description" {
					errs <- errors.New("stale description after resolve: " + rs.Description)
				}
			} else {
				out, err := lt.Call(context.Background(), `{"url":"https://example.test"}`, scope.Scope{})
				if err != nil {
					errs <- err
					return
				}
				if out != `navigated:{"url":"https://example.test"}` {
					errs <- errors.New("unexpected output: " + out)
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected exactly 1 dial under concurrency, got %d", dials.Load())
	}
	if calls.Load() != 4 {
		t.Fatalf("expected 4 tool executions, got %d", calls.Load())
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if !client.closed.Load() {
		t.Fatal("Close() did not close underlying MCP client")
	}
}

func TestLazyMCPServerWarmupCloseRaceSafety(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	client := &stubMCPClient{}

	srv := newLazyMCPServer(&db.MCPServer{Name: "browser"}, func(ctx context.Context, _ *db.MCPServer) (mcpClient, error) {
		close(started)
		<-release
		return client, nil
	})
	srv.Warmup()
	<-started
	// Close while dial is still in-flight; once dial completes, client must be closed.
	_ = srv.Close()
	close(release)

	deadline := time.Now().Add(2 * time.Second)
	for !client.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !client.closed.Load() {
		t.Fatal("in-flight warmup client leaked after Close()")
	}
}

func TestResolveDirectMCPCommand(t *testing.T) {
	orig := lookPathFunc
	defer func() { lookPathFunc = orig }()

	lookPathFunc = func(file string) (string, error) {
		if file == "playwright-mcp" {
			return "/usr/bin/playwright-mcp", nil
		}
		return "", errors.New("not found")
	}

	cmd, args := resolveDirectMCPCommand("npx", []string{"-y", "@playwright/mcp", "--headless", "--no-sandbox"})
	if cmd != "/usr/bin/playwright-mcp" {
		t.Fatalf("expected direct playwright-mcp, got %q", cmd)
	}
	if len(args) != 2 || args[0] != "--headless" || args[1] != "--no-sandbox" {
		t.Fatalf("unexpected args: %v", args)
	}

	// Non-playwright npx commands stay untouched.
	cmd2, args2 := resolveDirectMCPCommand("npx", []string{"some-other-mcp", "--flag"})
	if cmd2 != "npx" || len(args2) != 2 {
		t.Fatalf("non-playwright npx altered: %q %v", cmd2, args2)
	}

	// Fallback to npx when binary is absent.
	lookPathFunc = func(string) (string, error) { return "", errors.New("missing") }
	cmd3, args3 := resolveDirectMCPCommand("npx", []string{"@playwright/mcp", "--headless"})
	if cmd3 != "npx" || len(args3) != 2 || args3[0] != "@playwright/mcp" {
		t.Fatalf("fallback failed: %q %v", cmd3, args3)
	}
}

func TestAutoDeferredBuiltinHostToolsCoverage(t *testing.T) {
	makeTool := func(name string) actool.Tool {
		return actool.Define(actool.Definition{
			Name: name,
			Schema: map[string]any{
				"type": "object",
			},
			Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}
	sample := []actool.Tool{
		makeTool("traffic_search"),
		makeTool("submit_finding_validation"),
		makeTool("capture_prepare"),
		makeTool("research_save_case"),
		makeTool("start_reverse_proxy"),
		makeTool("search_vulns"),
		makeTool("oast_register"),
		makeTool("auth_browser"),
		makeTool("auth_request"),
	}

	workerDef := map[string]bool{}
	for _, n := range autoDeferredBuiltinHostTools("worker", sample) {
		workerDef[n] = true
	}
	for _, wantDef := range []string{"capture_prepare", "research_save_case", "start_reverse_proxy", "auth_browser"} {
		if !workerDef[wantDef] {
			t.Errorf("worker should defer %q", wantDef)
		}
	}
	// High-frequency core tools stay inline (CoreAlwaysVisibleTools), never deferred.
	for _, wantInline := range []string{"traffic_search", "submit_finding_validation", "auth_request", "search_vulns", "oast_register"} {
		if workerDef[wantInline] {
			t.Errorf("worker should keep %q inline", wantInline)
		}
	}

	injDef := map[string]bool{}
	for _, n := range autoDeferredBuiltinHostTools("injection_tester", sample) {
		injDef[n] = true
	}
	if injDef["oast_register"] {
		t.Errorf("injection_tester should keep oast_register inline")
	}
	if !injDef["capture_prepare"] || !injDef["start_reverse_proxy"] {
		t.Errorf("injection_tester should still defer capture_prepare and start_reverse_proxy")
	}

	// Ensure llm import stays checked with LazySpecTool contract.
	var _ llm.ToolSpec = (&lazyMCPTool{srv: newLazyMCPServer(&db.MCPServer{Name: "x"}, nil), name: "mcp__x__y"}).Spec()
}
