package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
)

func TestStreamEventCommitsOutputAllowsUsageOnlyDeltaBeforeError(t *testing.T) {
	if streamEventCommitsOutput(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.TokenUsage{Input: 10}}) {
		t.Fatal("usage-only SEMessageDelta must not commit output before error/retry")
	}
	if !streamEventCommitsOutput(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}) {
		t.Fatal("terminal SEMessageDelta with StopReason must commit output")
	}
	if !streamEventCommitsOutput(llm.StreamEvent{Type: llm.SETextDelta, Text: "hi"}) {
		t.Fatal("non-empty SETextDelta must commit output")
	}
}

func TestExoAndHarness2SkipExecuteExtraToolWrapperAndAvoidLocalRegexFalsePositive(t *testing.T) {
	s := &Server{}
	ctx := context.Background()
	exoHooks, _ := s.buildExoRuntimeHooks(agent.RunInfo{TaskID: 0, IntentID: 1}, "worker")
	if exoHooks == nil {
		t.Fatal("expected exo runtime hooks")
	}
	// Wrapper ExecuteExtraTool must neither be blocked nor counted.
	if blocked, msg := exoHooks.BeforeToolCall(ctx, llm.ToolCall{Name: actool.ExecuteExtraToolName}); blocked {
		t.Fatalf("ExecuteExtraTool wrapper should not be blocked by Exo: %s", msg)
	}
	// Simulate 3 consecutive successful local Read calls whose file text contains
	// "timeout" and "403 Forbidden" — builtin Harness² consecutive-error breaker
	// must NOT trip on local read-only tools returning non-error results.
	s.m = &Manager{dir: t.TempDir()}
	h2Hooks, _ := s.buildHarness2Middleware("worker", "")
	if h2Hooks == nil {
		t.Fatal("expected harness2 runtime hooks")
	}
	for i := 0; i < 4; i++ {
		h2Hooks.AfterToolCall(ctx, llm.ToolCall{Name: "Read"}, "line 1: upstream timeout returned 403 Forbidden")
		if blocked, msg := h2Hooks.BeforeToolCall(ctx, llm.ToolCall{Name: "Read"}); blocked {
			t.Fatalf("Read should not be tripped on non-error content (iter %d): %s", i, msg)
		}
		// ExecuteExtraTool wrapper must also be ignored by Harness².
		h2Hooks.AfterToolCall(ctx, llm.ToolCall{Name: actool.ExecuteExtraToolName}, "error: inner failed")
		if blocked, msg := h2Hooks.BeforeToolCall(ctx, llm.ToolCall{Name: actool.ExecuteExtraToolName}); blocked {
			t.Fatalf("ExecuteExtraTool wrapper must not be tripped by Harness²: %s", msg)
		}
	}
}

func TestLazyMCPServerCloseCancelsInFlightDialAndInvalidatesOnEOF(t *testing.T) {
	dialStarted := make(chan struct{})
	srv := newLazyMCPServer(&db.MCPServer{Name: "slow-mcp"}, func(ctx context.Context, _ *db.MCPServer) (mcpClient, error) {
		close(dialStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ensureConnected(context.Background())
	}()
	<-dialStarted
	start := time.Now()
	_ = srv.Close()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected error after Close")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("Close did not cancel in-flight dial promptly: %v", time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ensureConnected to abort on Close")
	}

	// Verify transport EOF resets s.connected so next Call reconnects.
	dials := 0
	var reconnectSrv *lazyMCPServer
	reconnectSrv = newLazyMCPServer(&db.MCPServer{Name: "flaky-mcp"}, func(_ context.Context, _ *db.MCPServer) (mcpClient, error) {
		dials++
		attempt := dials
		return &fakeLazyMCPClient{
			tools: []actool.Tool{&fakeLazyInnerTool{
				name: "mcp__flaky__ping",
				call: func() (string, error) {
					if attempt == 1 {
						return "", io.EOF
					}
					return "pong", nil
				},
			}},
		}, nil
	})
	defer reconnectSrv.Close()
	proxy := &lazyMCPTool{srv: reconnectSrv, name: "mcp__flaky__ping"}
	if _, err := proxy.Call(context.Background(), `{}`, scope.Scope{}); !errors.Is(err, io.EOF) {
		t.Fatalf("expected first call EOF, got %v", err)
	}
	out, err := proxy.Call(context.Background(), `{}`, scope.Scope{})
	if err != nil || out != "pong" || dials != 2 {
		t.Fatalf("expected reconnect on second call (dials=2, out=pong), got dials=%d out=%q err=%v", dials, out, err)
	}
}

type fakeLazyMCPClient struct{ tools []actool.Tool }

func (f *fakeLazyMCPClient) Tools(context.Context) ([]actool.Tool, error) { return f.tools, nil }
func (f *fakeLazyMCPClient) Close() error                                 { return nil }

type fakeLazyInnerTool struct {
	name string
	call func() (string, error)
}

func (f *fakeLazyInnerTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: f.name, Parameters: map[string]any{"type": "object"}}
}
func (*fakeLazyInnerTool) Active() bool { return false }
func (f *fakeLazyInnerTool) Call(context.Context, string, scope.Scope) (string, error) {
	return f.call()
}

func TestReverseProxyDecompressesGzipAndPreservesMultipleSetCookies(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=abc; Path=/")
		w.Header().Add("Set-Cookie", "csrf=xyz; Path=/")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/json")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte(`{"cipher":"hello-plain"}`))
		_ = gz.Close()
	}))
	defer upstream.Close()

	taskDir := t.TempDir()
	scriptPath := filepath.Join(taskDir, "adapter.mjs")
	script := `
import fs from "node:fs";
const req = JSON.parse(fs.readFileSync(0, "utf8"));
const raw = Buffer.from(req.body_b64 || "", "base64").toString("utf8");
if (req.phase === "request") {
  process.stdout.write(JSON.stringify({ headers: req.headers || {}, body_b64: req.body_b64 || "" }));
} else {
  const data = JSON.parse(raw);
  process.stdout.write(JSON.stringify({
    status: req.status,
    headers: req.headers || {},
    body: JSON.stringify({ decoded: data.cipher })
  }));
}
`
	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	mgr := newReverseProxyManager()
	info, err := mgr.Start(42, taskDir, "adapter.mjs", upstream.URL, "gzip+cookie test", "", "")
	if err != nil {
		if strings.Contains(err.Error(), "node") {
			t.Skipf("node runtime unavailable: %v", err)
		}
		t.Fatalf("Start failed: %v", err)
	}
	defer mgr.StopTask(42)

	req, _ := http.NewRequest(http.MethodGet, info.ListenURL+"/test", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("request through reverse proxy failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var parsed map[string]string
	if err := json.Unmarshal(body, &parsed); err != nil || parsed["decoded"] != "hello-plain" {
		t.Fatalf("expected decompressed & decoded JSON, got status=%d body=%q err=%v", resp.StatusCode, string(body), err)
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) != 2 {
		t.Fatalf("expected 2 distinct Set-Cookie headers preserved, got %v", cookies)
	}
}

func TestProgressGuardSnapshotRestoreOnTransientPlannerError(t *testing.T) {
	g := &progressGuard{
		misses:            5,
		substantiveMisses: 10,
		findingMisses:     7,
		stallReview:       newStallReviewTracker(),
	}
	before := g.snapshot()
	g.observeSample(progressSample{distinctFacts: 0}, 8)
	g.observeFindings(0)
	g.observeMetacognitiveStall(0)
	if g.misses <= before.state.misses {
		t.Fatal("expected misses to advance before restore")
	}
	g.restore(before)
	if g.misses != 5 || g.substantiveMisses != 10 || g.findingMisses != 7 {
		t.Fatalf("restore did not revert counters: %+v", g)
	}
}
