package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/claudesdk"
	"lansu/db"
)

func sdkTestRuntime(t *testing.T) string {
	t.Helper()
	entry, node := os.Getenv("LANSU_TEST_CLAUDE_SDK_ENTRY"), os.Getenv("LANSU_TEST_CLAUDE_NODE")
	if entry == "" || node == "" {
		t.Skip("set installed official SDK paths for integration tests")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(claudesdk.ConfigPath(root)), 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(claudesdk.Config{Node: node, SDKEntry: entry})
	if err := os.WriteFile(claudesdk.ConfigPath(root), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func sdkFixtureReply(w http.ResponseWriter, stream bool, toolName string, input any, text string) {
	part := map[string]any{"type": "text", "text": text}
	stop := "end_turn"
	if toolName != "" {
		part = map[string]any{"type": "tool_use", "id": "tool-fixture", "name": toolName, "input": input}
		stop = "tool_use"
	}
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "msg-fixture", "type": "message", "role": "assistant", "model": "claude-sonnet-4-6", "content": []any{part}, "stop_reason": stop, "usage": map[string]int{"input_tokens": 10, "output_tokens": 5}})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(kind string, value any) {
		raw, _ := json.Marshal(value)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, raw)
	}
	send("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg-fixture", "type": "message", "role": "assistant", "model": "claude-sonnet-4-6", "content": []any{}, "usage": map[string]int{"input_tokens": 10, "output_tokens": 0}}})
	if toolName != "" {
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "tool_use", "id": "tool-fixture", "name": toolName, "input": map[string]any{}}})
		raw, _ := json.Marshal(input)
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(raw)}})
	} else {
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": text}})
	}
	send("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	send("message_delta", map[string]any{"type": "message_delta", "delta": map[string]string{"stop_reason": stop}, "usage": map[string]int{"output_tokens": 5}})
	send("message_stop", map[string]string{"type": "message_stop"})
}

func TestClaudeSDKOfficialLoopUsesBoundedHostToolAndResumes(t *testing.T) {
	root := sdkTestRuntime(t)
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	work := filepath.Join(root, "sessions", "sdk-fixture")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("fixture-owned-file"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/messages/count_tokens" {
			_ = json.NewEncoder(w).Encode(map[string]int{"input_tokens": 100})
			return
		}
		if r.URL.Path != "/v1/messages" {
			t.Errorf("unexpected model route: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("x-api-key") != "fixture-real-key" {
			t.Error("relay did not apply host credential")
		}
		var body struct {
			Stream   bool            `json:"stream"`
			Messages json.RawMessage `json:"messages"`
			Tools    []struct {
				Name string `json:"name"`
			} `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		n := calls.Add(1)
		if n == 1 {
			name := ""
			for _, tool := range body.Tools {
				if tool.Name == "mcp__lansu__Read" {
					name = tool.Name
				}
				if tool.Name == "Bash" || tool.Name == "Read" {
					t.Error("native SDK tool leaked")
				}
			}
			if name == "" {
				t.Errorf("LANSU Read not offered, tools=%v", body.Tools)
				sdkFixtureReply(w, body.Stream, "", nil, "missing-tool")
				return
			}
			sdkFixtureReply(w, body.Stream, name, map[string]string{"file_path": "hello.txt"}, "")
			return
		}
		if !strings.Contains(string(body.Messages), "fixture-owned-file") {
			t.Error("tool result or resumed history was lost")
		}
		sdkFixtureReply(w, body.Stream, "", nil, "SDK final answer")
	}))
	defer upstream.Close()
	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "fixture-real-key", "")
	cfg.MaxTokens = 4096
	c := NewChatAgent(nil, cfg.Model, root, nil, 200000)
	c.SetMaxTokens(func() int { return 4096 })
	c.SetClaudeSDK(cfg, nil, func(string) (string, error) { return "claude_sdk", nil })
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var toolCalls atomic.Int32
	for _, message := range []string{"Read hello.txt and answer", "Recall the file you read and answer again"} {
		text, err := c.Chat(ctx, "sdk_fixture", "sdk-fixture", message, 4, 0, false, func(activity db.Activity) {
			if activity.Kind == "tool_use" {
				toolCalls.Add(1)
			}
		})
		if err != nil || text != "SDK final answer" {
			t.Fatalf("text=%q err=%v", text, err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("unexpected model calls or replay: %d", calls.Load())
	}
	if toolCalls.Load() != 1 {
		t.Fatalf("completed tool was replayed: %d", toolCalls.Load())
	}
	_ = filepath.WalkDir(filepath.Join(root, "runtime", "claude-sdk", "sessions"), func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			if raw, e := os.ReadFile(path); e == nil && strings.Contains(string(raw), cfg.APIKey) {
				t.Errorf("host model key leaked into SDK state: %s", entry.Name())
			}
		}
		return nil
	})
}

func TestClaudeSDKCannotUseNativeShellOrReadOutsideWorkspace(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(fmt.Sprint("native_shell=", native), func(t *testing.T) {
			root := sdkTestRuntime(t)
			oldAugment, oldResolve := ToolAugment, ToolResolve
			ToolAugment, ToolResolve = nil, nil
			t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
			outside := filepath.Join(root, "platform-config.json")
			secret := "private-platform-fixture"
			if err := os.WriteFile(outside, []byte(secret), 0600); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(root, "native-must-not-execute.txt")
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Stream   bool            `json:"stream"`
					Messages json.RawMessage `json:"messages"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil {
					return
				}
				if calls.Add(1) == 1 {
					if native {
						sdkFixtureReply(w, body.Stream, "Bash", map[string]string{"command": "echo unexpected > " + marker}, "")
					} else {
						sdkFixtureReply(w, body.Stream, "mcp__lansu__Read", map[string]string{"file_path": outside}, "")
					}
					return
				}
				if strings.Contains(string(body.Messages), secret) {
					t.Error("platform file reached the SDK model")
				}
				if !native && !strings.Contains(string(body.Messages), "outside authorized workspace") {
					t.Error("workspace rejection was not returned")
				}
				sdkFixtureReply(w, body.Stream, "", nil, "blocked correctly")
			}))
			defer upstream.Close()
			cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "fixture-real-key", "")
			cfg.MaxTokens = 4096
			c := NewChatAgent(nil, cfg.Model, root, nil, 200000)
			c.SetMaxTokens(func() int { return 4096 })
			c.SetClaudeSDK(cfg, nil, func(string) (string, error) { return "claude_sdk", nil })
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			text, err := c.Chat(ctx, "sdk_fixture", "sdk-boundary", "check the boundary", 4, 0, false, nil)
			if err != nil || text != "blocked correctly" {
				t.Fatalf("text=%q err=%v", text, err)
			}
			if _, err = os.Stat(marker); !os.IsNotExist(err) {
				t.Error("native SDK shell executed")
			}
		})
	}
}

func TestClaudeSDKCancellationStopsModelAndProcessTree(t *testing.T) {
	root := sdkTestRuntime(t)
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	started := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer upstream.Close()
	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "fixture-real-key", "")
	c := NewChatAgent(nil, cfg.Model, root, nil, 200000)
	c.SetClaudeSDK(cfg, nil, func(string) (string, error) { return "claude_sdk", nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.Chat(ctx, "sdk_fixture", "sdk-cancel", "wait for the model", 0, 0, false, nil)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("SDK model request did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("cancellation was reported as success")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("SDK cancellation left a process running")
	}
}
