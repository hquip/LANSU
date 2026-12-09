package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/tool"
	"xbai/transcript"
)

func TestRPCBidirectionalPromptSteerBranchSwitchApprovalAndShutdown(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	var srv *Server

	echoTool := tool.Define(tool.Definition{
		Name:        "need_approval",
		Description: "mutating tool requiring RPC approval",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, raw json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("APPROVED_RUN:" + string(raw)), nil
		},
	})

	faux := llm.NewFauxProvider(
		// Turn 1: calls need_approval tool
		llm.FauxStep{
			Model:     "rpc-m",
			ToolCalls: []llm.ToolCall{{ID: "tc_rpc_1", Name: "need_approval", Arguments: `{"x":"ok"}`}},
		},
		// Turn 2: completes after tool
		llm.FauxStep{
			Model:  "rpc-m",
			Deltas: []string{"turn1-done"},
		},
		// Turn 3: deadend branch
		llm.FauxStep{
			Model:  "rpc-m",
			Deltas: []string{"turn2-deadend"},
		},
		// Turn 4: new branch after switch_branch
		llm.FauxStep{
			Model:  "rpc-m",
			Deltas: []string{"branch2-done"},
		},
	)

	sess := session.NewSession(session.Options{
		SessionID:              "rpc-sess-1",
		Provider:               faux.RequestProvider(),
		Tools:                  []tool.Tool{echoTool},
		Transcript:             store,
		PermissionMode:         permission.ModeAsk,
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               6,
		CanUseTool: func(ctx context.Context, name string, raw json.RawMessage, _ permission.PolicyContext) permission.CheckResult {
			dec, err := srv.Approve(ctx, permission.ApprovalRequest{Tool: name, Args: string(raw)})
			if err != nil || !dec.Allowed {
				return permission.Reject("denied")
			}
			return permission.Permit()
		},
	})
	defer sess.Close()

	serverR, clientW := io.Pipe()
	clientR, serverW := io.Pipe()
	srv = NewServer(sess, serverR, serverW)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.Serve(ctx)
		_ = serverW.Close()
	}()

	sendReq := func(req Request) {
		t.Helper()
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := clientW.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}

	frames := make(chan map[string]any, 64)
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			var obj map[string]any
			if err := json.Unmarshal(sc.Bytes(), &obj); err == nil {
				frames <- obj
			}
		}
		close(frames)
	}()

	readUntil := func(pred func(map[string]any) bool) map[string]any {
		t.Helper()
		for {
			select {
			case f, ok := <-frames:
				if !ok {
					t.Fatalf("RPC stream closed before expected frame")
				}
				// Auto-approve any server-initiated approval_request!
				if f["type"] == "event" && f["event"] == "approval_request" {
					reqID, _ := f["request_id"].(string)
					sendReq(Request{
						ID:        "app-" + reqID,
						Type:      "approval_response",
						RequestID: reqID,
						Allowed:   true,
					})
				}
				if pred(f) {
					return f
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for RPC frame")
			}
		}
	}

	// 1. Ping
	sendReq(Request{ID: "1", Type: "ping"})
	resp := readUntil(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "1" })
	if resp["success"] != true {
		t.Fatalf("ping failed: %+v", resp)
	}

	// 2. Prompt triggers approval_request -> auto-approved -> turn1-done
	sendReq(Request{ID: "2", Type: "prompt", Message: "run tool"})
	readUntil(func(f map[string]any) bool { return f["type"] == "event" && f["event"] == "turn_end" })

	// Snapshot leaf after turn 1
	sendReq(Request{ID: "3", Type: "get_state"})
	st1 := readUntil(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "3" })
	data1 := st1["data"].(map[string]any)
	leaf1, _ := data1["leaf_id"].(string)
	if leaf1 == "" {
		t.Fatalf("expected non-empty leaf_id after turn 1: %+v", data1)
	}

	// 3. Second prompt (deadend)
	sendReq(Request{ID: "4", Type: "prompt", Message: "go deadend"})
	readUntil(func(f map[string]any) bool { return f["type"] == "event" && f["event"] == "turn_end" })

	// 4. Switch branch back to leaf1 with summarize=true
	sendReq(Request{ID: "5", Type: "switch_branch", TargetEntryID: leaf1, Summarize: true, Label: "retry"})
	swResp := readUntil(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "5" })
	if swResp["success"] != true {
		t.Fatalf("switch_branch failed: %+v", swResp)
	}
	swData := swResp["data"].(map[string]any)
	if summary, _ := swData["summary"].(string); !strings.Contains(summary, "go deadend") {
		t.Fatalf("expected abandoned summary in switch_branch response, got %+v", swData)
	}

	// 5. Third prompt on new branch
	sendReq(Request{ID: "6", Type: "prompt", Message: "try clean branch"})
	end3 := readUntil(func(f map[string]any) bool { return f["type"] == "event" && f["event"] == "turn_end" })
	if end3["text"] != "branch2-done" {
		t.Fatalf("unexpected branch 2 final text: %+v", end3)
	}

	// 6. get_tree shows 2 branch leaves
	sendReq(Request{ID: "7", Type: "get_tree"})
	treeResp := readUntil(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "7" })
	treeData := treeResp["data"].(map[string]any)
	branches, _ := treeData["branches"].([]any)
	if len(branches) < 2 {
		t.Fatalf("expected at least 2 branches in get_tree, got %+v", treeData)
	}

	// 7. Shutdown cleanly
	sendReq(Request{ID: "8", Type: "shutdown"})
	readUntil(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "8" })
	_ = clientW.Close()

	if err := <-doneCh; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
}

func TestRPCSetModelAppliesPerTurnOverride(t *testing.T) {
	var observedModel, observedThinking, observedEffort string
	faux := llm.NewFauxProvider(llm.FauxStep{
		Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
			if call.Request != nil {
				observedModel = call.Request.Model
				observedThinking = call.Request.Thinking
				observedEffort = call.Request.ReasoningEffort
			}
			return &llm.FauxStep{Model: "claude-opus-4-1", Deltas: []string{"deep-ok"}}, nil
		},
	})
	sess := session.NewSession(session.Options{
		SessionID:              "rpc-set-model",
		Provider:               faux.RequestProvider(),
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               3,
	})
	defer sess.Close()

	serverR, clientW := io.Pipe()
	clientR, serverW := io.Pipe()
	srv := NewServer(sess, serverR, serverW)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.Serve(ctx)
		_ = serverW.Close()
	}()

	frames := make(chan map[string]any, 32)
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			var obj map[string]any
			if json.Unmarshal(sc.Bytes(), &obj) == nil {
				frames <- obj
			}
		}
		close(frames)
	}()
	send := func(r Request) {
		raw, _ := json.Marshal(r)
		_, _ = clientW.Write(append(raw, '\n'))
	}
	wait := func(pred func(map[string]any) bool) map[string]any {
		for {
			select {
			case f := <-frames:
				if pred(f) {
					return f
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for RPC frame")
			}
		}
	}

	send(Request{ID: "m1", Type: "set_model", Model: "claude-opus-4-1", ThinkingType: "enabled", ReasoningEffort: "high"})
	r1 := wait(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "m1" })
	if r1["success"] != true {
		t.Fatalf("set_model failed: %+v", r1)
	}
	send(Request{ID: "p1", Type: "prompt", Message: "analyze logic bug"})
	wait(func(f map[string]any) bool { return f["type"] == "event" && f["event"] == "turn_end" })
	send(Request{ID: "s1", Type: "shutdown"})
	wait(func(f map[string]any) bool { return f["type"] == "response" && f["id"] == "s1" })
	_ = clientW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if observedModel != "claude-opus-4-1" || observedThinking != "enabled" || observedEffort != "high" {
		t.Fatalf("expected set_model override propagated to request, got model=%q thinking=%q effort=%q", observedModel, observedThinking, observedEffort)
	}
}
