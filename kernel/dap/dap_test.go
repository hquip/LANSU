package dap

import (
	"bufio"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestHelperMockDAPAdapter acts as a real stdio DAP server when invoked via
// `go test -test.run=TestHelperMockDAPAdapter` with GO_WANT_MOCK_DAP=1.
func TestHelperMockDAPAdapter(t *testing.T) {
	if os.Getenv("GO_WANT_MOCK_DAP") != "1" {
		return
	}
	r := bufio.NewReader(os.Stdin)
	w := os.Stdout
	seq := 1
	send := func(msg Message) {
		msg.Seq = seq
		seq++
		_ = WriteMessage(w, msg)
	}
	for {
		msg, err := ReadMessage(r)
		if err != nil {
			os.Exit(0)
		}
		if msg.Type != "request" {
			continue
		}
		switch msg.Command {
		case "initialize":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "initialize",
				Success:    true,
				Body: map[string]any{
					"supportsConfigurationDoneRequest": true,
					"supportsReadMemoryRequest":        true,
					"supportsDisassembleRequest":       true,
				},
			})
			send(Message{Type: "event", Event: "initialized"})
		case "launch":
			// Also test reverse request handling so client must not deadlock!
			send(Message{
				Type:      "request",
				Command:   "runInTerminal",
				Arguments: map[string]any{"args": []string{"demo"}},
			})
			send(Message{Type: "response", RequestSeq: msg.Seq, Command: "launch", Success: true})
		case "setBreakpoints":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "setBreakpoints",
				Success:    true,
				Body: map[string]any{
					"breakpoints": []any{map[string]any{"verified": true, "line": 42}},
				},
			})
		case "configurationDone":
			send(Message{Type: "response", RequestSeq: msg.Seq, Command: "configurationDone", Success: true})
			send(Message{
				Type:  "event",
				Event: "stopped",
				Body:  map[string]any{"reason": "breakpoint", "threadId": 7},
			})
		case "threads":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "threads",
				Success:    true,
				Body: map[string]any{
					"threads": []any{map[string]any{"id": 7, "name": "main"}},
				},
			})
		case "stackTrace":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "stackTrace",
				Success:    true,
				Body: map[string]any{
					"stackFrames": []any{
						map[string]any{"id": 101, "name": "checkAuth", "line": 42, "source": map[string]any{"path": "auth.go"}},
					},
				},
			})
		case "scopes":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "scopes",
				Success:    true,
				Body: map[string]any{
					"scopes": []any{map[string]any{"name": "Locals", "variablesReference": 500}},
				},
			})
		case "variables":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "variables",
				Success:    true,
				Body: map[string]any{
					"variables": []any{map[string]any{"name": "isAdmin", "value": "true", "type": "bool"}},
				},
			})
		case "evaluate":
			expr, _ := msg.Arguments["expression"].(string)
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "evaluate",
				Success:    true,
				Body:       map[string]any{"result": "eval(" + expr + ")=42", "type": "int"},
			})
		case "readMemory":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "readMemory",
				Success:    true,
				Body:       map[string]any{"address": "0x401000", "data": "kJCQkA=="},
			})
		case "disassemble":
			send(Message{
				Type:       "response",
				RequestSeq: msg.Seq,
				Command:    "disassemble",
				Success:    true,
				Body: map[string]any{
					"instructions": []any{map[string]any{"address": "0x401000", "instruction": "nop"}},
				},
			})
		case "disconnect":
			send(Message{Type: "response", RequestSeq: msg.Seq, Command: "disconnect", Success: true})
			os.Exit(0)
		default:
			send(Message{Type: "response", RequestSeq: msg.Seq, Command: msg.Command, Success: false, Message: "unsupported"})
		}
	}
}

func TestDAPFullLifecycleInspectAndOwnerIsolation(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sess, initResp, err := mgr.Start(ctx, StartOptions{
		Owner:   "owner-a",
		Root:    t.TempDir(),
		Adapter: "mock",
		Argv:    []string{exe, "-test.run=^TestHelperMockDAPAdapter$"},
		Env:     []string{"GO_WANT_MOCK_DAP=1"},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer mgr.Stop(context.Background(), sess.ID, "owner-a", true)

	if !initResp.Success {
		t.Fatalf("expected successful initialize: %+v", initResp)
	}
	if _, err := mgr.Get(sess.ID, "owner-b"); err == nil {
		t.Fatal("expected owner isolation error")
	}

	if resp, err := sess.Request(ctx, "launch", map[string]any{"program": "./demo"}); err != nil || !resp.Success {
		t.Fatalf("launch failed: resp=%+v err=%v", resp, err)
	}
	if resp, err := sess.Request(ctx, "setBreakpoints", map[string]any{"source": map[string]any{"path": "auth.go"}, "breakpoints": []any{map[string]any{"line": 42}}}); err != nil || !resp.Success {
		t.Fatalf("setBreakpoints failed: resp=%+v err=%v", resp, err)
	}
	if resp, err := sess.Request(ctx, "configurationDone", nil); err != nil || !resp.Success {
		t.Fatalf("configurationDone failed: resp=%+v err=%v", resp, err)
	}

	events, cursor := sess.Events(ctx, 0, []string{"stopped"}, 3*time.Second)
	if len(events) == 0 || cursor == 0 {
		t.Fatalf("expected stopped event, got events=%+v cursor=%d", events, cursor)
	}
	if summary := sess.Summary(); summary.LastStopThread != 7 || summary.LastStopReason != "breakpoint" {
		t.Fatalf("unexpected stop summary: %+v", summary)
	}

	snap, err := sess.Inspect(ctx, InspectOptions{
		Expressions:      []string{"user.role"},
		MemoryReference:  "0x401000",
		MemoryCount:      4,
		DisassembleRef:   "0x401000",
		DisassembleCount: 1,
	})
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if snap["thread_id"] != 7 || snap["frame_id"] != 101 {
		t.Fatalf("unexpected thread/frame: %+v", snap)
	}
	evals, _ := snap["evaluations"].([]map[string]any)
	if len(evals) != 1 || evals[0]["result"] != "eval(user.role)=42" {
		t.Fatalf("unexpected evaluations: %+v", snap["evaluations"])
	}
	if snap["memory"] == nil || snap["disassembly"] == nil {
		t.Fatalf("expected memory & disassembly snapshots: %+v", snap)
	}

	if err := mgr.Stop(ctx, sess.ID, "owner-a", true); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if len(mgr.List("owner-a")) != 0 {
		t.Fatalf("expected empty list after stop")
	}
}

func TestDAPRejectsNonLoopbackTCPByDefault(t *testing.T) {
	_, _, err := Start(context.Background(), StartOptions{Address: "8.8.8.8:2345"})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback restriction error, got: %v", err)
	}
}
