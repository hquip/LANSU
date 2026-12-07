package agentcore

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"xbai/dap"
	agentloop "xbai/harness"
	models "xbai/scope"
)

func TestHelperAgentcoreMockDAP(t *testing.T) {
	if os.Getenv("GO_WANT_AGENTCORE_MOCK_DAP") != "1" {
		return
	}
	r := bufio.NewReader(os.Stdin)
	seq := 1
	send := func(msg dap.Message) {
		msg.Seq = seq
		seq++
		_ = dap.WriteMessage(os.Stdout, msg)
	}
	for {
		msg, err := dap.ReadMessage(r)
		if err != nil {
			os.Exit(0)
		}
		if msg.Type != "request" {
			continue
		}
		switch msg.Command {
		case "initialize":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "initialize", Success: true, Body: map[string]any{"supportsEvaluateForHovers": true}})
		case "setBreakpoints":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "setBreakpoints", Success: true, Body: map[string]any{"breakpoints": []any{map[string]any{"verified": true}}}})
		case "continue":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "continue", Success: true})
			send(dap.Message{Type: "event", Event: "stopped", Body: map[string]any{"reason": "breakpoint", "threadId": 3}})
		case "threads":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "threads", Success: true, Body: map[string]any{"threads": []any{map[string]any{"id": 3, "name": "worker"}}}})
		case "stackTrace":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "stackTrace", Success: true, Body: map[string]any{"stackFrames": []any{map[string]any{"id": 9, "name": "parseToken", "line": 17}}}})
		case "scopes":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "scopes", Success: true, Body: map[string]any{"scopes": []any{map[string]any{"name": "Locals", "variablesReference": 11}}}})
		case "variables":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "variables", Success: true, Body: map[string]any{"variables": []any{map[string]any{"name": "secret", "value": "ok"}}}})
		case "disconnect":
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: "disconnect", Success: true})
			os.Exit(0)
		default:
			send(dap.Message{Type: "response", RequestSeq: msg.Seq, Command: msg.Command, Success: true})
		}
	}
}

func TestWorkspaceDAPToolsEndToEndAndProfileExposure(t *testing.T) {
	root := t.TempDir()
	codeReg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(codeReg, root, CLIProfileCode, "owner-dap"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"workspace_dap_session_start",
		"workspace_dap_session_request",
		"workspace_dap_session_inspect",
		"workspace_dap_session_events",
		"workspace_dap_session_stop",
		"workspace_dap_session_list",
	} {
		if !registryHasTool(codeReg, name) {
			t.Fatalf("code profile missing %q", name)
		}
	}
	pentestReg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(pentestReg, root, CLIProfilePentest, "owner-dap"); err != nil {
		t.Fatal(err)
	}
	if registryHasTool(pentestReg, "workspace_dap_session_start") {
		t.Fatal("pentest profile unexpectedly exposes workspace_dap_session_start")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_AGENTCORE_MOCK_DAP", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	startTool, _ := codeReg.Get("workspace_dap_session_start")
	startArgs, _ := json.Marshal(map[string]any{
		"adapter": "mock",
		"argv":    []string{exe, "-test.run=^TestHelperAgentcoreMockDAP$"},
	})
	startOut, err := startTool.Call(ctx, string(startArgs), models.Scope{})
	if err != nil {
		t.Fatalf("start tool failed: %v", err)
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(startOut), &started); err != nil || started.ID == "" {
		t.Fatalf("invalid start output: %s", startOut)
	}
	defer func() {
		stopTool, _ := codeReg.Get("workspace_dap_session_stop")
		stopArgs, _ := json.Marshal(map[string]any{"id": started.ID})
		_, _ = stopTool.Call(context.Background(), string(stopArgs), models.Scope{})
	}()

	reqTool, _ := codeReg.Get("workspace_dap_session_request")
	contArgs, _ := json.Marshal(map[string]any{
		"id":          started.ID,
		"command":     "continue",
		"arguments":   map[string]any{"threadId": 3},
		"wait_events": []string{"stopped"},
		"wait_ms":     3000,
	})
	contOut, err := reqTool.Call(ctx, string(contArgs), models.Scope{})
	if err != nil || !strings.Contains(contOut, `"event": "stopped"`) {
		t.Fatalf("continue+wait_events failed: out=%s err=%v", contOut, err)
	}

	inspectTool, _ := codeReg.Get("workspace_dap_session_inspect")
	inspectArgs, _ := json.Marshal(map[string]any{"id": started.ID})
	inspectOut, err := inspectTool.Call(ctx, string(inspectArgs), models.Scope{})
	if err != nil || !strings.Contains(inspectOut, "parseToken") || !strings.Contains(inspectOut, `"name": "secret"`) {
		t.Fatalf("inspect tool failed: out=%s err=%v", inspectOut, err)
	}
}
