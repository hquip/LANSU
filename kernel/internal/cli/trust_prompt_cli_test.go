package cliapp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xbai/llm"
	"xbai/trust"
)

func TestCLITrustCommandsAndPromptTemplateTrustBoundary(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	promptDir := filepath.Join(project, ".agent", "prompts")
	if err := os.MkdirAll(promptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(promptDir, "triage.md"), []byte("---\ndescription: Triage helper\n---\nTriage $1 with focus=${focus:-authz}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		cmd := NewCommand(strings.NewReader(""), &out, &errBuf)
		cmd.SetArgs(append([]string{"--cwd", project}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	// 1. Initially untrusted: status reports untrusted, and chat rejects /triage as unknown
	statusOut, err := runCLI("--json", "trust", "status")
	if err != nil {
		t.Fatalf("trust status err: %v", err)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal([]byte(statusOut), &statusPayload); err != nil {
		t.Fatalf("unmarshal status: %v (raw=%s)", err, statusOut)
	}
	if statusPayload["status"] != string(trust.StatusUntrusted) || statusPayload["allowed"] != false {
		t.Fatalf("expected untrusted status, got %+v", statusPayload)
	}

	app := &App{In: strings.NewReader(""), Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	f := &flags{cwd: project, json: true}
	stUntrusted, err := app.loadState(f, false)
	if err != nil {
		t.Fatalf("loadState untrusted: %v", err)
	}
	if _, ok := stUntrusted.prompts.Lookup("triage"); ok {
		t.Fatalf("untrusted project prompt template must NOT be loaded")
	}

	// 2. Run `x-bai trust allow` -> status becomes trusted, and project template loads & expands
	if _, err := runCLI("--json", "trust", "allow"); err != nil {
		t.Fatalf("trust allow err: %v", err)
	}
	stTrusted, err := app.loadState(f, false)
	if err != nil {
		t.Fatalf("loadState trusted: %v", err)
	}
	outcome, err := app.executeChatCommand(context.Background(), stTrusted, f, "s1", "/triage login.go --focus=idor")
	if err != nil {
		t.Fatalf("executeChatCommand template err: %v", err)
	}
	if outcome.Handled || outcome.ExpandedPrompt != "Triage login.go with focus=idor" {
		t.Fatalf("unexpected template outcome: %+v", outcome)
	}

	// 3. `x-bai trust revoke` revokes trust again
	if _, err := runCLI("--json", "trust", "revoke"); err != nil {
		t.Fatalf("trust revoke err: %v", err)
	}
	stAfterRevoke, err := app.loadState(f, false)
	if err != nil {
		t.Fatalf("loadState after revoke: %v", err)
	}
	if _, ok := stAfterRevoke.prompts.Lookup("triage"); ok {
		t.Fatalf("revoked project prompt template must NOT be loaded")
	}
}

func TestCLIRPCCommandSubprocessEndToEnd(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	faux := llm.NewFauxProvider(llm.FauxStep{
		Model:  "cli-rpc-model",
		Deltas: []string{"rpc-hello-world"},
		Usage:  llm.TokenUsage{Input: 10, Output: 5},
	})

	serverR, clientW := io.Pipe()
	clientR, serverW := io.Pipe()
	var errBuf bytes.Buffer
	cmd := NewCommandWithHostOptions(serverR, serverW, &errBuf, nil, nil, HostRuntimeOptions{
		ModelProviderWrap: func(llm.Provider) llm.Provider { return faux },
	})
	cmd.SetArgs([]string{"--cwd", project, "--model", "cli-rpc-model", "rpc"})

	execErr := make(chan error, 1)
	go func() {
		execErr <- cmd.Execute()
		_ = serverW.Close()
	}()

	lines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(clientW, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	var allLines []string
	waitFor := func(substr string) {
		t.Helper()
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("RPC stdout closed before %q; output:\n%s", substr, strings.Join(allLines, "\n"))
				}
				allLines = append(allLines, l)
				if strings.Contains(l, substr) {
					return
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for %q; output:\n%s", substr, strings.Join(allLines, "\n"))
			}
		}
	}

	send(`{"id":"p1","type":"ping"}`)
	waitFor(`"command":"ping"`)
	send(`{"id":"p2","type":"prompt","message":"say hi"}`)
	waitFor(`"event":"turn_end"`)
	send(`{"id":"p3","type":"get_state"}`)
	waitFor(`"command":"get_state"`)
	send(`{"id":"p4","type":"shutdown"}`)
	waitFor(`"command":"shutdown"`)
	_ = clientW.Close()

	if err := <-execErr; err != nil {
		t.Fatalf("x-bai rpc failed: %v (stderr=%s)", err, errBuf.String())
	}
	output := strings.Join(allLines, "\n")
	if !strings.Contains(output, `rpc-hello-world`) {
		t.Fatalf("expected rpc-hello-world in output:\n%s", output)
	}
}
