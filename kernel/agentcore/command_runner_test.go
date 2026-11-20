package agentcore

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	models "xbai/scope"
)

func TestCommandRunnerHelperProcess(t *testing.T) {
	if os.Getenv("XBAI_COMMAND_HELPER") != "1" {
		return
	}
	mode := os.Getenv("XBAI_COMMAND_MODE")
	switch mode {
	case "exit":
		code, _ := strconv.Atoi(os.Getenv("XBAI_COMMAND_EXIT"))
		os.Exit(code)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "flood":
		_, _ = os.Stdout.Write([]byte(strings.Repeat("o", defaultMaxCommandBytes*2)))
		_, _ = os.Stderr.Write([]byte(strings.Repeat("e", defaultMaxCommandBytes*2)))
		os.Exit(0)
	case "longline":
		_, _ = os.Stdout.Write([]byte(strings.Repeat("l", 2<<20)))
		os.Exit(0)
	case "neverread":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "child-marker":
		time.Sleep(700 * time.Millisecond)
		_ = os.WriteFile(os.Getenv("XBAI_CHILD_MARKER"), []byte("alive"), 0o600)
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "spawn-child":
		child := exec.Command(os.Args[0], "-test.run=^TestCommandRunnerHelperProcess$", "--")
		child.Env = mergeCommandEnv(map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "child-marker",
			"XBAI_CHILD_MARKER":   os.Getenv("XBAI_CHILD_MARKER"),
		})
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		_ = os.WriteFile(os.Getenv("XBAI_CHILD_READY"), []byte(strconv.Itoa(child.Process.Pid)), 0o600)
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "readline":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Printf("line=%s env=%s\n", strings.TrimSpace(line), os.Getenv("XBAI_TEST_VALUE"))
		os.Exit(0)
	default:
		stdin, _ := io.ReadAll(os.Stdin)
		arguments := helperArguments(os.Args)
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"args":  arguments,
			"env":   os.Getenv("XBAI_TEST_VALUE"),
			"stdin": string(stdin),
		})
		os.Exit(0)
	}
}

func TestRunCommandDirectArgvPreservesArgumentsStdinAndEnv(t *testing.T) {
	tool := &RunCommandTool{workspaceTool{Root: t.TempDir()}}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	arguments := []string{"space value", "", `quote"value`, "trailing space "}
	argv := append([]string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"}, arguments...)
	result := callRunCommand(t, tool, context.Background(), map[string]any{
		"argv":  argv,
		"stdin": "first line\nsecond line\n",
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_TEST_VALUE":     "environment value",
		},
	})
	if result.Shell != "direct" || result.Program != executable || result.ExitCode != 0 || result.TimedOut {
		t.Fatalf("direct result metadata = %#v", result)
	}
	var inner struct {
		Args  []string `json:"args"`
		Env   string   `json:"env"`
		Stdin string   `json:"stdin"`
	}
	if err := json.Unmarshal([]byte(result.Stdout), &inner); err != nil {
		t.Fatalf("decode helper output: %v\n%s", err, result.Stdout)
	}
	if got, want := fmt.Sprint(inner.Args), fmt.Sprint(arguments); got != want {
		t.Fatalf("arguments = %#v, want %#v", inner.Args, arguments)
	}
	if inner.Env != "environment value" || inner.Stdin != "first line\nsecond line\n" {
		t.Fatalf("helper input = %#v", inner)
	}
}

func TestRunCommandStructuredExitTimeoutAndBoundedOutput(t *testing.T) {
	tool := &RunCommandTool{workspaceTool{Root: t.TempDir()}}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	baseArgv := []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"}

	nonzero := callRunCommand(t, tool, context.Background(), map[string]any{
		"argv": baseArgv,
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "exit",
			"XBAI_COMMAND_EXIT":   "7",
		},
	})
	if nonzero.ExitCode != 7 || nonzero.TimedOut {
		t.Fatalf("nonzero result = %#v", nonzero)
	}

	timeoutCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	timedOut := callRunCommand(t, tool, timeoutCtx, map[string]any{
		"argv":            baseArgv,
		"timeout_seconds": 10,
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "sleep",
		},
	})
	if !timedOut.TimedOut || timedOut.ExitCode == 0 {
		t.Fatalf("timeout result = %#v", timedOut)
	}

	flood := callRunCommand(t, tool, context.Background(), map[string]any{
		"argv": baseArgv,
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "flood",
		},
	})
	if !flood.StdoutTruncated || !flood.StderrTruncated || len(flood.Stdout) != defaultMaxCommandBytes || len(flood.Stderr) != defaultMaxCommandBytes {
		t.Fatalf("bounded output lengths stdout=%d/%t stderr=%d/%t", len(flood.Stdout), flood.StdoutTruncated, len(flood.Stderr), flood.StderrTruncated)
	}
}

func TestRunCommandLegacyShellAndNativeExitCode(t *testing.T) {
	tool := &RunCommandTool{workspaceTool{Root: t.TempDir()}}
	command := "printf 'legacy-ok'"
	shell := "sh"
	if runtime.GOOS == "windows" {
		command = "Write-Output legacy-ok"
		shell = "powershell"
	}
	legacy := callRunCommand(t, tool, context.Background(), map[string]any{"command": command})
	if legacy.ExitCode != 0 || legacy.Shell != shell || !strings.Contains(legacy.Stdout, "legacy-ok") {
		t.Fatalf("legacy command result = %#v", legacy)
	}

	if runtime.GOOS == "windows" {
		native := callRunCommand(t, tool, context.Background(), map[string]any{
			"command": `& $env:ComSpec /D /S /C 'exit 9'`,
			"shell":   "powershell",
		})
		if native.ExitCode != 9 || native.Program != firstAvailablePowerShell(t) {
			t.Fatalf("PowerShell native exit result = %#v", native)
		}
		stale := callRunCommand(t, tool, context.Background(), map[string]any{
			"command": `& $env:ComSpec /D /S /C 'exit 7'; Write-Output stale-cleared`,
			"shell":   "powershell",
		})
		if stale.ExitCode != 0 || !strings.Contains(stale.Stdout, "stale-cleared") {
			t.Fatalf("stale LASTEXITCODE result = %#v", stale)
		}
		cmdResult := callRunCommand(t, tool, context.Background(), map[string]any{
			"command": `echo cmd-ok & if "a b"=="a b" (echo nested-quote-ok) & echo C:\path\ & exit /b 7`,
			"shell":   "cmd",
		})
		if cmdResult.ExitCode != 7 || cmdResult.Shell != "cmd" || !strings.Contains(cmdResult.Stdout, "cmd-ok") || !strings.Contains(cmdResult.Stdout, "nested-quote-ok") || !strings.Contains(cmdResult.Stdout, `C:\path\`) {
			t.Fatalf("cmd result = %#v", cmdResult)
		}
	} else {
		nonzero := callRunCommand(t, tool, context.Background(), map[string]any{"command": "exit 9", "shell": "sh"})
		if nonzero.ExitCode != 9 {
			t.Fatalf("sh result = %#v", nonzero)
		}
	}
}

func TestWindowsCommandTimeoutKillsDescendantTree(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("taskkill tree semantics are Windows-specific")
	}
	tool := &RunCommandTool{workspaceTool{Root: t.TempDir()}}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ready := filepath.Join(dir, "child.ready")
	marker := filepath.Join(dir, "child.marker")
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	result := callRunCommand(t, tool, ctx, map[string]any{
		"argv": []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"},
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "spawn-child",
			"XBAI_CHILD_READY":    ready,
			"XBAI_CHILD_MARKER":   marker,
		},
	})
	if !result.TimedOut {
		t.Fatalf("tree command did not time out: %#v", result)
	}
	if _, err := os.Stat(ready); err != nil {
		t.Fatalf("child was not started before timeout: %v", err)
	}
	time.Sleep(time.Second)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("descendant survived timeout, marker err=%v", err)
	}
}

func TestRunCommandRejectsAmbiguousAndUnsafeArguments(t *testing.T) {
	tool := &RunCommandTool{workspaceTool{Root: t.TempDir()}}
	tests := []map[string]any{
		{"command": "echo ok", "argv": []string{"echo", "ok"}},
		{"command": "echo ok", "argv": []string{}},
		{"argv": []string{"echo"}, "shell": "auto"},
		{"argv": []string{"echo", "bad\x00value"}},
		{"command": "echo ok", "env": map[string]string{"BAD=KEY": "value"}},
		{"command": "echo ok", "unknown": true},
	}
	for _, arguments := range tests {
		body, _ := json.Marshal(arguments)
		if _, err := tool.Call(context.Background(), string(body), models.Scope{}); err == nil {
			t.Fatalf("expected validation error for %s", body)
		}
	}
}

func TestPowerShellEncodedCommandIsUTF16LEAndPropagatesExit(t *testing.T) {
	encoded := encodePowerShellCommand("Write-Output test")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw)%2 != 0 {
		t.Fatalf("decode EncodedCommand: len=%d err=%v", len(raw), err)
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	script := string(utf16.Decode(units))
	for _, want := range []string{"UTF8Encoding", "Write-Output test", "$LASTEXITCODE", "exit [int]$__xbai_native_exit"} {
		if !strings.Contains(script, want) {
			t.Fatalf("encoded PowerShell script missing %q:\n%s", want, script)
		}
	}
}

func TestVerifyAcceptsShellAndUsesStructuredExitCode(t *testing.T) {
	tool := &VerifyTool{workspaceTool: workspaceTool{Root: t.TempDir()}}
	shell, command := "sh", "printf verify-ok"
	if runtime.GOOS == "windows" {
		shell, command = "cmd", "echo verify-ok"
	}
	body, _ := json.Marshal(map[string]any{"commands": []string{command}, "shell": shell, "max_commands": 1})
	out, err := tool.Call(context.Background(), string(body), models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "[PASS]") || !strings.Contains(out, "summary: 1/1") || !strings.Contains(out, `"shell": "`+shell+`"`) {
		t.Fatalf("verify output = %s", out)
	}
}

func TestShellSessionStartUsesDirectArgvAndInitialStdin(t *testing.T) {
	root := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := &ShellStartTool{workspaceTool{Root: root}}
	body, _ := json.Marshal(map[string]any{
		"argv":  []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"},
		"stdin": "session input\n",
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "readline",
			"XBAI_TEST_VALUE":     "session env",
		},
	})
	out, err := start.Call(context.Background(), string(body), models.Scope{})
	if err != nil {
		t.Fatalf("start direct session: %v", err)
	}
	var started map[string]any
	if err := json.Unmarshal([]byte(out), &started); err != nil {
		t.Fatal(err)
	}
	if started["shell"] != "direct" || started["program"] != executable {
		t.Fatalf("started metadata = %#v", started)
	}
	id := started["id"].(string)
	waitOut, err := (&ShellWaitTool{}).Call(context.Background(), mustJSON(map[string]any{"id": id, "timeout_ms": 15000}), models.Scope{})
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !strings.Contains(waitOut, "line=session input env=session env") {
		t.Fatalf("session output = %s", waitOut)
	}
	_, _ = (&ShellRemoveTool{}).Call(context.Background(), mustJSON(map[string]any{"id": id, "force": true}), models.Scope{})

	invalid, _ := json.Marshal(map[string]any{"argv": []string{executable}, "interactive": true})
	if _, err := start.Call(context.Background(), string(invalid), models.Scope{}); err == nil {
		t.Fatal("interactive direct argv should be rejected")
	}
}

func TestShellSessionNetworkReadinessRequiresScope(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := &ShellStartTool{workspaceTool{Root: t.TempDir()}}
	body := mustJSON(map[string]any{
		"argv":      []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"},
		"env":       map[string]string{"XBAI_COMMAND_HELPER": "1", "XBAI_COMMAND_MODE": "success"},
		"wait_host": "outside.test", "wait_port": 443,
	})
	if _, err := start.Call(context.Background(), body, models.Scope{AllowedDomains: []string{"example.test"}}); err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("out-of-scope wait target was accepted: %v", err)
	}
}

func TestShellSessionDrainsLongLinesAndBoundsInitialStdinWait(t *testing.T) {
	root := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := &ShellStartTool{workspaceTool{Root: root}}
	longBody, _ := json.Marshal(map[string]any{
		"argv": []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"},
		"env":  map[string]string{"XBAI_COMMAND_HELPER": "1", "XBAI_COMMAND_MODE": "longline"},
	})
	out, err := start.Call(context.Background(), string(longBody), models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var started map[string]any
	_ = json.Unmarshal([]byte(out), &started)
	id := started["id"].(string)
	waitOut, err := (&ShellWaitTool{}).Call(context.Background(), mustJSON(map[string]any{"id": id, "timeout_ms": 5000}), models.Scope{})
	if err != nil || !strings.Contains(waitOut, `"done": true`) {
		t.Fatalf("long-line process was not drained: err=%v out=%s", err, waitOut)
	}
	_, _ = (&ShellRemoveTool{}).Call(context.Background(), mustJSON(map[string]any{"id": id, "force": true}), models.Scope{})

	blockedBody, _ := json.Marshal(map[string]any{
		"argv":  []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"},
		"stdin": strings.Repeat("x", maxCommandStdinBytes),
		"env":   map[string]string{"XBAI_COMMAND_HELPER": "1", "XBAI_COMMAND_MODE": "neverread"},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	startedAt := time.Now()
	if _, err := start.Call(ctx, string(blockedBody), models.Scope{}); err == nil {
		t.Fatal("blocked initial stdin write should be canceled")
	}
	if time.Since(startedAt) > 4*time.Second {
		t.Fatalf("blocked stdin cancellation took too long: %s", time.Since(startedAt))
	}
}

func TestWindowsShellSessionStopKillsDescendantTree(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("taskkill tree semantics are Windows-specific")
	}
	root := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ready := filepath.Join(dir, "session-child.ready")
	marker := filepath.Join(dir, "session-child.marker")
	start := &ShellStartTool{workspaceTool{Root: root}}
	body, _ := json.Marshal(map[string]any{
		"argv": []string{executable, "-test.run=^TestCommandRunnerHelperProcess$", "--"},
		"env": map[string]string{
			"XBAI_COMMAND_HELPER": "1",
			"XBAI_COMMAND_MODE":   "spawn-child",
			"XBAI_CHILD_READY":    ready,
			"XBAI_CHILD_MARKER":   marker,
		},
	})
	out, err := start.Call(context.Background(), string(body), models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var started map[string]any
	_ = json.Unmarshal([]byte(out), &started)
	id := started["id"].(string)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("descendant did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := (&ShellStopTool{}).Call(context.Background(), mustJSON(map[string]any{"id": id}), models.Scope{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("descendant survived shell_session_stop, marker err=%v", err)
	}
	_, _ = (&ShellRemoveTool{}).Call(context.Background(), mustJSON(map[string]any{"id": id, "force": true}), models.Scope{})
}

func callRunCommand(t *testing.T, tool *RunCommandTool, ctx context.Context, arguments map[string]any) commandExecutionResult {
	t.Helper()
	body, err := json.Marshal(arguments)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.Call(ctx, string(body), models.Scope{})
	if err != nil {
		t.Fatalf("run command: %v\n%s", err, out)
	}
	var result commandExecutionResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("decode command result: %v\n%s", err, out)
	}
	return result
}

func helperArguments(arguments []string) []string {
	for i, argument := range arguments {
		if argument == "--" {
			return append([]string(nil), arguments[i+1:]...)
		}
	}
	return nil
}

func firstAvailablePowerShell(t *testing.T) string {
	t.Helper()
	program, _, err := findPowerShell()
	if err != nil {
		t.Fatal(err)
	}
	return program
}
