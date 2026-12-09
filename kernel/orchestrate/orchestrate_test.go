package orchestrate

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLocalEnvConfinesPathsAndExecutesBoundedCommand(t *testing.T) {
	dir := t.TempDir()
	env, err := NewLocalEnv(dir)
	if err != nil {
		t.Fatalf("NewLocalEnv: %v", err)
	}
	defer env.Close()

	if err := env.WriteFile(context.Background(), "sub/note.txt", []byte("hello env"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	raw, err := env.ReadFile(context.Background(), "sub/note.txt")
	if err != nil || string(raw) != "hello env" {
		t.Fatalf("ReadFile: %q err=%v", string(raw), err)
	}
	if _, err := env.ReadFile(context.Background(), "../escape.txt"); err == nil {
		t.Fatalf("expected path traversal escape to fail")
	}
	if err := env.WriteFile(context.Background(), "../escape.txt", []byte("no"), 0o600); err == nil {
		t.Fatalf("expected write traversal escape to fail")
	}

	argv := []string{"sh", "-c", "echo env-ok"}
	if runtime.GOOS == "windows" {
		argv = []string{"cmd", "/c", "echo env-ok"}
	}
	res, err := env.Exec(context.Background(), ExecRequest{Argv: argv, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "env-ok") {
		t.Fatalf("Exec unexpected result: %+v err=%v", res, err)
	}
}

func TestScriptRunnerAllowlistChainingAndConditions(t *testing.T) {
	runner, err := NewScriptRunner(ScriptRunnerConfig{
		AllowedTools: []string{"fetch", "parse", "report"},
		MaxSteps:     5,
		Invoker: func(_ context.Context, toolName string, args json.RawMessage) (string, error) {
			var m map[string]string
			_ = json.Unmarshal(args, &m)
			switch toolName {
			case "fetch":
				return "BODY:" + m["url"], nil
			case "parse":
				return "PARSED[" + m["text"] + "]", nil
			case "report":
				return "REPORT:" + m["summary"], nil
			default:
				return "", errors.New("unexpected tool")
			}
		},
	})
	if err != nil {
		t.Fatalf("NewScriptRunner: %v", err)
	}

	// Non-allowlisted tool must fail closed BEFORE any step runs
	_, err = runner.Run(context.Background(), Script{
		Steps: []StepSpec{{ID: "s1", Tool: "bash", Args: json.RawMessage(`{"cmd":"id"}`)}},
	})
	if err == nil || !strings.Contains(err.Error(), "non-allowlisted") {
		t.Fatalf("expected non-allowlisted tool rejection, got %v", err)
	}

	// Chained pipeline with vars, step outputs, and conditional step
	res, err := runner.Run(context.Background(), Script{
		Name: "recon-pipeline",
		Vars: map[string]string{"target": "https://app.test"},
		Steps: []StepSpec{
			{ID: "get", Tool: "fetch", Args: json.RawMessage(`{"url":"{{vars.target}}"}`)},
			{ID: "extract", Tool: "parse", Args: json.RawMessage(`{"text":"{{steps.get.output}}"}`), When: "if_contains:get:app.test"},
			{ID: "skip_me", Tool: "report", Args: json.RawMessage(`{"summary":"nope"}`), When: "if_contains:get:MISSING"},
			{ID: "done", Tool: "report", Args: json.RawMessage(`{"summary":"{{steps.extract.output}}"}`)},
		},
	})
	if err != nil || !res.Succeeded {
		t.Fatalf("pipeline failed: %+v err=%v", res, err)
	}
	if res.FinalOutput != "REPORT:PARSED[BODY:https://app.test]" {
		t.Fatalf("unexpected final output: %q", res.FinalOutput)
	}
	if len(res.Traces) != 4 || !res.Traces[2].Skipped {
		t.Fatalf("expected step 3 skipped in traces: %+v", res.Traces)
	}
}
