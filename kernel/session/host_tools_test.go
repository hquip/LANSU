package session_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/permission"
	"xbai/session"
	"xbai/tool"
)

func TestExternalExecutorHostToolsKeepWorkspaceAndProcessPolicy(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "platform.json")
	if err := os.WriteFile(secret, []byte("private-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	host, err := session.NewHostTools(context.Background(), session.Options{WorkingDir: workspace, ReadRoots: []string{workspace}, Tools: tool.DefaultTools(), RequireShellSandbox: true, PermissionMode: permission.ModeTrusted})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	for _, spec := range host.Specs() {
		if spec.Name == "Bash" || strings.HasPrefix(spec.Name, "shell_") {
			t.Fatal("unisolated execution tool was exposed")
		}
	}
	raw, _ := json.Marshal(map[string]string{"file_path": secret})
	if _, err = host.Call(context.Background(), "Read", raw, "outside"); err == nil {
		t.Fatal("external executor could read platform file")
	}
	if _, err = host.Call(context.Background(), "Write", json.RawMessage(`{"file_path":"artifact.txt","content":"owned"}`), "write"); err != nil {
		t.Fatal(err)
	}
	result, err := host.Call(context.Background(), "Read", json.RawMessage(`{"file_path":"artifact.txt"}`), "read")
	if err != nil || !strings.Contains(result.Flatten(), "owned") {
		t.Fatalf("owned artifact failed: %v", err)
	}
}

func TestHostToolsFiltersDisallowedToolsAndSkipsUnusedSandbox(t *testing.T) {
	cfg := unavailableSandbox(t)
	control := tool.Define(tool.Definition{Name: "list_tasks", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		return tool.Text("ok"), nil
	}})
	tools := append(tool.DefaultTools(), control)
	host, err := session.NewHostTools(context.Background(), session.Options{
		Runtime:             &cfg,
		WorkingDir:          t.TempDir(),
		Tools:               tools,
		EnableWebFetch:      true,
		RequireShellSandbox: true,
		PermissionMode:      permission.ModeTrusted,
		DisallowedTools:     []string{"Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "shell_*", "WebFetch"},
	})
	if err != nil {
		t.Fatalf("disallowed host tools should not trigger sandbox init: %v", err)
	}
	defer host.Close()
	sawControl := false
	for _, spec := range host.Specs() {
		switch spec.Name {
		case "Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "WebFetch":
			t.Fatalf("disallowed tool %q leaked into HostTools specs", spec.Name)
		case "list_tasks":
			sawControl = true
		}
	}
	if !sawControl {
		t.Fatal("allowed control tool missing from HostTools specs")
	}
}
