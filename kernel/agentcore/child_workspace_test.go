package agentcore

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"xbai/config"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

func TestChildWorkspaceEditsStayPrivateUntilCheckedMerge(t *testing.T) {
	parent := t.TempDir()
	data := t.TempDir()
	os.WriteFile(filepath.Join(parent, "a.txt"), []byte("parent"), 0600)
	reg := tool.NewRegistry()
	if e := RegisterCLIWorkspaceTools(reg, parent, CLIProfileCode); e != nil {
		t.Fatal(e)
	}
	req := Request{WorkspaceRoot: parent, ToolProfile: CLIProfileCode, LLM: config.LLMConfig{}, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil)}
	factory := childWorkspaceFactory(req, data, nil)
	child, root, finish, e := factory(context.Background(), "fixture", parent, reg)
	if e != nil {
		t.Fatal(e)
	}
	writer, ok := child.Get("workspace_write_file")
	if !ok {
		t.Fatal("isolated source writer unavailable")
	}
	if _, ok = child.Get("workspace_run_command"); ok {
		t.Fatal("unisolated host command exposed inside child")
	}
	if _, e = tool.Invoke(context.Background(), writer, `{"path":"a.txt","content":"child"}`, scope.Scope{}); e != nil {
		t.Fatal(e)
	}
	p, _ := os.ReadFile(filepath.Join(parent, "a.txt"))
	c, _ := os.ReadFile(filepath.Join(root, "a.txt"))
	if string(p) != "parent" || string(c) != "child" {
		t.Fatal("child write escaped snapshot")
	}
	if _, e = finish(context.Background(), true); e != nil {
		t.Fatal(e)
	}
	p, _ = os.ReadFile(filepath.Join(parent, "a.txt"))
	if string(p) != "child" {
		t.Fatal("approved merge not applied")
	}
}
