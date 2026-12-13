package sandbox_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"xbai/agentcore"
	"xbai/config"
	"xbai/sandbox"
	"xbai/scope"
	"xbai/tool"
)

func TestDockerWorkerIsolation(t *testing.T) {
	worker, image := os.Getenv("XBAI_SANDBOX_TEST_WORKER"), os.Getenv("XBAI_SANDBOX_TEST_IMAGE")
	if worker == "" || image == "" {
		t.Skip("set trusted Linux worker and a preloaded test image")
	}
	backend := "docker"
	if runtime.GOOS == "windows" {
		backend = "wsl-docker"
	}
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "input.txt"), []byte("fixture"), 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r, e := sandbox.New(ctx, config.SandboxConfig{Backend: backend, Worker: worker, Image: image, Network: "none", MemoryMB: 256, TimeoutSeconds: 15}, root)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	reg := tool.NewRegistry()
	agentcore.RegisterCLIWorkspaceTools(reg, root, agentcore.CLIProfileMinimal)
	r.WrapRegistry(reg)
	writer, _ := reg.Get("workspace_write_file")
	if _, e = tool.Invoke(ctx, writer, `{"path":"result.txt","content":"isolated"}`, scope.Scope{}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(root, "result.txt"))
	if e != nil || string(b) != "isolated" {
		t.Fatal("container file write failed")
	}
	command, _ := reg.Get("workspace_run_command")
	out, e := tool.Invoke(ctx, command, `{"argv":["/xbai-worker","--probe-json"]}`, scope.Scope{})
	if e != nil {
		t.Fatal(e)
	}
	var commandResult struct{ Stdout string }
	if e = json.Unmarshal([]byte(out), &commandResult); e != nil {
		t.Fatal(e)
	}
	var probe struct {
		UID        int
		Interfaces []string
		NoNew      bool     `json:"no_new_privileges"`
		Memory     string   `json:"memory_max"`
		Keys       []string `json:"environment_keys"`
	}
	if e = json.Unmarshal([]byte(commandResult.Stdout), &probe); e != nil {
		t.Fatal(e)
	}
	if probe.UID != 65534 || !probe.NoNew {
		t.Fatalf("container privileges were not dropped: %+v", probe)
	}
	for _, name := range probe.Interfaces {
		if name != "lo" {
			t.Fatalf("unexpected network interface: %s", name)
		}
	}
	for _, name := range probe.Keys {
		if name == "XBAI_SANDBOX_SECRET" {
			t.Fatal("host secret leaked")
		}
	}
	if probe.Memory != "268435456" {
		t.Fatalf("hard memory limit not enforced: %s", probe.Memory)
	}
	// Verify persistent container reuse across separate tool invocations:
	// /tmp state and container hostname must persist between calls.
	if _, e = tool.Invoke(ctx, command, `{"argv":["sh","-c","hostname > /tmp/persist-host && printf reused > /tmp/persist-check"]}`, scope.Scope{}); e != nil {
		t.Fatalf("persistent write call failed: %v", e)
	}
	out2, e := tool.Invoke(ctx, command, `{"argv":["sh","-c","test \"$(hostname)\" = \"$(cat /tmp/persist-host)\" && cat /tmp/persist-check"]}`, scope.Scope{})
	if e != nil {
		t.Fatalf("persistent read call failed: %v", e)
	}
	var persistRes struct {
		Stdout   string `json:"stdout"`
		ExitCode int    `json:"exit_code"`
	}
	if e = json.Unmarshal([]byte(out2), &persistRes); e != nil || persistRes.ExitCode != 0 || persistRes.Stdout != "reused" {
		t.Fatalf("persistent container was not reused across tool calls: out=%s err=%v", out2, e)
	}
}
