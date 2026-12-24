package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
	"xbai/config"
)

func TestPersistentContainerArgsAndExecContract(t *testing.T) {
	r := &Runner{
		cfg: config.SandboxConfig{
			Backend:  "wsl-docker",
			Image:    "lansu-bench:latest",
			Network:  "bridge",
			MemoryMB: 1024,
		},
		executable:       "wsl.exe",
		mountedWorkspace: "/mnt/f/work",
		mountedWorker:    "/mnt/f/dist/xbai-worker-linux",
	}
	if !r.usesPersistentContainer() {
		t.Fatal("expected wsl-docker to enable persistent container reuse")
	}
	startArgs := r.persistentStartArgs("xbai-test123")
	for _, want := range []string{
		"--exec", "/usr/bin/docker", "run", "-d", "--rm", "--pull=never",
		"--name", "xbai-test123",
		"--label", "xbai.sandbox.owner=lansu",
		"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--pids-limit=512", "--tmpfs=/tmp:rw,nosuid,nodev,size=512m",
		"--user=65534:65534", "-e", "HOME=/tmp",
		"--entrypoint=/xbai-worker", "--memory=1024m", "lansu-bench:latest", "--keepalive",
	} {
		if !slices.Contains(startArgs, want) {
			t.Fatalf("persistentStartArgs missing %q: %v", want, startArgs)
		}
	}
	if slices.Contains(startArgs, "-i") {
		t.Fatalf("detached persistentStartArgs must not pass -i: %v", startArgs)
	}

	execArgs := r.execArgs("xbai-test123")
	joined := strings.Join(execArgs, " ")
	for _, want := range []string{
		"--exec /usr/bin/docker exec -i",
		"--workdir /workspace",
		"--user 65534:65534",
		"-e HOME=/tmp",
		"xbai-test123 /xbai-worker",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("execArgs missing %q: %q", want, joined)
		}
	}

	// Close on a runner that never started a container must be a safe no-op.
	r.Close()
	r.Close()
}

func TestIsDeadContainerErrorDetectsStoppedOrMissingContainer(t *testing.T) {
	for _, msg := range []string{
		"Error response from daemon: Container xbai-abc is not running",
		"Error response from daemon: No such container: xbai-abc",
		"cannot exec in a stopped state: unknown",
	} {
		if !isDeadContainerError(msg) {
			t.Fatalf("expected dead container detection for %q", msg)
		}
	}
	if isDeadContainerError("exit status 1: grep found no matches") {
		t.Fatal("normal command failure must not be treated as dead container")
	}
}

func TestProbeCacheKeyIncludesNetworkAndCallTimeoutCoversWorkspaceCommands(t *testing.T) {
	r1 := &Runner{cfg: config.SandboxConfig{Backend: "docker", Image: "img", Network: "none"}}
	r2 := &Runner{cfg: config.SandboxConfig{Backend: "docker", Image: "img", Network: "bridge"}}
	if r1.probeCacheKey() == r2.probeCacheKey() {
		t.Fatal("probeCacheKey must distinguish Network modes")
	}
	if got := sandboxCallTimeout(60, "workspace_run_command", `{"timeout":180000}`); got != 190*time.Second {
		t.Fatalf("expected 190s for workspace_run_command, got %v", got)
	}
	if got := sandboxCallTimeout(60, "workspace_verify", `{"timeout":120}`); got != 130*time.Second {
		t.Fatalf("expected 130s for workspace_verify, got %v", got)
	}
}

func TestRetireContainerDefersRemovalWhileSiblingExecsActive(t *testing.T) {
	r := &Runner{
		cfg:           config.SandboxConfig{Backend: "docker"},
		executable:    "nonexistent-docker-bin",
		containerName: "xbai-shared",
		activeByName:  map[string]int{"xbai-shared": 2},
	}
	r.retireContainer("xbai-shared")
	if r.containerName != "" {
		t.Fatalf("expected active containerName cleared immediately, got %q", r.containerName)
	}
	if !r.retiredNames["xbai-shared"] {
		t.Fatal("expected container to be marked retired while 2 sibling execs remain active")
	}
	r.releaseExec("xbai-shared")
	if !r.retiredNames["xbai-shared"] || r.activeByName["xbai-shared"] != 1 {
		t.Fatalf("expected container to remain retired with 1 active exec left: active=%v retired=%v", r.activeByName, r.retiredNames)
	}
	r.releaseExec("xbai-shared")
	if r.retiredNames["xbai-shared"] || len(r.activeByName) != 0 {
		t.Fatalf("expected retired container cleared once last exec exited: active=%v retired=%v", r.activeByName, r.retiredNames)
	}
}

func TestNetworkFromEnvironmentSocks5UpgradesToSocks5hAndLowercaseLookup(t *testing.T) {
	cfg, _, err := networkFromEnvironment([]string{"all_proxy=socks5://127.0.0.1:1080"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil || cfg.Scheme != "socks5h" {
		t.Fatalf("expected socks5 to upgrade to socks5h, got %+v", cfg)
	}
	cfg2, _, err := networkFromEnvironment([]string{"https_proxy=http://127.0.0.1:18788"})
	if err != nil || cfg2 == nil || cfg2.Scheme != "http" {
		t.Fatalf("expected lowercase https_proxy to resolve as http, got cfg=%+v err=%v", cfg2, err)
	}
}

func TestHostProxyWirePreservesToolErrorAndGracefullyRejectsStreamOverflow(t *testing.T) {
	var hostToWorker bytes.Buffer
	wire := newHostProxyWire(context.Background(), nil, &hostToWorker)
	defer wire.close()

	ready, _ := json.Marshal(proxyFrame{Type: "ready"})
	if _, err := wire.Write(append(ready, '\n')); err != nil {
		t.Fatalf("ready failed: %v", err)
	}
	// Simulate maxProxyConnections already open, then send one more open frame.
	wire.mu.Lock()
	for i := uint64(1); i <= maxProxyConnections; i++ {
		wire.conns[i] = &hostProxyStream{sendCh: make(chan []byte, 1)}
		wire.seen[i] = true
	}
	wire.mu.Unlock()

	overflow, _ := json.Marshal(proxyFrame{Type: "open", ID: maxProxyConnections + 1})
	if _, err := wire.Write(append(overflow, '\n')); err != nil {
		t.Fatalf("stream limit overflow must not abort wire: %v", err)
	}
	if !strings.Contains(hostToWorker.String(), "stream limit exceeded") {
		t.Fatalf("expected graceful per-stream opened error reply, got %q", hostToWorker.String())
	}

	resFrame, _ := json.Marshal(proxyFrame{Type: "result", Output: "ls: no match", ToolError: true})
	if _, err := wire.Write(append(resFrame, '\n')); err != nil {
		t.Fatalf("result frame failed: %v", err)
	}
	raw, err := wire.response()
	if err != nil {
		t.Fatalf("wire response failed: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal response failed: %v", err)
	}
	if !resp.ToolError || resp.Output != "ls: no match" || resp.Error != "" {
		t.Fatalf("ToolError not preserved cleanly: %+v", resp)
	}
}

func TestNamedIsolatedBridgeNetworkCPUsAndDNSArgs(t *testing.T) {
	for _, okName := range []string{"bridge", "lansu-sandbox-net", "sb_net.1"} {
		if !config.IsAllowedDockerSandboxNetwork(okName) {
			t.Fatalf("expected %q to be allowed docker sandbox network", okName)
		}
	}
	for _, badName := range []string{"", "host", "none", "container", "container:abc", "default", "-evil", "bad net"} {
		if config.IsAllowedDockerSandboxNetwork(badName) {
			t.Fatalf("expected %q to be rejected as docker sandbox network", badName)
		}
	}

	r := &Runner{
		cfg: config.SandboxConfig{
			Backend:  "docker",
			Image:    "lansu-sandbox:latest",
			Network:  "lansu-sandbox-net",
			MemoryMB: 1024,
		},
		executable:       "docker",
		mountedWorkspace: "/opt/lansu/data/tasks/11/i1",
		mountedWorker:    "/opt/lansu/xbai-worker-linux",
	}
	startArgs := r.persistentStartArgs("xbai-net1")
	joined := strings.Join(startArgs, " ")
	for _, want := range []string{
		"--network lansu-sandbox-net",
		"--cpus=2",
		"--dns 1.1.1.1",
		"--dns 8.8.8.8",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("persistentStartArgs missing %q: %q", want, joined)
		}
	}

	rNone := &Runner{
		cfg: config.SandboxConfig{
			Backend:  "docker",
			Image:    "lansu-sandbox:latest",
			Network:  "none",
			MemoryMB: 1024,
			CPUs:     1.5,
		},
		executable:       "docker",
		mountedWorkspace: "/opt/lansu/data/tasks/11/i1",
		mountedWorker:    "/opt/lansu/xbai-worker-linux",
	}
	noneJoined := strings.Join(rNone.persistentStartArgs("xbai-none1"), " ")
	if strings.Contains(noneJoined, "--dns") {
		t.Fatalf("network=none must not inject --dns: %q", noneJoined)
	}
	if !strings.Contains(noneJoined, "--cpus=1.5") {
		t.Fatalf("custom cpus=1.5 not applied: %q", noneJoined)
	}
}

func TestProgressLineWriterStreamsProgressAndPreservesResponse(t *testing.T) {
	out := &boundedWriter{limit: 1 << 20}
	var got []string
	pw := &progressLineWriter{
		out:        out,
		onProgress: func(msg string) { got = append(got, msg) },
	}
	// Feed split JSON progress lines and a final Response line.
	chunks := []string{
		`{"type":"progress","output":"step 1"}` + "\n" + `{"type":"prog`,
		`ress","output":"step 2"}` + "\n" + `{"output":"final body"}` + "\n",
	}
	for _, c := range chunks {
		if _, err := pw.Write([]byte(c)); err != nil {
			t.Fatalf("write failed: %v", err)
		}
	}
	pw.flush()
	if !slices.Equal(got, []string{"step 1", "step 2"}) {
		t.Fatalf("unexpected progress events: %v", got)
	}
	var resp Response
	if err := json.Unmarshal(out.b, &resp); err != nil {
		t.Fatalf("final response corrupted (%q): %v", string(out.b), err)
	}
	if resp.Output != "final body" {
		t.Fatalf("unexpected final response: %+v", resp)
	}
}

func TestHostProxyWireDispatchesProgressFrames(t *testing.T) {
	var hostToWorker bytes.Buffer
	wire := newHostProxyWire(context.Background(), nil, &hostToWorker)
	defer wire.close()

	var progress []string
	wire.setProgress(func(msg string) { progress = append(progress, msg) })

	for _, f := range []proxyFrame{
		{Type: "ready"},
		{Type: "progress", Output: "tick-1"},
		{Type: "progress", Output: "tick-2"},
		{Type: "result", Output: "done"},
	} {
		raw, _ := json.Marshal(f)
		if _, err := wire.Write(append(raw, '\n')); err != nil {
			t.Fatalf("write frame %s failed: %v", f.Type, err)
		}
	}
	if !slices.Equal(progress, []string{"tick-1", "tick-2"}) {
		t.Fatalf("expected live progress frames, got %v", progress)
	}
	raw, err := wire.response()
	if err != nil {
		t.Fatalf("response failed: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Output != "done" {
		t.Fatalf("unexpected response %q err=%v", string(raw), err)
	}
}

func TestHostToolSupportedAndTimeoutCoverBackgroundAndShellTools(t *testing.T) {
	for _, name := range []string{
		"Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
		"TaskOutput", "TaskStop", "TaskList", "Monitor",
		"shell_open", "shell_send", "shell_read", "shell_close", "shell_list",
	} {
		if !HostToolSupported(name) {
			t.Fatalf("expected HostToolSupported(%q) == true", name)
		}
		if !Supported("host_" + name) {
			t.Fatalf("expected Supported(%q) == true", "host_"+name)
		}
	}
	if HostToolSupported("unknown_tool") {
		t.Fatal("unknown_tool must not be supported")
	}
	if got := sandboxCallTimeout(60, "TaskOutput", `{"timeout":180000}`); got != 190*time.Second {
		t.Fatalf("expected 190s for TaskOutput, got %v", got)
	}
	if got := sandboxCallTimeout(60, "Monitor", `{"timeout":120}`); got != 130*time.Second {
		t.Fatalf("expected 130s for Monitor, got %v", got)
	}
}

func TestWorkstationProfileArgsCapabilitiesCallbackPoolAndValidation(t *testing.T) {
	if Enabled(config.SandboxConfig{Backend: "docker", Profile: "host"}) {
		t.Fatal("host profile must disable container sandbox")
	}
	if !Enabled(config.SandboxConfig{Backend: "docker", Profile: "workstation"}) {
		t.Fatal("workstation profile with docker backend must be enabled")
	}

	if err := config.ValidateAllowCIDRs([]string{"10.10.0.0/16", "192.168.50.0/24"}); err != nil {
		t.Fatalf("valid lab CIDRs rejected: %v", err)
	}
	for _, bad := range [][]string{{"127.0.0.0/8"}, {"169.254.169.254/32"}, {"0.0.0.0/0"}, {"not-a-cidr"}} {
		if err := config.ValidateAllowCIDRs(bad); err == nil {
			t.Fatalf("expected bad allow_cidrs %v to be rejected", bad)
		}
	}
	if lo, hi, err := config.ParseCallbackPortPool("40000-40009"); err != nil || lo != 40000 || hi != 40009 {
		t.Fatalf("unexpected callback port pool parse: lo=%d hi=%d err=%v", lo, hi, err)
	}
	if _, _, err := config.ParseCallbackPortPool("80-90"); err == nil {
		t.Fatal("privileged callback ports <1024 must be rejected")
	}

	r := &Runner{
		cfg: config.SandboxConfig{
			Backend:        "docker",
			Profile:        "workstation",
			Image:          "lansu-sandbox:latest",
			Network:        "lansu-sandbox-net",
			MemoryMB:       2048,
			CPUs:           4,
			TmpfsMB:        1024,
			PidsLimit:      1024,
			IdleTTLSeconds: 1800,
			AllowNetRaw:    true,
			CallbackPorts:  "41000-41001",
		},
		executable:       "nonexistent-docker-bin",
		mountedWorkspace: "/opt/lansu/data/tasks/11/i1",
		mountedWorker:    "/opt/lansu/xbai-worker-linux",
	}
	p1 := allocCallbackPort(r.cfg.CallbackPorts)
	p2 := allocCallbackPort(r.cfg.CallbackPorts)
	p3 := allocCallbackPort(r.cfg.CallbackPorts)
	if p1 != 41000 || p2 != 41001 || p3 != 0 {
		t.Fatalf("callback port pool allocation mismatch: p1=%d p2=%d p3=%d", p1, p2, p3)
	}
	releaseCallbackPort(p1)
	releaseCallbackPort(p2)

	args := r.persistentStartArgsWithPort("xbai-ws1", 41000)
	if slices.Contains(args, "--read-only") {
		t.Fatalf("workstation profile must NOT pass --read-only: %v", args)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--label xbai.sandbox.profile=workstation",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--cap-add=NET_RAW",
		"--user=1000:1000",
		"--pids-limit=1024",
		"--tmpfs=/tmp:rw,nosuid,nodev,size=1024m",
		"--cpus=4",
		"--memory=2048m",
		"-e HOME=/workspace/.home",
		"-e PIP_USER=1",
		"-e PYTHONUSERBASE=/workspace/.local",
		"-e LANSU_CALLBACK_PORT=41000",
		"-p 41000:41000",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("workstation persistentStartArgs missing %q: %q", want, joined)
		}
	}
	if r.idleTTL() != 1800*time.Second {
		t.Fatalf("expected 1800s idleTTL, got %v", r.idleTTL())
	}
}
