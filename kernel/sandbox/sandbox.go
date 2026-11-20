// Package sandbox isolates stateless workspace tools in Linux namespaces or a
// Docker container. Unknown extensions never fall back to host execution.
package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
	"xbai/config"
	"xbai/internal/filesystem"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type Request struct {
	Tool      string         `json:"tool"`
	Arguments string         `json:"arguments"`
	Scope     scope.Scope    `json:"scope"`
	ReadOnly  bool           `json:"readonly"`
	MemoryMB  int            `json:"memory_mb"`
	Network   *NetworkConfig `json:"network,omitempty"`
}
type Response struct {
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}
type Runner struct {
	cfg                                                            config.SandboxConfig
	workspace, worker, mountedWorkspace, mountedWorker, executable string
	digest                                                         [32]byte
	proxyMu                                                        sync.Mutex
	proxyVerified                                                  bool
}

func Enabled(c config.SandboxConfig) bool { return c.Backend != "" && c.Backend != "disabled" }
func New(ctx context.Context, c config.SandboxConfig, workspace string) (*Runner, error) {
	if c.Network == "" {
		c.Network = "none"
	}
	if c.Network != "none" && !((c.Backend == "docker" || c.Backend == "wsl-docker") && c.Network == "bridge") && !(c.Backend == "chroot" && c.Network == "container") {
		return nil, fmt.Errorf("sandbox supports isolated network none; Docker can explicitly use bridge")
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = 60
	}
	if c.TimeoutSeconds > 600 || c.MemoryMB < 0 {
		return nil, fmt.Errorf("invalid sandbox limits")
	}
	root, e := filesystem.Canonical(workspace)
	if e != nil {
		return nil, e
	}
	worker, e := filesystem.Canonical(c.Worker)
	if e != nil {
		return nil, fmt.Errorf("sandbox worker unavailable: %w", e)
	}
	if strings.ContainsAny(root+worker, ",\r\n\x00") {
		return nil, fmt.Errorf("invalid sandbox mount path")
	}
	rel, e := filepath.Rel(root, worker)
	if e == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("sandbox worker must be outside writable workspace")
	}
	st, e := os.Stat(worker)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
		return nil, fmt.Errorf("invalid sandbox worker")
	}
	b, e := os.ReadFile(worker)
	if e != nil {
		return nil, e
	}
	r := &Runner{cfg: c, workspace: root, worker: worker, mountedWorkspace: root, mountedWorker: worker, digest: sha256.Sum256(b)}
	switch c.Backend {
	case "chroot":
		if runtime.GOOS != "linux" || c.Network != "container" {
			return nil, fmt.Errorf("chroot backend requires Linux and explicit container networking")
		}
		r.executable, e = exec.LookPath("lansu-isolate")
	case "bwrap":
		if runtime.GOOS != "linux" {
			return nil, fmt.Errorf("bwrap backend requires Linux")
		}
		r.executable, e = exec.LookPath("bwrap")
	case "wsl-bwrap", "wsl-docker":
		if runtime.GOOS != "windows" {
			return nil, fmt.Errorf("wsl-bwrap requires Windows with WSL")
		}
		r.executable, e = exec.LookPath("wsl.exe")
		if e == nil {
			r.mountedWorkspace, e = r.wslPath(ctx, root)
		}
		if e == nil {
			r.mountedWorker, e = r.wslPath(ctx, worker)
		}
		if c.Backend == "wsl-docker" && (c.Image == "" || strings.HasPrefix(c.Image, "-") || strings.ContainsAny(c.Image, " \t\r\n")) {
			return nil, fmt.Errorf("sandbox Docker image is required")
		}
	case "docker":
		r.executable, e = exec.LookPath("docker")
		if c.Image == "" || strings.HasPrefix(c.Image, "-") || strings.ContainsAny(c.Image, " \t\r\n") {
			return nil, fmt.Errorf("sandbox Docker image is required (pre-pulled Linux image)")
		}
	default:
		return nil, fmt.Errorf("unsupported sandbox backend %q", c.Backend)
	}
	if e != nil {
		return nil, fmt.Errorf("sandbox dependency unavailable: %w", e)
	}
	probeTimeout := 20 * time.Second
	if c.Backend == "chroot" {
		// Overlay files are copied up on the first hard link in a fresh
		// container. Validate the real runtime while allowing that cold start.
		probeTimeout = 120 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	output, e := r.execute(probeCtx, nil, true)
	if e != nil || strings.TrimSpace(string(output)) != "xbai-worker-v1" {
		return nil, fmt.Errorf("sandbox isolation probe failed: %w", e)
	}
	return r, nil
}
func (r *Runner) wslPath(ctx context.Context, path string) (string, error) {
	b, e := exec.CommandContext(ctx, r.executable, "--exec", "wslpath", "-a", "-u", path).Output()
	if e != nil {
		return "", fmt.Errorf("cannot map sandbox path into WSL")
	}
	p := strings.TrimSpace(string(b))
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\r\n,") {
		return "", fmt.Errorf("invalid WSL mount path")
	}
	return p, nil
}

func (r *Runner) args(probe bool, name string) []string {
	var args []string
	if r.cfg.Backend == "chroot" {
		args = []string{"--worker", r.worker, "--workspace", r.workspace}
	} else if r.cfg.Backend == "docker" || r.cfg.Backend == "wsl-docker" {
		args = []string{"run", "--rm", "--pull=never", "--name", name, "--label", "xbai.sandbox=" + name, "--network", r.cfg.Network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--user=65534:65534", "--tmpfs=/tmp:rw,nosuid,nodev,size=64m", "--workdir=/workspace", "--mount", "type=bind,source=" + r.mountedWorkspace + ",target=/workspace", "--mount", "type=bind,source=" + r.mountedWorker + ",target=/xbai-worker,readonly", "--entrypoint=/xbai-worker", "-i"}
		if r.cfg.MemoryMB > 0 {
			args = append(args, fmt.Sprintf("--memory=%dm", r.cfg.MemoryMB), fmt.Sprintf("--memory-swap=%dm", r.cfg.MemoryMB))
		}
		args = append(args, r.cfg.Image)
		if r.cfg.Backend == "wsl-docker" {
			args = append([]string{"--exec", "/usr/bin/docker"}, args...)
		}
	} else {
		args = []string{"--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp", "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin", "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", r.mountedWorkspace, "/workspace", "--ro-bind", r.mountedWorker, "/xbai-worker", "--chdir", "/workspace", "--", "/xbai-worker"}
		if r.cfg.Backend == "wsl-bwrap" {
			args = append([]string{"--exec", "/usr/bin/env", "-i", "/usr/bin/bwrap"}, args...)
		}
	}
	if probe {
		args = append(args, "--probe")
	}
	return args
}

type boundedWriter struct {
	mu       sync.Mutex
	b        []byte
	limit    int
	overflow bool
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	left := w.limit - len(w.b)
	if len(p) > left {
		w.overflow = true
		p = p[:left]
	}
	w.b = append(w.b, p...)
	return n, nil
}

func (r *Runner) execute(ctx context.Context, input []byte, probe bool) ([]byte, error) {
	return r.executeProxy(ctx, input, probe, nil)
}

func (r *Runner) executeProxy(ctx context.Context, input []byte, probe bool, route *proxyRoute) ([]byte, error) {
	b, e := os.ReadFile(r.worker)
	if e != nil || sha256.Sum256(b) != r.digest {
		return nil, fmt.Errorf("sandbox worker changed since isolation probe")
	}
	var nonce [12]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	name := "xbai-" + hex.EncodeToString(nonce[:])
	args := r.args(probe, name)
	if probe && route != nil {
		args = append(r.args(false, name), "--probe-proxy")
	}
	cmd := exec.Command(r.executable, args...)
	// Secrets in the parent environment are never passed into the worker.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"), "WINDIR=" + os.Getenv("WINDIR"), "USERPROFILE=" + os.Getenv("USERPROFILE"), "HOME=" + os.Getenv("HOME")}
	out := &boundedWriter{limit: 8 << 20}
	errOut := &boundedWriter{limit: 16 << 10}
	cmd.Stdout = out
	cmd.Stderr = errOut
	pipe, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	var wire *hostProxyWire
	if route != nil && !probe {
		wire = newHostProxyWire(ctx, route, pipe)
		cmd.Stdout = wire
		defer wire.close()
	}
	if e = cmd.Start(); e != nil {
		pipe.Close()
		return nil, e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if probe {
		pipe.Close()
	} else {
		_, e = pipe.Write(append(input, '\n'))
		if e != nil {
			pipe.Close()
		}
	}
	select {
	case e = <-done:
	case <-ctx.Done():
		if wire != nil {
			wire.close()
		}
		pipe.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if r.cfg.Backend == "docker" || r.cfg.Backend == "wsl-docker" {
			r.removeContainer(name)
		}
		return nil, ctx.Err()
	}
	pipe.Close()
	if e != nil {
		return nil, fmt.Errorf("sandbox worker failed: %w (%s)", e, permission.RedactText(string(errOut.b)))
	}
	if out.overflow {
		return nil, fmt.Errorf("sandbox worker output exceeds limit")
	}
	if wire != nil {
		return wire.response()
	}
	return out.b, nil
}

func (r *Runner) prepareNetwork(ctx context.Context, request *Request) (*proxyRoute, error) {
	cfg, route, err := networkFromEnvironment(tool.ExecutionFromContext(ctx).Env)
	if err != nil || cfg == nil {
		return route, err
	}
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	if !r.proxyVerified {
		probeCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		output, err := r.executeProxy(probeCtx, nil, true, route)
		if err != nil || strings.TrimSpace(string(output)) != "xbai-worker-proxy-v1" {
			return nil, fmt.Errorf("isolated recording requires the updated proxy-capable worker")
		}
		r.proxyVerified = true
	}
	request.Network = cfg
	return route, nil
}
func (r *Runner) removeContainer(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, r.executable, r.dockerArgs("inspect", "--format", `{{index .Config.Labels "xbai.sandbox"}}`, name)...).Output()
	if e == nil && strings.TrimSpace(string(b)) == name {
		_ = exec.CommandContext(ctx, r.executable, r.dockerArgs("rm", "-f", name)...).Run()
	}
}

var supported = map[string]bool{
	"workspace_list_files": true, "workspace_project_inspect": true, "workspace_read_file": true, "workspace_search_text": true, "workspace_write_file": true, "workspace_apply_patch": true, "workspace_patch_diagnose": true, "workspace_run_command": true, "workspace_verify": true,
	"git_status": true, "git_status_json": true, "git_diff_summary": true, "git_review": true, "git_log": true, "git_show": true, "git_blame": true, "git_conflicts": true, "workspace_security_scan": true,
}

func Supported(name string) bool {
	return supported[name] || (strings.HasPrefix(name, "host_") && HostToolSupported(strings.TrimPrefix(name, "host_")))
}
func IsNativeWorkspaceTool(t tool.Tool) bool {
	if v, ok := t.(*isolatedTool); ok {
		return packageName(v.inner) == "xbai/agentcore"
	}
	return false
}
func packageName(t tool.Tool) string {
	typ := reflect.TypeOf(t)
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	return typ.PkgPath()
}
func controller(t tool.Tool) bool {
	switch packageName(t) {
	case "xbai/subagent", "xbai/skill", "xbai/memory", "xbai/plan", "xbai/report", "xbai/contextview":
		return true
	}
	switch t.(type) {
	case *tool.AskUserTool, *tool.OutputReadTool, *tool.PlanModeTool:
		return true
	}
	return false
}
func (r *Runner) WrapRegistry(reg *tool.Registry) []string {
	var removed []string
	for _, name := range reg.Names() {
		t, _ := reg.Get(name)
		if isolated, ok := t.(*isolatedTool); ok {
			t = isolated.inner
		}
		if controller(t) {
			continue
		}
		if packageName(t) == "xbai/agentcore" && Supported(name) {
			reg.Register(&isolatedTool{inner: t, runner: r})
			continue
		}
		reg.Unregister(name)
		removed = append(removed, name)
	}
	return removed
}

type isolatedTool struct {
	inner  tool.Tool
	runner *Runner
}

func (t *isolatedTool) Spec() llm.ToolSpec { return t.inner.Spec() }
func (t *isolatedTool) Active() bool       { return t.inner.Active() }
func (t *isolatedTool) EffectsFor(args string) permission.Effects {
	return tool.ToolEffects(t.inner, args)
}
func (t *isolatedTool) RiskFor(args string) permission.Risk {
	return tool.ToolRisk(t.inner, args, tool.ToolEffects(t.inner, args))
}
func (t *isolatedTool) Check(ctx context.Context, args string, sc scope.Scope) error {
	if c, ok := t.inner.(interface {
		Check(context.Context, string, scope.Scope) error
	}); ok {
		return c.Check(ctx, args, sc)
	}
	return nil
}
func (t *isolatedTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	readonly := false
	if v, ok := t.inner.(interface{ SandboxReadOnly() bool }); ok {
		readonly = v.SandboxReadOnly()
	}
	req := Request{Tool: t.Spec().Name, Arguments: args, Scope: sc, ReadOnly: readonly, MemoryMB: t.runner.cfg.MemoryMB}
	route, e := t.runner.prepareNetwork(ctx, &req)
	if e != nil {
		return "", e
	}
	b, e := json.Marshal(req)
	if e != nil {
		return "", e
	}
	if len(b) > 2<<20 {
		return "", fmt.Errorf("sandbox request too large")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(t.runner.cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	raw, e := t.runner.executeProxy(ctx, b, false, route)
	if e != nil {
		return "", e
	}
	var response Response
	if e = json.Unmarshal(raw, &response); e != nil {
		return "", fmt.Errorf("invalid sandbox worker response")
	}
	if response.Error != "" {
		return response.Output, fmt.Errorf("sandbox: %s", response.Error)
	}
	return response.Output, nil
}

func (t *isolatedTool) SandboxReadOnly() bool {
	if v, ok := t.inner.(interface{ SandboxReadOnly() bool }); ok {
		return v.SandboxReadOnly()
	}
	return false
}

func (r *Runner) dockerArgs(args ...string) []string {
	if r.cfg.Backend == "wsl-docker" {
		return append([]string{"--exec", "/usr/bin/docker"}, args...)
	}
	return args
}

func (t *isolatedTool) WorkspaceBoundary() string { return t.runner.workspace }

// HostToolSupported lists the stateless LANSU local tools implemented inside the
// worker. Application database, MCP and controller tools stay in the host.
func HostToolSupported(name string) bool {
	switch name {
	case "Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep":
		return true
	}
	return false
}
func (r *Runner) CallHost(ctx context.Context, name, args string, readonly bool) (string, error) {
	if !HostToolSupported(name) {
		return "", fmt.Errorf("unsupported isolated host tool")
	}
	req := Request{Tool: "host_" + name, Arguments: args, ReadOnly: readonly, MemoryMB: r.cfg.MemoryMB}
	route, err := r.prepareNetwork(ctx, &req)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	if len(data) > 2<<20 {
		return "", fmt.Errorf("sandbox request too large")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(r.cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	raw, err := r.executeProxy(ctx, data, false, route)
	if err != nil {
		return "", err
	}
	var result Response
	if err = json.Unmarshal(raw, &result); err != nil {
		return "", fmt.Errorf("invalid sandbox response")
	}
	if result.Error != "" {
		return result.Output, fmt.Errorf("sandbox: %s", result.Error)
	}
	return result.Output, nil
}
