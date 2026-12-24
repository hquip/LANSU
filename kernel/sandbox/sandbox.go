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
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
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
	Output    string `json:"output"`
	Error     string `json:"error,omitempty"`
	ToolError bool   `json:"tool_error,omitempty"`
}
type Runner struct {
	cfg                                                            config.SandboxConfig
	workspace, worker, mountedWorkspace, mountedWorker, executable string
	digest                                                         [32]byte
	workerSize                                                     int64
	workerModUnixNano                                              int64
	proxyMu                                                        sync.Mutex
	proxyVerified                                                  bool

	startMu       sync.Mutex
	containerMu   sync.Mutex
	containerName string
	activeByName  map[string]int
	retiredNames  map[string]bool
	callbackPorts map[string]int
	closed        bool
	idleTimer     *time.Timer
}

const persistentContainerIdleTTL = 5 * time.Minute
const workstationContainerIdleTTL = 30 * time.Minute

var (
	callbackPortMu    sync.Mutex
	callbackPortInUse = map[int]bool{}
)

func allocCallbackPort(spec string) int {
	lo, hi, err := config.ParseCallbackPortPool(spec)
	if err != nil || lo == 0 {
		return 0
	}
	callbackPortMu.Lock()
	defer callbackPortMu.Unlock()
	for p := lo; p <= hi; p++ {
		if !callbackPortInUse[p] {
			callbackPortInUse[p] = true
			return p
		}
	}
	return 0
}

func releaseCallbackPort(port int) {
	if port <= 0 {
		return
	}
	callbackPortMu.Lock()
	delete(callbackPortInUse, port)
	callbackPortMu.Unlock()
}

type workerDigestCacheEntry struct {
	size        int64
	modUnixNano int64
	digest      [32]byte
}

var (
	sandboxCacheMu     sync.Mutex
	workerDigestCache  = map[string]workerDigestCacheEntry{}
	wslPathCache       = map[string]string{}
	verifiedProbeCache = map[string]bool{}
	verifiedProxyCache = map[string]bool{}
)

func cachedWorkerDigest(worker string) ([32]byte, int64, int64, error) {
	st, err := os.Stat(worker)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
		return [32]byte{}, 0, 0, fmt.Errorf("invalid sandbox worker")
	}
	size, mod := st.Size(), st.ModTime().UnixNano()
	sandboxCacheMu.Lock()
	if entry, ok := workerDigestCache[worker]; ok && entry.size == size && entry.modUnixNano == mod {
		sandboxCacheMu.Unlock()
		return entry.digest, size, mod, nil
	}
	sandboxCacheMu.Unlock()
	b, err := os.ReadFile(worker)
	if err != nil {
		return [32]byte{}, 0, 0, err
	}
	sum := sha256.Sum256(b)
	sandboxCacheMu.Lock()
	workerDigestCache[worker] = workerDigestCacheEntry{size: size, modUnixNano: mod, digest: sum}
	sandboxCacheMu.Unlock()
	return sum, size, mod, nil
}

func (r *Runner) isWorkstation() bool {
	return config.NormalizedSandboxProfile(r.cfg.Profile) == "workstation"
}

func (r *Runner) containerUID() int {
	if r.isWorkstation() {
		return 1000
	}
	return 65534
}

func (r *Runner) containerGID() int {
	if r.isWorkstation() {
		return 1000
	}
	return 65534
}

func (r *Runner) containerUserSpec() string {
	return fmt.Sprintf("%d:%d", r.containerUID(), r.containerGID())
}

func (r *Runner) pidsLimit() int {
	if r.cfg.PidsLimit > 0 {
		return r.cfg.PidsLimit
	}
	if r.isWorkstation() {
		return 1024
	}
	return 512
}

func (r *Runner) tmpfsMB(persistent bool) int {
	if r.cfg.TmpfsMB > 0 {
		return r.cfg.TmpfsMB
	}
	if r.isWorkstation() {
		if persistent {
			return 1024
		}
		return 512
	}
	if persistent {
		return 512
	}
	return 256
}

func (r *Runner) idleTTL() time.Duration {
	if r.cfg.IdleTTLSeconds > 0 {
		return time.Duration(r.cfg.IdleTTLSeconds) * time.Second
	}
	if r.isWorkstation() {
		return workstationContainerIdleTTL
	}
	return persistentContainerIdleTTL
}

func (r *Runner) dockerSecurityArgs() []string {
	var out []string
	if !r.isWorkstation() {
		out = append(out, "--read-only")
	}
	out = append(out, "--cap-drop=ALL", "--security-opt=no-new-privileges")
	if r.cfg.AllowNetRaw {
		out = append(out, "--cap-add=NET_RAW")
	}
	return out
}

func (r *Runner) containerEnvArgs(cbPort int) []string {
	var env []string
	if r.isWorkstation() {
		env = append(env,
			"-e", "HOME=/workspace/.home",
			"-e", "XDG_CACHE_HOME=/workspace/.cache",
			"-e", "PIP_USER=1",
			"-e", "PIP_BREAK_SYSTEM_PACKAGES=1",
			"-e", "PYTHONUSERBASE=/workspace/.local",
			"-e", "NPM_CONFIG_PREFIX=/workspace/.local",
			"-e", "GOPATH=/workspace/.go",
			"-e", "PATH=/workspace/.local/bin:/workspace/.go/bin:/usr/local/bin:/usr/local/go/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin",
		)
	} else {
		env = append(env, "-e", "HOME=/tmp")
	}
	if cbPort > 0 {
		env = append(env, "-e", fmt.Sprintf("LANSU_CALLBACK_PORT=%d", cbPort))
	}
	return env
}

func (r *Runner) probeCacheKey() string {
	return fmt.Sprintf("%s|%s|%s|%s|%t|%d|%d|%s|%x", r.cfg.Backend, config.NormalizedSandboxProfile(r.cfg.Profile), r.cfg.Image, r.cfg.Network, r.cfg.AllowNetRaw, r.tmpfsMB(true), r.pidsLimit(), r.mountedWorker, r.digest)
}

func (r *Runner) verifyWorkerUnchanged() error {
	st, err := os.Stat(r.worker)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
		return fmt.Errorf("sandbox worker changed since isolation probe")
	}
	if st.Size() == r.workerSize && st.ModTime().UnixNano() == r.workerModUnixNano {
		return nil
	}
	b, err := os.ReadFile(r.worker)
	if err != nil || sha256.Sum256(b) != r.digest {
		return fmt.Errorf("sandbox worker changed since isolation probe")
	}
	return nil
}

func toolNeedsNetworkProxy(name string) bool {
	switch name {
	case "Bash", "host_Bash", "workspace_run_command", "workspace_verify", "workspace_security_scan":
		return true
	}
	return false
}

func sandboxCallTimeout(baseSeconds int, toolName, args string) time.Duration {
	timeout := time.Duration(baseSeconds) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	if toolName == "Bash" || toolName == "host_Bash" || toolName == "workspace_run_command" || toolName == "workspace_verify" || toolName == "TaskOutput" || toolName == "host_TaskOutput" || toolName == "Monitor" || toolName == "host_Monitor" {
		var payload map[string]any
		if json.Unmarshal([]byte(args), &payload) == nil {
			if raw, ok := payload["timeout"]; ok {
				var ms int64
				switch v := raw.(type) {
				case float64:
					ms = int64(v)
				case int64:
					ms = v
				case int:
					ms = int64(v)
				}
				if ms > 0 {
					if ms <= 600 {
						ms *= 1000
					}
					if ms > 600000 {
						ms = 600000
					}
					requested := time.Duration(ms)*time.Millisecond + 10*time.Second
					if requested > timeout {
						timeout = requested
					}
				}
			}
		}
	}
	if timeout > 620*time.Second {
		timeout = 620 * time.Second
	}
	return timeout
}

func Enabled(c config.SandboxConfig) bool {
	if config.NormalizedSandboxProfile(c.Profile) == "host" {
		return false
	}
	return c.Backend != "" && c.Backend != "disabled"
}
func New(ctx context.Context, c config.SandboxConfig, workspace string) (*Runner, error) {
	if c.Network == "" {
		c.Network = "none"
	}
	if c.Network != "none" && !((c.Backend == "docker" || c.Backend == "wsl-docker") && config.IsAllowedDockerSandboxNetwork(c.Network)) && !(c.Backend == "chroot" && c.Network == "container") {
		return nil, fmt.Errorf("sandbox supports isolated network none; Docker can explicitly use bridge or a dedicated isolated bridge network")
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
	sum, wSize, wMod, e := cachedWorkerDigest(worker)
	if e != nil {
		return nil, e
	}
	r := &Runner{cfg: c, workspace: root, worker: worker, mountedWorkspace: root, mountedWorker: worker, digest: sum, workerSize: wSize, workerModUnixNano: wMod}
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
		if e == nil {
			if r.isWorkstation() {
				prepareWorkstationWorkspaceDirs(root)
			}
			ensureDockerWorkspaceOwnership(root, r.containerUID(), r.containerGID())
		}
	default:
		return nil, fmt.Errorf("unsupported sandbox backend %q", c.Backend)
	}
	if e != nil {
		return nil, fmt.Errorf("sandbox dependency unavailable: %w", e)
	}
	probeKey := r.probeCacheKey()
	sandboxCacheMu.Lock()
	probeAlreadyOK := verifiedProbeCache[probeKey]
	if verifiedProxyCache[probeKey] {
		r.proxyVerified = true
	}
	sandboxCacheMu.Unlock()
	if !probeAlreadyOK {
		probeTimeout := 60 * time.Second
		if cfgDur := time.Duration(c.TimeoutSeconds) * time.Second; cfgDur > probeTimeout {
			probeTimeout = cfgDur
		}
		if probeTimeout > 120*time.Second {
			probeTimeout = 120 * time.Second
		}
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
		sandboxCacheMu.Lock()
		verifiedProbeCache[probeKey] = true
		sandboxCacheMu.Unlock()
	}
	if r.usesPersistentContainer() {
		runtime.SetFinalizer(r, func(rr *Runner) { rr.Close() })
	}
	return r, nil
}

// ensureDockerWorkspaceOwnership makes the isolated workspace directory and its
// pre-staged files accessible to the unprivileged container user (65534:65534
// in strict mode, 1000:1000 in workstation mode) when the host service runs as
// root on Linux. Host root retains full access while avoiding 0777 permissions.
func ensureDockerWorkspaceOwnership(root string, uid, gid int) {
	ensureDockerDirOwnership(root, 65536, uid, gid)
}

func prepareWorkstationWorkspaceDirs(root string) {
	clean := filepath.Clean(root)
	if clean == "/" || clean == "." || len(clean) < 4 {
		return
	}
	for _, rel := range []string{".home", ".cache", filepath.Join(".local", "bin"), ".go"} {
		_ = os.MkdirAll(filepath.Join(clean, rel), 0o755)
	}
}

func ensureDockerDirOwnership(root string, maxEntries, uid, gid int) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	clean := filepath.Clean(root)
	if clean == "/" || clean == "." || len(clean) < 4 {
		return
	}
	visited := 0
	_ = filepath.WalkDir(clean, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		visited++
		if visited > maxEntries {
			return fs.SkipAll
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		_ = os.Lchown(path, uid, gid)
		return nil
	})
}

// ensureDockerWorkspaceRuntimeDirs fixes ownership only on small host-staged
// exchange directories (uploads/ and shared/) before each call instead of
// recursively lchowning the entire workspace tree on every tool invocation.
func ensureDockerWorkspaceRuntimeDirs(root string, uid, gid int) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	clean := filepath.Clean(root)
	if clean == "/" || clean == "." || len(clean) < 4 {
		return
	}
	_ = os.Lchown(clean, uid, gid)
	for _, sub := range []string{"uploads", "shared", ".home", ".cache", ".local", ".go"} {
		dir := filepath.Join(clean, sub)
		if info, err := os.Lstat(dir); err == nil && info.IsDir() {
			ensureDockerDirOwnership(dir, 512, uid, gid)
		}
	}
}
func (r *Runner) wslPath(ctx context.Context, path string) (string, error) {
	sandboxCacheMu.Lock()
	if cached, ok := wslPathCache[path]; ok {
		sandboxCacheMu.Unlock()
		return cached, nil
	}
	sandboxCacheMu.Unlock()
	b, e := exec.CommandContext(ctx, r.executable, "--exec", "wslpath", "-a", "-u", path).Output()
	if e != nil {
		return "", fmt.Errorf("cannot map sandbox path into WSL")
	}
	p := strings.TrimSpace(string(b))
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\r\n,") {
		return "", fmt.Errorf("invalid WSL mount path")
	}
	sandboxCacheMu.Lock()
	if len(wslPathCache) < 1024 {
		wslPathCache[path] = p
	}
	sandboxCacheMu.Unlock()
	return p, nil
}

func (r *Runner) dockerResourceAndNetArgs() []string {
	var extra []string
	cpus := r.cfg.CPUs
	if cpus <= 0 {
		if r.isWorkstation() {
			cpus = 4
		} else {
			cpus = 2
		}
	}
	if cpus > 32 {
		cpus = 32
	}
	extra = append(extra, fmt.Sprintf("--cpus=%g", cpus))
	memMB := r.cfg.MemoryMB
	if memMB <= 0 && r.isWorkstation() {
		memMB = 2048
	}
	if memMB > 0 {
		extra = append(extra, fmt.Sprintf("--memory=%dm", memMB), fmt.Sprintf("--memory-swap=%dm", memMB))
	}
	if r.cfg.Network != "" && r.cfg.Network != "none" {
		dnsList := r.cfg.DNS
		if len(dnsList) == 0 {
			dnsList = []string{"1.1.1.1", "8.8.8.8"}
		}
		for _, ip := range dnsList {
			ip = strings.TrimSpace(ip)
			if parsed := net.ParseIP(ip); parsed != nil {
				extra = append(extra, "--dns", parsed.String())
			}
		}
	}
	return extra
}

func (r *Runner) args(probe bool, name string) []string {
	var args []string
	if r.cfg.Backend == "chroot" {
		args = []string{"--worker", r.worker, "--workspace", r.workspace}
	} else if r.cfg.Backend == "docker" || r.cfg.Backend == "wsl-docker" {
		args = []string{"run", "--rm", "--pull=never", "--name", name, "--label", "xbai.sandbox=" + name, "--label", "xbai.sandbox.owner=lansu", "--network", r.cfg.Network}
		args = append(args, r.dockerSecurityArgs()...)
		args = append(args, fmt.Sprintf("--pids-limit=%d", r.pidsLimit()), "--user="+r.containerUserSpec())
		args = append(args, r.containerEnvArgs(0)...)
		args = append(args, fmt.Sprintf("--tmpfs=/tmp:rw,nosuid,nodev,size=%dm", r.tmpfsMB(false)), "--workdir=/workspace", "--mount", "type=bind,source="+r.mountedWorkspace+",target=/workspace", "--mount", "type=bind,source="+r.mountedWorker+",target=/xbai-worker,readonly", "--entrypoint=/xbai-worker", "-i")
		args = append(args, r.dockerResourceAndNetArgs()...)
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

func (r *Runner) usesPersistentContainer() bool {
	return r.cfg.Backend == "docker" || r.cfg.Backend == "wsl-docker"
}

func (r *Runner) persistentStartArgs(name string) []string {
	return r.persistentStartArgsWithPort(name, 0)
}

func (r *Runner) persistentStartArgsWithPort(name string, cbPort int) []string {
	args := []string{
		"run", "-d", "--rm", "--pull=never",
		"--name", name,
		"--label", "xbai.sandbox=" + name,
		"--label", "xbai.sandbox.owner=lansu",
		"--label", "xbai.sandbox.mode=persistent",
		"--label", "xbai.sandbox.profile=" + config.NormalizedSandboxProfile(r.cfg.Profile),
		"--network", r.cfg.Network,
	}
	args = append(args, r.dockerSecurityArgs()...)
	args = append(args,
		fmt.Sprintf("--pids-limit=%d", r.pidsLimit()),
		"--user="+r.containerUserSpec(),
	)
	args = append(args, r.containerEnvArgs(cbPort)...)
	if cbPort > 0 && r.cfg.Network != "" && r.cfg.Network != "none" {
		args = append(args, "-p", fmt.Sprintf("%d:%d", cbPort, cbPort))
	}
	args = append(args,
		fmt.Sprintf("--tmpfs=/tmp:rw,nosuid,nodev,size=%dm", r.tmpfsMB(true)),
		"--workdir=/workspace",
		"--mount", "type=bind,source="+r.mountedWorkspace+",target=/workspace",
		"--mount", "type=bind,source="+r.mountedWorker+",target=/xbai-worker,readonly",
		"--entrypoint=/xbai-worker",
	)
	args = append(args, r.dockerResourceAndNetArgs()...)
	args = append(args, r.cfg.Image, "--keepalive")
	if r.cfg.Backend == "wsl-docker" {
		args = append([]string{"--exec", "/usr/bin/docker"}, args...)
	}
	return args
}

func (r *Runner) execArgs(name string) []string {
	r.containerMu.Lock()
	cbPort := 0
	if r.callbackPorts != nil {
		cbPort = r.callbackPorts[name]
	}
	r.containerMu.Unlock()
	args := []string{"exec", "-i", "--workdir", "/workspace", "--user", r.containerUserSpec()}
	args = append(args, r.containerEnvArgs(cbPort)...)
	args = append(args, name, "/xbai-worker")
	if r.cfg.Backend == "wsl-docker" {
		args = append([]string{"--exec", "/usr/bin/docker"}, args...)
	}
	return args
}

func isDeadContainerError(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "is not running") ||
		strings.Contains(low, "no such container") ||
		strings.Contains(low, "cannot exec") ||
		strings.Contains(low, "container is paused") ||
		strings.Contains(low, "container is restarting")
}

func (r *Runner) isClosed() bool {
	r.containerMu.Lock()
	defer r.containerMu.Unlock()
	return r.closed
}

func (r *Runner) ensureContainer(ctx context.Context) (string, error) {
	// Fast path: reuse an already-running persistent container without waiting on startMu.
	r.containerMu.Lock()
	if r.closed {
		r.containerMu.Unlock()
		return "", fmt.Errorf("sandbox runner closed")
	}
	if r.containerName != "" {
		name := r.containerName
		if r.activeByName == nil {
			r.activeByName = map[string]int{}
		}
		r.activeByName[name]++
		if r.idleTimer != nil {
			r.idleTimer.Stop()
		}
		r.containerMu.Unlock()
		return name, nil
	}
	r.containerMu.Unlock()

	// Serialize container startup via startMu so Close() and releaseExec() never block
	// waiting on docker run -d.
	r.startMu.Lock()
	defer r.startMu.Unlock()

	r.containerMu.Lock()
	if r.closed {
		r.containerMu.Unlock()
		return "", fmt.Errorf("sandbox runner closed")
	}
	if r.containerName != "" {
		name := r.containerName
		if r.activeByName == nil {
			r.activeByName = map[string]int{}
		}
		r.activeByName[name]++
		if r.idleTimer != nil {
			r.idleTimer.Stop()
		}
		r.containerMu.Unlock()
		return name, nil
	}
	r.containerMu.Unlock()

	var nonce [12]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return "", e
	}
	name := "xbai-" + hex.EncodeToString(nonce[:])
	cbPort := 0
	if r.cfg.CallbackPorts != "" && r.cfg.Network != "" && r.cfg.Network != "none" {
		cbPort = allocCallbackPort(r.cfg.CallbackPorts)
	}
	startCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(startCtx, r.executable, r.persistentStartArgsWithPort(name, cbPort)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"), "WINDIR=" + os.Getenv("WINDIR"), "USERPROFILE=" + os.Getenv("USERPROFILE"), "HOME=" + os.Getenv("HOME")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		releaseCallbackPort(cbPort)
		// Remove immediately AND recheck once after 2s in case dockerd finishes
		// creating the container after CLI timeout/cancellation.
		r.removeContainerWithRecheck(name)
		return "", fmt.Errorf("start persistent sandbox container: %w (%s)", err, permission.RedactText(strings.TrimSpace(string(out))))
	}
	r.containerMu.Lock()
	if r.closed {
		r.containerMu.Unlock()
		releaseCallbackPort(cbPort)
		r.removeContainerWithRecheck(name)
		return "", fmt.Errorf("sandbox runner closed")
	}
	r.containerName = name
	if r.activeByName == nil {
		r.activeByName = map[string]int{}
	}
	r.activeByName[name]++
	if cbPort > 0 {
		if r.callbackPorts == nil {
			r.callbackPorts = map[string]int{}
		}
		r.callbackPorts[name] = cbPort
	}
	r.containerMu.Unlock()
	return name, nil
}

func (r *Runner) hasActiveBackgroundJobs(name string) bool {
	if name == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := r.dockerArgs("exec", "--user", r.containerUserSpec(), name, "/xbai-worker", "--active-jobs")
	out, err := exec.CommandContext(ctx, r.executable, args...).Output()
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	return err == nil && n > 0
}

func (r *Runner) releaseExec(name string) {
	r.containerMu.Lock()
	if r.activeByName != nil && r.activeByName[name] > 0 {
		r.activeByName[name]--
		if r.activeByName[name] == 0 {
			delete(r.activeByName, name)
		}
	}
	remaining := 0
	if r.activeByName != nil {
		remaining = r.activeByName[name]
	}
	shouldRemoveRetired := false
	if remaining == 0 && r.retiredNames != nil && r.retiredNames[name] {
		delete(r.retiredNames, name)
		shouldRemoveRetired = true
	}
	if !shouldRemoveRetired && remaining == 0 && !r.closed && r.containerName == name && r.containerName != "" {
		if r.idleTimer != nil {
			r.idleTimer.Stop()
		}
		r.idleTimer = time.AfterFunc(r.idleTTL(), r.onIdleTimeout)
	}
	r.containerMu.Unlock()
	if shouldRemoveRetired {
		r.removeContainer(name)
	}
}

func (r *Runner) onIdleTimeout() {
	r.containerMu.Lock()
	if r.closed || r.containerName == "" {
		r.containerMu.Unlock()
		return
	}
	name := r.containerName
	if r.activeByName != nil && r.activeByName[name] > 0 {
		r.idleTimer = time.AfterFunc(r.idleTTL(), r.onIdleTimeout)
		r.containerMu.Unlock()
		return
	}
	r.containerMu.Unlock()

	// Do not tear down a container that still owns running background jobs or
	// interactive PTY sessions in its PID 1 job daemon.
	if r.hasActiveBackgroundJobs(name) {
		r.containerMu.Lock()
		if !r.closed && r.containerName == name {
			r.idleTimer = time.AfterFunc(r.idleTTL(), r.onIdleTimeout)
		}
		r.containerMu.Unlock()
		return
	}

	r.containerMu.Lock()
	if r.closed || r.containerName != name || (r.activeByName != nil && r.activeByName[name] > 0) {
		r.containerMu.Unlock()
		return
	}
	r.containerName = ""
	r.idleTimer = nil
	r.containerMu.Unlock()
	r.removeContainer(name)
}

// retireContainer detaches name from future execs and removes it only once no
// sibling execs remain active inside it (preventing one timed-out tool from
// force-killing concurrent healthy tools sharing the same persistent container).
func (r *Runner) retireContainer(name string) {
	if name == "" {
		return
	}
	r.containerMu.Lock()
	if r.containerName == name {
		r.containerName = ""
		if r.idleTimer != nil {
			r.idleTimer.Stop()
			r.idleTimer = nil
		}
	}
	remaining := 0
	if r.activeByName != nil {
		remaining = r.activeByName[name]
	}
	if remaining > 0 {
		if r.retiredNames == nil {
			r.retiredNames = map[string]bool{}
		}
		r.retiredNames[name] = true
		r.containerMu.Unlock()
		return
	}
	if r.retiredNames != nil {
		delete(r.retiredNames, name)
	}
	r.containerMu.Unlock()
	r.removeContainer(name)
}

func (r *Runner) resetContainer(name string) {
	r.retireContainer(name)
}

// Close terminates and removes any persistent or retiring containers owned by this Runner.
// Safe to call multiple times or on non-container backends.
func (r *Runner) Close() {
	if r == nil {
		return
	}
	r.containerMu.Lock()
	r.closed = true
	var toRemove []string
	if r.containerName != "" {
		toRemove = append(toRemove, r.containerName)
		r.containerName = ""
	}
	for name := range r.retiredNames {
		toRemove = append(toRemove, name)
		delete(r.retiredNames, name)
	}
	if r.idleTimer != nil {
		r.idleTimer.Stop()
		r.idleTimer = nil
	}
	r.containerMu.Unlock()
	for _, name := range toRemove {
		r.removeContainer(name)
	}
}

func (r *Runner) execute(ctx context.Context, input []byte, probe bool) ([]byte, error) {
	return r.executeProxy(ctx, input, probe, nil)
}

func (r *Runner) executeProxy(ctx context.Context, input []byte, probe bool, route *proxyRoute) ([]byte, error) {
	if err := r.verifyWorkerUnchanged(); err != nil {
		return nil, err
	}
	if !probe && r.usesPersistentContainer() {
		for attempt := 0; attempt < 2; attempt++ {
			cName, cerr := r.ensureContainer(ctx)
			if cerr != nil {
				// Never spawn a redundant ephemeral container if the caller already
				// cancelled or the runner was closed.
				if ctx.Err() != nil || r.isClosed() {
					return nil, cerr
				}
				// Fall back cleanly to ephemeral container run if persistent startup fails.
				break
			}
			out, stderrText, err := r.runCommand(ctx, r.execArgs(cName), cName, true, input, false, route)
			r.releaseExec(cName)
			if err == nil {
				return out, nil
			}
			if attempt == 0 && ctx.Err() == nil && isDeadContainerError(stderrText) {
				r.resetContainer(cName)
				continue
			}
			return nil, err
		}
	}
	var nonce [12]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	name := "xbai-" + hex.EncodeToString(nonce[:])
	args := r.args(probe, name)
	if probe && route != nil {
		args = append(r.args(false, name), "--probe-proxy")
	}
	out, _, err := r.runCommand(ctx, args, name, false, input, probe, route)
	return out, err
}

type progressLineWriter struct {
	out        *boundedWriter
	onProgress func(string)
	pending    []byte
}

func (w *progressLineWriter) Write(p []byte) (int, error) {
	w.pending = append(w.pending, p...)
	for {
		idx := -1
		for i, b := range w.pending {
			if b == '\n' {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		line := w.pending[:idx]
		w.pending = w.pending[idx+1:]
		if len(line) > 0 && line[0] == '{' {
			var frame struct {
				Type   string `json:"type"`
				Output string `json:"output"`
			}
			if json.Unmarshal(line, &frame) == nil && frame.Type == "progress" {
				if w.onProgress != nil && frame.Output != "" {
					w.onProgress(frame.Output)
				}
				continue
			}
		}
		_, _ = w.out.Write(line)
		_, _ = w.out.Write([]byte{'\n'})
	}
	return len(p), nil
}

func (w *progressLineWriter) flush() {
	if len(w.pending) > 0 {
		_, _ = w.out.Write(w.pending)
		w.pending = nil
	}
}

func (r *Runner) runCommand(ctx context.Context, args []string, name string, persistent bool, input []byte, probe bool, route *proxyRoute) ([]byte, string, error) {
	cmd := exec.Command(r.executable, args...)
	// Secrets in the parent environment are never passed into the worker.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"), "WINDIR=" + os.Getenv("WINDIR"), "USERPROFILE=" + os.Getenv("USERPROFILE"), "HOME=" + os.Getenv("HOME")}
	out := &boundedWriter{limit: 8 << 20}
	errOut := &boundedWriter{limit: 16 << 10}
	var onProgress func(string)
	if !probe {
		if tc := tool.ExecutionFromContext(ctx); tc != nil && tc.Emit != nil {
			emit := tc.Emit
			onProgress = func(msg string) { emit(tool.ProgressInfo{Message: msg}) }
		}
	}
	var progressOut *progressLineWriter
	if !probe && route == nil {
		progressOut = &progressLineWriter{out: out, onProgress: onProgress}
		cmd.Stdout = progressOut
	} else {
		cmd.Stdout = out
	}
	cmd.Stderr = errOut
	pipe, e := cmd.StdinPipe()
	if e != nil {
		return nil, "", e
	}
	var wire *hostProxyWire
	if route != nil && !probe {
		wire = newHostProxyWire(ctx, route, pipe)
		wire.setProgress(onProgress)
		cmd.Stdout = wire
		defer wire.close()
	}
	if e = cmd.Start(); e != nil {
		pipe.Close()
		return nil, "", e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if probe {
		pipe.Close()
	} else {
		// Write stdin asynchronously so payloads >4KB never deadlock before
		// ctx.Done() can interrupt a stalled wsl.exe/docker startup. Keep stdin
		// open until execution ends or ctx cancels: xbai-worker uses stdin EOF
		// as its cancellation signal when running without a proxy wire.
		payload := append(append([]byte(nil), input...), '\n')
		go func() {
			if _, werr := pipe.Write(payload); werr != nil {
				_ = pipe.Close()
			}
		}()
	}
	select {
	case e = <-done:
	case <-ctx.Done():
		if wire != nil {
			wire.close()
		}
		_ = pipe.Close()
		hardKilled := false
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			hardKilled = true
			_ = cmd.Process.Kill()
			<-done
		}
		if r.usesPersistentContainer() {
			if persistent {
				if hardKilled {
					r.retireContainer(name)
				}
			} else {
				r.removeContainerWithRecheck(name)
			}
		}
		return nil, string(errOut.b), ctx.Err()
	}
	if wire != nil {
		wire.close()
	}
	if progressOut != nil {
		progressOut.flush()
	}
	_ = pipe.Close()
	stderrText := string(errOut.b)
	if e != nil {
		if !persistent && r.usesPersistentContainer() {
			r.removeContainer(name)
		}
		return nil, stderrText, fmt.Errorf("sandbox worker failed: %w (%s)", e, permission.RedactText(stderrText))
	}
	if out.overflow {
		return nil, stderrText, fmt.Errorf("sandbox worker output exceeds limit")
	}
	if wire != nil {
		resp, rerr := wire.response()
		return resp, stderrText, rerr
	}
	return out.b, stderrText, nil
}

func (r *Runner) prepareNetwork(ctx context.Context, request *Request) (*proxyRoute, error) {
	if !toolNeedsNetworkProxy(request.Tool) {
		return nil, nil
	}
	cfg, route, err := networkFromEnvironment(tool.ExecutionFromContext(ctx).Env)
	if err != nil || cfg == nil {
		return route, err
	}
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	if !r.proxyVerified {
		probeKey := r.probeCacheKey()
		sandboxCacheMu.Lock()
		cached := verifiedProxyCache[probeKey]
		sandboxCacheMu.Unlock()
		if cached {
			r.proxyVerified = true
		} else {
			probeCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
			defer cancel()
			output, err := r.executeProxy(probeCtx, nil, true, route)
			if err != nil || strings.TrimSpace(string(output)) != "xbai-worker-proxy-v1" {
				return nil, fmt.Errorf("isolated recording requires the updated proxy-capable worker")
			}
			r.proxyVerified = true
			sandboxCacheMu.Lock()
			verifiedProxyCache[probeKey] = true
			sandboxCacheMu.Unlock()
		}
	}
	request.Network = cfg
	return route, nil
}
func (r *Runner) removeContainer(name string) {
	if !strings.HasPrefix(name, "xbai-") {
		return
	}
	r.containerMu.Lock()
	cbPort := 0
	if r.callbackPorts != nil {
		cbPort = r.callbackPorts[name]
		delete(r.callbackPorts, name)
	}
	r.containerMu.Unlock()
	defer releaseCallbackPort(cbPort)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, r.executable, r.dockerArgs("rm", "-f", name)...).Run()
}

func (r *Runner) removeContainerWithRecheck(name string) {
	if !strings.HasPrefix(name, "xbai-") {
		return
	}
	r.removeContainer(name)
	go func(cName string) {
		time.Sleep(2 * time.Second)
		r.removeContainer(cName)
	}(name)
}

// CleanupOrphanContainers removes stale Docker sandbox containers labeled
// xbai.sandbox from previous crashed/restarted runs. Safe to call on startup
// (before tasks resume) or shutdown.
func CleanupOrphanContainers(ctx context.Context, backend string) int {
	if backend != "docker" && backend != "wsl-docker" {
		return 0
	}
	exe := "docker"
	prefix := []string(nil)
	if backend == "wsl-docker" {
		if runtime.GOOS != "windows" {
			return 0
		}
		exe = "wsl.exe"
		prefix = []string{"--exec", "/usr/bin/docker"}
	}
	bin, err := exec.LookPath(exe)
	if err != nil {
		return 0
	}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	listArgs := append(append([]string(nil), prefix...), "ps", "-aq", "--filter", "label=xbai.sandbox")
	out, err := exec.CommandContext(listCtx, bin, listArgs...).Output()
	if err != nil {
		return 0
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		id := strings.TrimSpace(line)
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0
	}
	rmCtx, rmCancel := context.WithTimeout(ctx, 30*time.Second)
	defer rmCancel()
	rmArgs := append(append([]string(nil), prefix...), append([]string{"rm", "-f"}, ids...)...)
	if err := exec.CommandContext(rmCtx, bin, rmArgs...).Run(); err != nil {
		return 0
	}
	return len(ids)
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
	if t.runner.cfg.Backend == "docker" {
		ensureDockerWorkspaceRuntimeDirs(t.runner.workspace, t.runner.containerUID(), t.runner.containerGID())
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
	ctx, cancel := context.WithTimeout(ctx, sandboxCallTimeout(t.runner.cfg.TimeoutSeconds, req.Tool, args))
	defer cancel()
	raw, e := t.runner.executeProxy(ctx, b, false, route)
	if e != nil {
		return "", e
	}
	var response Response
	if e = json.Unmarshal(raw, &response); e != nil {
		return "", fmt.Errorf("invalid sandbox worker response")
	}
	if response.ToolError {
		return response.Output, &tool.ResultError{Output: response.Output}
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

// HostToolSupported lists the local workspace and container-managed process
// tools implemented inside the worker. Application database, MCP and controller
// tools stay in the host.
func HostToolSupported(name string) bool {
	switch name {
	case "Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
		"TaskOutput", "TaskStop", "TaskList", "Monitor",
		"shell_open", "shell_send", "shell_read", "shell_close", "shell_list":
		return true
	}
	return false
}
func (r *Runner) CallHost(ctx context.Context, name, args string, readonly bool) (string, error) {
	if !HostToolSupported(name) {
		return "", fmt.Errorf("unsupported isolated host tool")
	}
	if r.cfg.Backend == "docker" {
		ensureDockerWorkspaceRuntimeDirs(r.workspace, r.containerUID(), r.containerGID())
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
	ctx, cancel := context.WithTimeout(ctx, sandboxCallTimeout(r.cfg.TimeoutSeconds, name, args))
	defer cancel()
	raw, err := r.executeProxy(ctx, data, false, route)
	if err != nil {
		return "", err
	}
	var result Response
	if err = json.Unmarshal(raw, &result); err != nil {
		return "", fmt.Errorf("invalid sandbox response")
	}
	if result.ToolError {
		return result.Output, &tool.ResultError{Output: result.Output}
	}
	if result.Error != "" {
		return result.Output, fmt.Errorf("sandbox: %s", result.Error)
	}
	return result.Output, nil
}
