// xbai-worker runs only inside an externally-created sandbox. Do not expose
// its stdin as a network service or run it as a host tool server.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"xbai/agentcore"
	process "xbai/internal/process"
	"xbai/sandbox"
	"xbai/tool"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--active-jobs" {
		out, err := callJobDaemon(context.Background(), jobDaemonRequest{Action: "active"})
		if err != nil {
			fmt.Println("0")
			return
		}
		fmt.Println(strings.TrimSpace(out))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--keepalive" {
		runKeepaliveDaemon()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--probe-proxy" {
		fmt.Println("xbai-worker-proxy-v1")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--probe-json" {
		probe()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--probe" {
		fmt.Println("xbai-worker-v1")
		return
	}
	reader := bufio.NewReaderSize(os.Stdin, 4096)
	var line []byte
	for {
		part, prefix, e := reader.ReadLine()
		if e != nil {
			emit("", e)
			return
		}
		line = append(line, part...)
		if len(line) > 2<<20 {
			emit("", fmt.Errorf("worker input too large"))
			return
		}
		if !prefix {
			break
		}
	}
	var req sandbox.Request
	if e := json.Unmarshal(line, &req); e != nil {
		emit("", e)
		return
	}
	if !sandbox.Supported(req.Tool) {
		emit("", fmt.Errorf("unsupported sandbox tool"))
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdoutMu sync.Mutex
	finish := func(out string, e error) {
		stdoutMu.Lock()
		defer stdoutMu.Unlock()
		_ = json.NewEncoder(os.Stdout).Encode(buildSandboxResponse(out, e))
	}
	emitProgress := func(info tool.ProgressInfo) {
		if info.Message == "" {
			return
		}
		stdoutMu.Lock()
		defer stdoutMu.Unlock()
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"type": "progress", "output": info.Message})
	}
	if req.Network != nil {
		channel, err := sandbox.NewWorkerProxy(ctx, cancel, req.Network, reader, os.Stdout)
		if err != nil {
			emit("", err)
			return
		}
		defer channel.Close()
		if err = sandbox.ApplyWorkerEnvironment(channel.Environment()); err != nil {
			_ = channel.Result(sandbox.Response{Error: "worker proxy environment unavailable"})
			return
		}
		finish = func(out string, err error) {
			_ = channel.Result(buildSandboxResponse(out, err))
		}
		emitProgress = func(info tool.ProgressInfo) {
			if info.Message != "" {
				_ = channel.Progress(info.Message)
			}
		}
	} else {
		go func() { _, _ = io.Copy(io.Discard, reader); cancel() }()
	}
	if strings.HasPrefix(req.Tool, "host_") {
		runHost(ctx, req, emitProgress, finish)
		return
	}
	reg := tool.NewRegistry()
	profile := agentcore.CLIProfileFull
	if req.ReadOnly {
		profile = agentcore.CLIProfileReview
	}
	if e := agentcore.RegisterCLIWorkspaceTools(reg, "/workspace", profile); e != nil {
		finish("", e)
		return
	}
	t, ok := reg.Get(req.Tool)
	if !ok {
		finish("", fmt.Errorf("tool unavailable in worker profile"))
		return
	}
	ctx = process.WithMemoryLimit(ctx, int64(req.MemoryMB)<<20)
	out, e := tool.Invoke(ctx, t, req.Arguments, req.Scope)
	finish(out, e)
}
func probe() {
	interfaces, _ := net.Interfaces()
	var names, keys []string
	for _, i := range interfaces {
		names = append(names, i.Name)
	}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		keys = append(keys, name)
	}
	status, _ := os.ReadFile("/proc/self/status")
	memory, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	if len(memory) == 0 {
		memory, _ = os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes")
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"uid": os.Getuid(), "interfaces": names, "environment_keys": keys, "no_new_privileges": strings.Contains(string(status), "NoNewPrivs:\t1"), "memory_max": strings.TrimSpace(string(memory))})
}
func hasNonLoopbackInterface() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			return true
		}
	}
	return false
}

func annotateSandboxDenial(out string) string {
	if out == "" || strings.Contains(out, "[sandbox_notice:") {
		return out
	}
	low := strings.ToLower(out)
	var hints []string
	if strings.Contains(low, "read-only file system") {
		hints = append(hints, "[sandbox_notice: readonly_rootfs] 容器根文件系统只读，请仅向 /workspace 或 /tmp 写入文件。")
	}
	if (strings.Contains(low, "network is unreachable") || strings.Contains(low, "temporary failure in name resolution") || strings.Contains(low, "could not resolve host")) && !hasNonLoopbackInterface() {
		hints = append(hints, "[sandbox_notice: network_isolated] 当前沙箱处于 --network none 无网卡模式，仅 HTTP/HTTPS 可经由 HTTP_PROXY 出网；原生 TCP/UDP/DNS 直连被沙箱网络隔离策略阻断，不代表目标不可达。")
	}
	if strings.Contains(low, "resource temporarily unavailable") || strings.Contains(low, "no space left on device") {
		hints = append(hints, "[sandbox_notice: resource_limit] 触发容器 PID 或 /tmp 临时盘上限，请降低脚本并发线程数或清理 /tmp。")
	}
	if len(hints) == 0 {
		return out
	}
	return out + "\n" + strings.Join(hints, "\n")
}

func buildSandboxResponse(out string, e error) sandbox.Response {
	response := sandbox.Response{Output: out}
	if e != nil {
		var re *tool.ResultError
		if errors.As(e, &re) {
			response.ToolError = true
			if response.Output == "" {
				response.Output = re.Output
			}
			response.Output = annotateSandboxDenial(response.Output)
		} else {
			response.Error = e.Error()
		}
	}
	return response
}

func emit(out string, e error) {
	_ = json.NewEncoder(os.Stdout).Encode(buildSandboxResponse(out, e))
}

func runHost(ctx context.Context, req sandbox.Request, emitProgress func(tool.ProgressInfo), finish func(string, error)) {
	name := strings.TrimPrefix(req.Tool, "host_")
	if !sandbox.HostToolSupported(name) {
		finish("", fmt.Errorf("unsupported local tool"))
		return
	}
	var input map[string]any
	if err := json.Unmarshal([]byte(req.Arguments), &input); err != nil {
		finish("", err)
		return
	}
	strArg := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := input[k].(string); ok && s != "" {
				return s
			}
		}
		return ""
	}
	intArg := func(key string, fallback int) int {
		if v, ok := input[key].(float64); ok {
			return int(v)
		}
		return fallback
	}
	isBgBash := name == "Bash" && input["run_in_background"] == true
	isDaemonTool := isBgBash || name == "TaskOutput" || name == "TaskStop" || name == "TaskList" || name == "Monitor" || strings.HasPrefix(name, "shell_")
	if isDaemonTool {
		if req.ReadOnly && (isBgBash || name == "shell_open" || name == "shell_send" || name == "TaskStop" || name == "shell_close") {
			finish("", fmt.Errorf("read-only isolated role"))
			return
		}
		var dreq jobDaemonRequest
		switch name {
		case "Bash", "shell_open":
			dreq = jobDaemonRequest{
				Action:      "start",
				Command:     strArg("command"),
				Dir:         "/workspace",
				Env:         os.Environ(),
				Interactive: name == "shell_open",
				MemoryMB:    req.MemoryMB,
			}
		case "TaskList", "shell_list":
			dreq = jobDaemonRequest{Action: "list"}
		case "TaskStop", "shell_close":
			dreq = jobDaemonRequest{Action: "stop", ID: strArg("task_id", "session_id", "id")}
		case "shell_send":
			dreq = jobDaemonRequest{Action: "send", ID: strArg("session_id", "task_id", "id"), Text: strArg("text")}
		case "Monitor":
			dreq = jobDaemonRequest{Action: "wait", ID: strArg("task_id", "session_id", "id"), TimeoutMS: intArg("timeout", 1000)}
		default: // TaskOutput, shell_read
			if block, _ := input["block"].(bool); block {
				dreq = jobDaemonRequest{Action: "wait", ID: strArg("task_id", "session_id", "id"), TimeoutMS: intArg("timeout", 30000)}
			} else {
				dreq = jobDaemonRequest{Action: "read", ID: strArg("task_id", "session_id", "id")}
			}
		}
		out, err := callJobDaemon(ctx, dreq)
		finish(out, err)
		return
	}

	allTools := append(tool.DefaultTools(), tool.BackgroundTools()...)
	allTools = append(allTools, tool.ShellSessionTools()...)
	registry := tool.NewRegistry(allTools...)
	selected, ok := registry.Get(name)
	if !ok {
		finish("", fmt.Errorf("native local tool unavailable"))
		return
	}
	if req.ReadOnly && !tool.IsReadOnly(selected, json.RawMessage(req.Arguments)) {
		finish("", fmt.Errorf("read-only isolated role"))
		return
	}
	ctx = process.WithMemoryLimit(ctx, int64(req.MemoryMB)<<20)
	execution := &tool.ExecutionContext{WorkingDir: "/workspace", ToolUseID: "isolated", AgentID: "isolated", MaxOutputChars: 1 << 20, Emit: emitProgress}
	result, err := tool.CallResult(ctx, selected, json.RawMessage(req.Arguments), execution)
	if result.IsError && err == nil {
		err = &tool.ResultError{Output: result.Flatten()}
	}
	finish(result.Flatten(), err)
}
