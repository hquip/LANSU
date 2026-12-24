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
	"os/signal"
	"strings"
	"syscall"
	"xbai/agentcore"
	process "xbai/internal/process"
	"xbai/sandbox"
	"xbai/tool"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--keepalive" {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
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
	finish := emit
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
	} else {
		go func() { _, _ = io.Copy(io.Discard, reader); cancel() }()
	}
	if strings.HasPrefix(req.Tool, "host_") {
		runHost(ctx, req, finish)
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
func buildSandboxResponse(out string, e error) sandbox.Response {
	response := sandbox.Response{Output: out}
	if e != nil {
		var re *tool.ResultError
		if errors.As(e, &re) {
			response.ToolError = true
			if response.Output == "" {
				response.Output = re.Output
			}
		} else {
			response.Error = e.Error()
		}
	}
	return response
}

func emit(out string, e error) {
	_ = json.NewEncoder(os.Stdout).Encode(buildSandboxResponse(out, e))
}

func runHost(ctx context.Context, req sandbox.Request, finish func(string, error)) {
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
	if input["run_in_background"] == true {
		finish("", fmt.Errorf("isolated commands cannot be detached"))
		return
	}
	registry := tool.NewRegistry(tool.DefaultTools()...)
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
	execution := &tool.ExecutionContext{WorkingDir: "/workspace", ToolUseID: "isolated", AgentID: "isolated", MaxOutputChars: 1 << 20}
	result, err := tool.CallResult(ctx, selected, json.RawMessage(req.Arguments), execution)
	if result.IsError && err == nil {
		err = fmt.Errorf("%s", result.Flatten())
	}
	finish(result.Flatten(), err)
}
