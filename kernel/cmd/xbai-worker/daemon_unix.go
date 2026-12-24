//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
	process "xbai/internal/process"
	"xbai/tool"
)

const jobDaemonSocketPath = "/tmp/xbai-jobs.sock"

type jobDaemonRequest struct {
	Action      string   `json:"action"` // start | list | read | wait | send | stop
	Command     string   `json:"command,omitempty"`
	Dir         string   `json:"dir,omitempty"`
	Env         []string `json:"env,omitempty"`
	Interactive bool     `json:"interactive,omitempty"`
	ID          string   `json:"id,omitempty"`
	Text        string   `json:"text,omitempty"`
	TimeoutMS   int      `json:"timeout_ms,omitempty"`
	MemoryMB    int      `json:"memory_mb,omitempty"`
}

type jobDaemonResponse struct {
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

func jobDaemonAvailable() bool {
	info, err := os.Stat(jobDaemonSocketPath)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func runKeepaliveDaemon() {
	_ = os.Remove(jobDaemonSocketPath)
	ln, err := net.Listen("unix", jobDaemonSocketPath)
	if err != nil {
		// Fallback to passive keepalive if socket cannot bind.
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		return
	}
	_ = os.Chmod(jobDaemonSocketPath, 0o600)
	pm := tool.NewProcessManager("sandbox-daemon")
	defer func() {
		_ = ln.Close()
		_ = os.Remove(jobDaemonSocketPath)
		_ = pm.Close()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go serveJobDaemonConn(conn, pm)
	}
}

func serveJobDaemonConn(conn net.Conn, pm *tool.ProcessManager) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var req jobDaemonRequest
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(jobDaemonResponse{Error: "invalid job daemon request"})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	resp := handleJobDaemonRequest(pm, req)
	_ = json.NewEncoder(conn).Encode(resp)
}

func handleJobDaemonRequest(pm *tool.ProcessManager, req jobDaemonRequest) jobDaemonResponse {
	dir := req.Dir
	if dir == "" {
		dir = "/workspace"
	}
	switch req.Action {
	case "start":
		ctx := context.Background()
		if req.MemoryMB > 0 {
			ctx = process.WithMemoryLimit(ctx, int64(req.MemoryMB)<<20)
		}
		id, err := pm.Start(ctx, req.Command, dir, stripEphemeralLoopbackProxyEnv(req.Env), req.Interactive)
		if err != nil {
			return jobDaemonResponse{Error: err.Error()}
		}
		raw, _ := json.Marshal(map[string]any{"task_id": id, "session_id": id, "status": "running"})
		return jobDaemonResponse{Output: string(raw)}
	case "active":
		active := 0
		for _, item := range pm.List() {
			if done, _ := item["done"].(bool); !done {
				active++
			}
		}
		return jobDaemonResponse{Output: fmt.Sprintf("%d", active)}
	case "list":
		raw, _ := json.Marshal(pm.List())
		return jobDaemonResponse{Output: string(raw)}
	case "read":
		val, err := pm.Read(req.ID)
		if err != nil {
			return jobDaemonResponse{Error: err.Error()}
		}
		raw, _ := json.Marshal(capDaemonOutputMap(val, maxDaemonOutputBytes))
		return jobDaemonResponse{Output: string(raw)}
	case "wait":
		ms := req.TimeoutMS
		if ms <= 0 {
			ms = 30000
		}
		if ms <= 600 {
			ms *= 1000
		}
		if ms > 300000 {
			ms = 300000
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(ms+5000)*time.Millisecond)
		defer cancel()
		val, err := pm.Wait(ctx, req.ID, time.Duration(ms)*time.Millisecond)
		if err != nil {
			return jobDaemonResponse{Error: err.Error()}
		}
		raw, _ := json.Marshal(capDaemonOutputMap(val, maxDaemonOutputBytes))
		return jobDaemonResponse{Output: string(raw)}
	case "send":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := pm.SendContext(ctx, req.ID, req.Text); err != nil {
			return jobDaemonResponse{Error: err.Error()}
		}
		return jobDaemonResponse{Output: "sent"}
	case "stop":
		if err := pm.Stop(req.ID); err != nil {
			return jobDaemonResponse{Error: err.Error()}
		}
		return jobDaemonResponse{Output: "stopped"}
	default:
		return jobDaemonResponse{Error: fmt.Sprintf("unsupported job daemon action %q", req.Action)}
	}
}

func callJobDaemon(ctx context.Context, req jobDaemonRequest) (string, error) {
	if !jobDaemonAvailable() {
		return "", fmt.Errorf("background/interactive sandbox jobs require a persistent Docker container")
	}
	var d net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(dialCtx, "unix", jobDaemonSocketPath)
	if err != nil {
		return "", fmt.Errorf("sandbox job daemon unavailable: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return "", err
	}
	var resp jobDaemonResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return "", err
	}
	if resp.Error != "" {
		return resp.Output, errors.New(resp.Error)
	}
	return resp.Output, nil
}
