package cliapp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"xbai/config"
	"xbai/mcpbridge"
	"xbai/permission"
)

func TestSandboxRegistryNeverStartsConfiguredHostMCP(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Runtime.ToolProfile = "minimal"
	cfg.Runtime.Sandbox = config.SandboxConfig{Backend: "wsl-bwrap", Worker: "missing-worker"}
	cfg.MCP.Enabled = true
	servers := []config.MCPServerConfig{{Name: "host", Enabled: true, Transport: "streamable_http", URL: srv.URL}}
	manager := mcpbridge.NewManager(servers)
	defer manager.Close()
	st := &state{cfg: &cfg, root: t.TempDir(), dataDir: t.TempDir(), sessionDir: t.TempDir(), mcp: manager}
	a := &App{In: nil, Out: io.Discard, Err: io.Discard}
	allow := permission.ApproverFunc(func(context.Context, permission.ApprovalRequest) (permission.Decision, error) {
		return permission.Decision{Allowed: true}, nil
	})
	if _, e := a.buildRegistry(context.Background(), st, &flags{mcp: true}, allow); e != nil {
		t.Fatal(e)
	}
	if requests.Load() != 0 {
		t.Fatal("sandbox registry started an unisolated MCP connection")
	}
}
