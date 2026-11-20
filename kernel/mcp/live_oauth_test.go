package mcp

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
	"xbai/config"
)

func TestLiveOAuthReadOnlySession(t *testing.T) {
	path, name := os.Getenv("XBAI_LIVE_MCP_CONFIG"), os.Getenv("XBAI_LIVE_MCP_SERVER")
	if path == "" || name == "" {
		t.Skip("set XBAI_LIVE_MCP_CONFIG and XBAI_LIVE_MCP_SERVER for an already authorized external MCP service")
	}
	cfg, e := config.Load(config.Options{ConfigPath: path})
	if e != nil {
		t.Fatal(e)
	}
	var server *config.MCPServerConfig
	for i := range cfg.MCP.Servers {
		if cfg.MCP.Servers[i].Name == name {
			server = &cfg.MCP.Servers[i]
			break
		}
	}
	if server == nil || server.OAuth == nil {
		t.Fatal("live MCP server must configure OAuth")
	}
	o := server.OAuth
	client := NewStreamableHTTP(server.URL, WithHTTPClient(&http.Client{Transport: &OAuthTransport{Resource: server.URL, ClientID: o.ClientID, TokenFile: o.TokenFile}}))
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if e = client.Connect(ctx); e != nil {
		t.Fatalf("external MCP connect failed (%T)", e)
	}
	tools, e := client.ListTools(ctx)
	if e != nil {
		t.Fatalf("external MCP enumeration failed (%T)", e)
	}
	t.Logf("initialized external OAuth session; tool_count=%d; no tools invoked", len(tools))
}
