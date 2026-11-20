package embedded

import (
	"context"
	"xbai/mcp"
)

// MCPConnection exports the transport client without exposing engine internals.
// The caller owns Close and must supply a lifetime context, not a handshake-only context.
type MCPConnection struct{ client *mcp.Client }
type MCPTool = mcp.Tool
type MCPResult = mcp.CallToolResult
type MCPInfo = mcp.Info
type MCPProgress = mcp.Progress
type MCPConfig struct {
	Transport, Command, URL, WorkingDir string
	Args, Env                           []string
	Headers                             map[string]string
}

type MCPResourceInfo = mcp.ResourceInfo
type MCPResourcesPage = mcp.ResourcesPage
type MCPReadResourceResult = mcp.ReadResourceResult
type MCPPrompt = mcp.Prompt
type MCPPromptsPage = mcp.PromptsPage
type MCPGetPromptResult = mcp.GetPromptResult

func (c *MCPConnection) ListResourcesPage(ctx context.Context, cursor string) (*MCPResourcesPage, error) {
	return c.client.ListResourcesPage(ctx, cursor)
}
func (c *MCPConnection) ReadResource(ctx context.Context, uri string) (*MCPReadResourceResult, error) {
	return c.client.ReadResource(ctx, uri)
}
func (c *MCPConnection) ListPromptsPage(ctx context.Context, cursor string) (*MCPPromptsPage, error) {
	return c.client.ListPromptsPage(ctx, cursor)
}
func (c *MCPConnection) GetPrompt(ctx context.Context, name string, args map[string]string) (*MCPGetPromptResult, error) {
	return c.client.GetPrompt(ctx, name, args)
}

func NewMCPConnection(config MCPConfig) *MCPConnection {
	opts := []mcp.Option{mcp.WithClientInfo("relay-desktop", "1.0"), mcp.WithHeaders(config.Headers), mcp.WithWorkingDir(config.WorkingDir)}
	var client *mcp.Client
	switch config.Transport {
	case "stdio":
		client = mcp.NewStdio(config.Command, config.Args, config.Env, opts...)
	case "streamable-http":
		client = mcp.NewStreamableHTTP(config.URL, opts...)
	default:
		client = mcp.New(config.URL, opts...)
	}
	return &MCPConnection{client: client}
}
func (c *MCPConnection) Connect(ctx context.Context) error { return c.client.Connect(ctx) }
func (c *MCPConnection) ListTools(ctx context.Context) ([]MCPTool, error) {
	return c.client.ListTools(ctx)
}
func (c *MCPConnection) CallTool(ctx context.Context, name string, args map[string]any) (*MCPResult, error) {
	return c.client.CallTool(ctx, name, args)
}
func (c *MCPConnection) CallToolWithProgress(ctx context.Context, name string, args map[string]any, observer func(MCPProgress)) (*MCPResult, error) {
	return c.client.CallToolWithProgress(ctx, name, args, observer)
}
func (c *MCPConnection) ServerInfo() MCPInfo { return c.client.ServerInfo() }
func (c *MCPConnection) Close() error        { return c.client.Close() }
