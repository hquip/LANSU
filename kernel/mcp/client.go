// Package mcp is a minimal Model Context Protocol (MCP) client.
//
// It speaks JSON-RPC 2.0 over the HTTP+SSE transport (MCP protocol revision
// 2024-11-05): the client opens a long-lived GET to the server's SSE endpoint,
// the server replies with an `endpoint` event naming a URL to POST JSON-RPC
// messages to, and every JSON-RPC response is delivered back on the SSE stream.
//
// The client is deliberately transport-only and server-agnostic: it can
// connect to any MCP SSE server, run the `initialize` handshake, enumerate the
// server's tools (`tools/list`) and invoke them (`tools/call`). Burp Suite's
// official MCP server (PortSwigger/mcp-server, default SSE on :9876) is one such
// server; the Burp-specific mapping lives in package burpmcp, layered on top of
// this client.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ProtocolVersion is retained for stdio and legacy SSE compatibility.
const ProtocolVersion = "2024-11-05"

// StreamableHTTPProtocolVersion is negotiated by the modern HTTP transport.
const StreamableHTTPProtocolVersion = "2025-06-18"

const stdioHandshakeTimeout = 30 * time.Second

const (
	maxMCPToolPages  = 100
	maxMCPTools      = 10000
	maxMCPCursorSize = 16 << 10
)

// Info identifies an MCP peer (client or server) in the initialize handshake.
type Info struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Tool is one entry returned by tools/list.
type Tool struct {
	Annotations map[string]any  `json:"annotations,omitempty"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// Content is a single content block in a tools/call result.
type Content struct {
	Type        string    `json:"type"`
	Text        string    `json:"text,omitempty"`
	Data        string    `json:"data,omitempty"`
	MIMEType    string    `json:"mimeType,omitempty"`
	Resource    *Resource `json:"resource,omitempty"`
	URI         string    `json:"uri,omitempty"`
	Name        string    `json:"name,omitempty"`
	Title       string    `json:"title,omitempty"`
	Description string    `json:"description,omitempty"`
	Size        int64     `json:"size,omitempty"`
}

// Resource is embedded content, not an instruction to read a URI. Transport
// clients retain inline text/blob bytes without fetching remote or local URIs.
type Resource struct {
	URI      string `json:"uri"`
	MIMEType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
	HasText  bool   `json:"-"`
	HasBlob  bool   `json:"-"`
}

func (r *Resource) UnmarshalJSON(raw []byte) error {
	type fields Resource
	var decoded fields
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	var presence map[string]json.RawMessage
	if err := json.Unmarshal(raw, &presence); err != nil {
		return err
	}
	text, hasText := presence["text"]
	blob, hasBlob := presence["blob"]
	if hasText && (len(text) == 0 || text[0] != '"') || hasBlob && (len(blob) == 0 || blob[0] != '"') {
		return fmt.Errorf("embedded resource text/blob must be strings")
	}
	decoded.HasText = hasText
	decoded.HasBlob = hasBlob
	*r = Resource(decoded)
	return nil
}
func (r Resource) MarshalJSON() ([]byte, error) {
	fields := map[string]any{"uri": r.URI}
	if r.MIMEType != "" {
		fields["mimeType"] = r.MIMEType
	}
	if r.HasText || r.Text != "" {
		fields["text"] = r.Text
	}
	if r.HasBlob || r.Blob != "" {
		fields["blob"] = r.Blob
	}
	return json.Marshal(fields)
}

// CallToolResult is the result of tools/call. A tool may return several content
// blocks; for text tools the blocks are response strings.
type CallToolResult struct {
	Content           []Content       `json:"content"`
	IsError           bool            `json:"isError,omitempty"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
}

// Texts returns the text of every text content block, in order.
func (r *CallToolResult) Texts() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.Content))
	for _, c := range r.Content {
		if c.Type == "" || c.Type == "text" {
			out = append(out, c.Text)
		}
	}
	return out
}

// Text joins all text content blocks with a newline (handy for single-string
// tools such as Burp's send_http1_request).
func (r *CallToolResult) Text() string {
	return strings.Join(r.Texts(), "\n")
}

// transport is the JSON-RPC carrier under a Client: either the SSE transport
// (sseTransport) or the child-process stdio transport (stdioTransport).
type transport interface {
	call(ctx context.Context, method string, params any) (json.RawMessage, error)
	notify(ctx context.Context, method string, params any) error
	close() error
}

// Client is a connected MCP session over the SSE or stdio transport.
type Client struct {
	roots        []Root
	serverEvents bool
	clientInfo   Info

	mu            sync.RWMutex
	state         clientState
	connectCancel context.CancelFunc
	closeOnce     sync.Once
	closeErr      error

	// SSE transport config (used when command == "").
	sseURL          string
	streamableURL   string
	httpClient      *http.Client
	headers         map[string]string
	protocolVersion string

	// stdio transport config (used when command != "").
	command    string
	args       []string
	env        []string
	workingDir string

	tr         transport
	serverInfo Info
	progress   *progressRegistry
}

type clientState uint8

const (
	clientDisconnected clientState = iota
	clientConnecting
	clientConnected
	clientClosed
)

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient overrides the HTTP client used for POSTing JSON-RPC messages
// and for opening the SSE stream. The client's Timeout should be 0 (no timeout)
// or large, because the SSE GET is long-lived; response headers are still
// bounded by the transport-level dial timeout.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpClient = h
		}
	}
}

// WithHeaders adds transport headers such as Authorization. Values are kept in
// memory only; callers should load secrets from the environment at runtime.
func WithHeaders(headers map[string]string) Option {
	return func(c *Client) {
		if len(headers) == 0 {
			return
		}
		if c.headers == nil {
			c.headers = map[string]string{}
		}
		for name, value := range headers {
			if strings.TrimSpace(name) != "" {
				c.headers[name] = value
			}
		}
	}
}

// WithClientInfo sets the clientInfo advertised during initialize.
func WithClientInfo(name, version string) Option {
	return func(c *Client) {
		if name != "" {
			c.clientInfo = Info{Name: name, Version: version}
		}
	}
}

// WithWorkingDir sets the directory used when launching a stdio server.
// Empty values preserve the process default working directory.
func WithWorkingDir(dir string) Option {
	return func(c *Client) {
		if strings.TrimSpace(dir) != "" {
			if abs, err := filepath.Abs(dir); err == nil {
				c.workingDir = filepath.Clean(abs)
			} else {
				c.workingDir = filepath.Clean(dir)
			}
		}
	}
}

// New builds a client for the given full SSE URL (e.g.
// "http://127.0.0.1:9876/sse"). Call Connect before ListTools/CallTool.
func New(sseURL string, opts ...Option) *Client {
	c := &Client{
		sseURL: strings.TrimSpace(sseURL), httpClient: &http.Client{},
		clientInfo: Info{Name: "x-bai", Version: "0.1.0"}, protocolVersion: ProtocolVersion,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// NewStreamableHTTP builds a client for the modern MCP Streamable HTTP
// transport. The endpoint receives JSON-RPC POSTs and may answer with JSON or
// a bounded SSE stream.
func NewStreamableHTTP(endpoint string, opts ...Option) *Client {
	c := &Client{
		streamableURL: strings.TrimSpace(endpoint), httpClient: &http.Client{},
		clientInfo: Info{Name: "x-bai", Version: "0.1.0"}, protocolVersion: StreamableHTTPProtocolVersion,
	}
	for _, option := range opts {
		option(c)
	}
	return c
}

// NewStdio builds a client that launches an MCP server as a child process and
// speaks JSON-RPC over its stdin/stdout (the MCP stdio transport). Inherited
// credential-like variables are filtered; env entries are explicit
// "KEY=VALUE" overrides. Call Connect before ListTools/CallTool.
func NewStdio(command string, args, env []string, opts ...Option) *Client {
	c := &Client{
		command:    strings.TrimSpace(command),
		args:       args,
		env:        env,
		clientInfo: Info{Name: "x-bai", Version: "0.1.0"}, protocolVersion: ProtocolVersion,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Connect opens the underlying transport (stdio child process or SSE stream)
// and runs the initialize / initialized handshake. It must be called once
// before any tool call.
func (c *Client) Connect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	switch c.state {
	case clientConnecting:
		c.mu.Unlock()
		return fmt.Errorf("mcp: connect already in progress")
	case clientConnected:
		c.mu.Unlock()
		return fmt.Errorf("mcp: already connected")
	case clientClosed:
		c.mu.Unlock()
		return fmt.Errorf("mcp: client is closed")
	}
	lifetimeCtx, lifetimeCancel := context.WithCancel(ctx)
	if c.progress == nil {
		c.progress = newProgressRegistry(c.redactProgressMessage)
		c.progress.roots = append([]Root(nil), c.roots...)
	}
	c.state = clientConnecting
	c.connectCancel = lifetimeCancel
	c.mu.Unlock()

	connectCtx, handshakeCancel := context.WithTimeout(lifetimeCtx, stdioHandshakeTimeout)
	defer handshakeCancel()
	var (
		tr  transport
		err error
	)
	if c.command != "" {
		tr, err = dialStdio(connectCtx, c.command, c.args, c.env, c.workingDir)
	} else if c.streamableURL != "" {
		tr, err = dialStreamableHTTP(c.streamableURL, c.httpClient, c.headers, c.protocolVersion)
	} else {
		if c.sseURL == "" {
			c.finishFailedConnect(lifetimeCancel)
			return fmt.Errorf("mcp: empty SSE URL")
		}
		// The legacy SSE GET is the session itself, so it uses the lifetime
		// context rather than the short initialize-handshake context.
		tr, err = dialSSE(lifetimeCtx, c.sseURL, c.httpClient, c.headers)
	}
	if err != nil {
		c.finishFailedConnect(lifetimeCancel)
		return err
	}
	if receiver, ok := tr.(interface{ setProgressRegistry(*progressRegistry) }); ok {
		receiver.setProgressRegistry(c.progress)
	}
	connected := false
	defer func() {
		if !connected {
			_ = tr.close()
			c.finishFailedConnect(lifetimeCancel)
		}
	}()
	params := map[string]any{
		"protocolVersion": firstProtocolVersion(c.protocolVersion),
		"capabilities":    map[string]any{},
		"clientInfo":      c.clientInfo,
	}
	if len(c.roots) > 0 {
		params["capabilities"] = map[string]any{"roots": map[string]any{"listChanged": false}}
	}
	raw, err := tr.call(connectCtx, "initialize", params)
	if err != nil {
		return fmt.Errorf("mcp initialize: %w", err)
	}
	var initRes struct {
		ProtocolVersion string          `json:"protocolVersion"`
		ServerInfo      Info            `json:"serverInfo"`
		Capabilities    json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &initRes); err != nil {
		return fmt.Errorf("mcp initialize decode: %w", err)
	}
	expectedVersion := firstProtocolVersion(c.protocolVersion)
	if strings.TrimSpace(initRes.ProtocolVersion) != expectedVersion {
		return fmt.Errorf("mcp initialize negotiated unsupported protocol version %q (want %q)", initRes.ProtocolVersion, expectedVersion)
	}
	if !jsonObject(initRes.Capabilities) {
		return fmt.Errorf("mcp initialize response has invalid or missing capabilities")
	}
	if strings.TrimSpace(initRes.ServerInfo.Name) == "" || strings.TrimSpace(initRes.ServerInfo.Version) == "" {
		return fmt.Errorf("mcp initialize response requires serverInfo name and version")
	}
	if committer, ok := tr.(interface{ commitInitialize() error }); ok {
		if err := committer.commitInitialize(); err != nil {
			return fmt.Errorf("mcp initialize session: %w", err)
		}
	}

	// Per spec, the client confirms initialization with a notification.
	if err := tr.notify(connectCtx, "notifications/initialized", map[string]any{}); err != nil {
		return fmt.Errorf("mcp initialized notify: %w", err)
	}
	c.mu.Lock()
	if c.state != clientConnecting {
		c.mu.Unlock()
		return fmt.Errorf("mcp: client was closed during connect")
	}
	c.serverInfo = initRes.ServerInfo
	c.tr = tr
	c.state = clientConnected
	c.connectCancel = lifetimeCancel
	c.mu.Unlock()
	connected = true
	if c.serverEvents {
		if httpTr, ok := tr.(*streamableHTTPTransport); ok {
			go httpTr.listenEvents()
		}
	}
	return nil
}

func (c *Client) finishFailedConnect(cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	c.mu.Lock()
	if c.state == clientConnecting {
		c.state = clientDisconnected
		c.connectCancel = nil
	}
	c.mu.Unlock()
}

func firstProtocolVersion(value string) string {
	if strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return ProtocolVersion
}

func jsonObject(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	var value map[string]json.RawMessage
	return json.Unmarshal(raw, &value) == nil && value != nil
}

// ServerInfo returns the server identity reported during initialize.
func (c *Client) ServerInfo() Info {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverInfo
}

// ListTools enumerates the tools the server exposes (tools/list).
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	tr, err := c.connectedTransport()
	if err != nil {
		return nil, err
	}
	var tools []Tool
	seenCursors := map[string]struct{}{}
	cursor := ""
	for page := 0; page < maxMCPToolPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := tr.call(ctx, "tools/list", params)
		if err != nil {
			return nil, fmt.Errorf("mcp tools/list: %w", err)
		}
		pageTools, nextCursor, err := decodeToolsPage(raw)
		if err != nil {
			return nil, fmt.Errorf("mcp tools/list decode: %w", err)
		}
		if len(tools)+len(pageTools) > maxMCPTools {
			return nil, fmt.Errorf("mcp tools/list exceeds %d tools", maxMCPTools)
		}
		tools = append(tools, pageTools...)
		if nextCursor == "" {
			return tools, nil
		}
		if len(nextCursor) > maxMCPCursorSize {
			return nil, fmt.Errorf("mcp tools/list cursor exceeds %d bytes", maxMCPCursorSize)
		}
		if _, duplicate := seenCursors[nextCursor]; duplicate {
			return nil, fmt.Errorf("mcp tools/list returned a repeated cursor")
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
	}
	return nil, fmt.Errorf("mcp tools/list exceeds %d pages", maxMCPToolPages)
}

func decodeToolsPage(raw json.RawMessage) ([]Tool, string, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, "", fmt.Errorf("result must be an object")
	}
	rawTools, ok := fields["tools"]
	if !ok || len(bytes.TrimSpace(rawTools)) == 0 || bytes.TrimSpace(rawTools)[0] != '[' {
		return nil, "", fmt.Errorf("result requires a tools array")
	}
	var tools []Tool
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return nil, "", fmt.Errorf("tools: %w", err)
	}
	for i := range tools {
		if strings.TrimSpace(tools[i].Name) == "" {
			return nil, "", fmt.Errorf("tool %d has an empty name", i)
		}
	}
	var nextCursor string
	if rawCursor, ok := fields["nextCursor"]; ok {
		if err := json.Unmarshal(rawCursor, &nextCursor); err != nil {
			return nil, "", fmt.Errorf("nextCursor must be a string")
		}
	}
	return tools, nextCursor, nil
}

// CallTool invokes a tool by name with the given arguments (tools/call).
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (*CallToolResult, error) {
	return c.CallToolWithProgress(ctx, name, args, nil)
}

// CallToolWithProgress requests progress for this call only. The observer is
// serialized and bounded to four updates per second. Normal completion drains
// accepted updates for at most 500 ms; cancellation drops them immediately.
// An observer already running cannot be forcibly killed, so it must respect
// its caller's lifetime and never perform work after that lifetime ends.
// Servers may choose not to send progress; completion remains the RPC result.
func (c *Client) CallToolWithProgress(ctx context.Context, name string, args map[string]any, observer func(Progress)) (*CallToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tr, err := c.connectedTransport()
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	params := map[string]any{
		"name":      name,
		"arguments": args,
	}
	completed := false
	if observer != nil {
		c.mu.RLock()
		registry := c.progress
		c.mu.RUnlock()
		if registry == nil {
			return nil, fmt.Errorf("mcp progress is unavailable")
		}
		token, finish, err := registry.subscribeLifecycle(ctx, observer)
		if err != nil {
			return nil, err
		}
		defer func() { finish(completed) }()
		params["_meta"] = map[string]any{"progressToken": token}
	}
	raw, err := tr.call(ctx, "tools/call", params)
	if err != nil {
		return nil, fmt.Errorf("mcp tools/call %s: %w", name, err)
	}
	var res CallToolResult
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("mcp tools/call %s returned invalid UTF-8", name)
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("mcp tools/call %s decode: %w", name, err)
	}
	completed = true
	if res.IsError {
		return &res, fmt.Errorf("mcp tool %s returned error: %s", name, truncate(res.Text(), 300))
	}
	return &res, nil
}

func (c *Client) redactProgressMessage(message string) string {
	if c.sseURL != "" {
		message = redactHTTPError(message, c.sseURL, c.headers, "")
	}
	if c.streamableURL != "" {
		message = redactHTTPError(message, c.streamableURL, c.headers, "")
	}
	for _, entry := range c.env {
		key, value, ok := strings.Cut(entry, "=")
		if ok && value != "" && sensitiveEnvironmentKey(key) {
			message = strings.ReplaceAll(message, value, "[REDACTED]")
		}
	}
	return message
}

// Close tears down the SSE stream and releases resources.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		tr := c.tr
		cancel := c.connectCancel
		c.tr = nil
		c.connectCancel = nil
		c.state = clientClosed
		progress := c.progress
		c.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		progress.closeAll()
		if tr != nil {
			c.closeErr = tr.close()
		}
	})
	return c.closeErr
}

func (c *Client) connectedTransport() (transport, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.state == clientClosed {
		return nil, fmt.Errorf("mcp: client is closed")
	}
	if c.state != clientConnected || c.tr == nil {
		return nil, fmt.Errorf("mcp: not connected")
	}
	return c.tr, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
