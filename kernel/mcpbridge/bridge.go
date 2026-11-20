// Package mcpbridge connects to generic external MCP servers (stdio or SSE) and
// exposes their tools as agentloop.Tool, so x-bai's LLM tool-calling loop can
// invoke any MCP server (e.g. js-reverse-mcp for JS reversing) — not just the
// Burp-specific mapping in package burpmcp.
//
// Safety model:
//   - Tools are gated like native tools: a server marked active=true only runs
//     when the task scope allows active actions (the runner enforces this).
//   - URL/host-like arguments are checked against the task scope before being
//     forwarded. Opaque extension arguments remain subject to the configured
//     effects and approval policy rather than being guessed as safe.
package mcpbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"xbai/config"
	agentloop "xbai/harness"
	"xbai/llm"
	"xbai/mcp"
	policy "xbai/permission"
	models "xbai/scope"
)

// Manager owns lazily-connected MCP server sessions and the tool wrappers they
// expose. It is safe for concurrent use.
type Manager struct {
	servers    []config.MCPServerConfig
	storePath  string
	workingDir string
	mu         sync.Mutex
	conns      map[string]*conn
	closed     bool
	revision   uint64
}

func (m *Manager) Definition(name string) (config.MCPServerConfig, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.servers {
		if s.Name == name {
			return cloneServer(s), true
		}
	}
	return config.MCPServerConfig{}, false
}

type conn struct {
	listRevision uint64
	client       *mcp.Client
	tools        []agentloop.Tool
	raw          []mcp.Tool
	allowedRaw   map[string]bool
}

func (c *conn) close() error {
	if c == nil {
		return nil
	}
	if c.client == nil {
		return nil
	}
	return c.client.Close()
}

type ServerStatus struct {
	Name           string   `json:"name"`
	Enabled        bool     `json:"enabled"`
	Transport      string   `json:"transport"`
	Command        string   `json:"command,omitempty"`
	Args           []string `json:"args,omitempty"`
	URL            string   `json:"url,omitempty"`
	BearerTokenEnv string   `json:"bearer_token_env,omitempty"`
	Active         bool     `json:"active"`
	Connected      bool     `json:"connected"`
	Tools          int      `json:"tools"`
}

// NewManager builds a manager over the configured servers. It does not connect;
// connection happens lazily on the first EnsureTools call per server, so a
// server that is configured but never used (or fails to start) does not block
// startup.
func NewManager(servers []config.MCPServerConfig) *Manager {
	return &Manager{servers: dedupeServers(servers), conns: map[string]*conn{}}
}

const maxRuntimeServerFileBytes = 1 << 20

func LoadRuntimeServers(path string) ([]config.MCPServerConfig, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("mcp runtime file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("mcp runtime file is not regular")
	}
	if info.Size() > maxRuntimeServerFileBytes {
		return nil, fmt.Errorf("mcp runtime file exceeds %d bytes", maxRuntimeServerFileBytes)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		// Tighten legacy files in place when the current user owns them; never
		// proceed with a still-world-readable runtime definition.
		if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
			return nil, fmt.Errorf("mcp runtime file permissions are too broad (%#o): %w", info.Mode().Perm(), chmodErr)
		}
		info, err = os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("mcp runtime file permissions are too broad")
		}
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > maxRuntimeServerFileBytes {
		return nil, fmt.Errorf("mcp runtime file exceeds %d bytes", maxRuntimeServerFileBytes)
	}
	var out []config.MCPServerConfig
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if err := ValidateServers(out); err != nil {
		return nil, fmt.Errorf("validate mcp runtime servers: %w", err)
	}
	return cloneServers(out), nil
}

func MergeServers(base, runtime []config.MCPServerConfig) []config.MCPServerConfig {
	out := cloneServers(base)
	index := map[string]int{}
	for i, s := range out {
		index[strings.ToLower(serverKey(s))] = i
	}
	for _, s := range runtime {
		key := strings.ToLower(serverKey(s))
		if key == "" {
			continue
		}
		if i, ok := index[key]; ok {
			out[i] = cloneServer(s)
		} else {
			index[key] = len(out)
			out = append(out, cloneServer(s))
		}
	}
	return out
}

// ValidateServers applies the same fail-closed shape checks to static and
// runtime MCP definitions. Disabled stdio entries may omit their command, but
// HTTP entries always require a valid endpoint so they cannot become active
// with an ambiguous or unsafe target.
func ValidateServers(servers []config.MCPServerConfig) error {
	seen := make(map[string]struct{}, len(servers))
	for i, server := range servers {
		name := strings.TrimSpace(server.Name)
		if name == "" {
			return fmt.Errorf("server %d has empty name", i)
		}
		if len(name) > 128 || strings.ContainsAny(name, "/\\") || containsControl(name) {
			return fmt.Errorf("server %q name contains invalid characters or is too long", name)
		}
		nameKey := strings.ToLower(name)
		if _, exists := seen[nameKey]; exists {
			return fmt.Errorf("duplicate server name %q", name)
		}
		seen[nameKey] = struct{}{}
		transport := normalizeTransport(server.Transport)
		if transport != "stdio" && transport != "sse" && transport != "streamable_http" {
			return fmt.Errorf("server %q transport must be stdio, sse, or streamable_http", name)
		}
		tokenEnv := strings.TrimSpace(server.BearerTokenEnv)
		if tokenEnv != "" && !validEnvKey(tokenEnv) {
			return fmt.Errorf("server %q has an invalid bearer token environment variable", name)
		}
		switch transport {
		case "stdio":
			if tokenEnv != "" {
				return fmt.Errorf("server %q stdio transport does not support bearer_token_env", name)
			}
			if strings.TrimSpace(server.URL) != "" {
				return fmt.Errorf("server %q stdio transport does not accept url", name)
			}
		case "sse", "streamable_http":
			if strings.TrimSpace(server.Command) != "" || len(server.Args) > 0 || len(server.Env) > 0 {
				return fmt.Errorf("server %q %s transport does not accept command, args, or env", name, transport)
			}
			if err := validateHTTPURL(server.URL); err != nil {
				return fmt.Errorf("server %q: %w", name, err)
			}
			if tokenEnv != "" && !bearerEndpointAllowed(server.URL) {
				return fmt.Errorf("server %q bearer authentication requires https or a loopback HTTP endpoint", name)
			}
		}
		if server.Enabled {
			switch transport {
			case "stdio":
				if strings.TrimSpace(server.Command) == "" || strings.ContainsAny(server.Command, "\x00\r\n") {
					return fmt.Errorf("server %q enabled stdio server requires command", name)
				}
			}
		}
		if len(server.Args) > 64 || len(server.Env) > 64 || len(server.ToolAllow) > 256 || len(server.ToolDeny) > 256 || len(server.Effects) > 16 {
			return fmt.Errorf("server %q has too many configuration entries", name)
		}
		for _, arg := range server.Args {
			if len(arg) > 16<<10 || strings.ContainsAny(arg, "\x00\r\n") {
				return fmt.Errorf("server %q has an invalid argument", name)
			}
		}
		for _, rawEnv := range server.Env {
			key, value, ok := strings.Cut(rawEnv, "=")
			if !ok || !validEnvKey(key) || strings.ContainsAny(value, "\x00\r\n") || len(rawEnv) > 64<<10 {
				return fmt.Errorf("server %q has an invalid env entry", name)
			}
		}
		if _, invalid := strictConfiguredEffects(server.Effects); invalid {
			return fmt.Errorf("server %q has an invalid effect", name)
		}
	}
	return nil
}

func containsControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validEnvKey(key string) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	for i, r := range key {
		if i == 0 && !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_') {
			return false
		}
		if i > 0 && !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

func normalizeTransport(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "stdio":
		return "stdio"
	case "sse":
		return "sse"
	case "http", "streamable_http", "streamable-http":
		return "streamable_http"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func networkTransport(raw string) bool {
	switch normalizeTransport(raw) {
	case "sse", "streamable_http":
		return true
	default:
		return false
	}
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" {
		return fmt.Errorf("HTTP endpoint URL is invalid")
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("HTTP endpoint URL must use http or https")
	}
	if u.User != nil {
		return fmt.Errorf("HTTP endpoint URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("HTTP endpoint URL must not contain a query; use environment-backed headers for credentials")
	}
	if u.Fragment != "" {
		return fmt.Errorf("HTTP endpoint URL must not contain a fragment")
	}
	return nil
}

func bearerEndpointAllowed(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

const maxBearerTokenBytes = 8 << 10

func validBearerToken(token string) bool {
	if token == "" || len(token) > maxBearerTokenBytes {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return false
		}
	}
	return true
}

func strictConfiguredEffects(raw []string) (policy.Effects, bool) {
	for _, value := range raw {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "read", "write", "exec", "network", "git_remote", "destructive", "unknown":
		case "":
			return nil, true
		default:
			return nil, true
		}
	}
	return configuredEffects(raw), false
}

func cloneServer(s config.MCPServerConfig) config.MCPServerConfig {
	out := s
	if s.OAuth != nil {
		o := *s.OAuth
		o.Scopes = append([]string(nil), o.Scopes...)
		out.OAuth = &o
	}
	out.Name = strings.TrimSpace(s.Name)
	out.Transport = normalizeTransport(s.Transport)
	out.Command = strings.TrimSpace(s.Command)
	out.URL = strings.TrimSpace(s.URL)
	out.BearerTokenEnv = strings.TrimSpace(s.BearerTokenEnv)
	out.Args = append([]string(nil), s.Args...)
	out.Env = append([]string(nil), s.Env...)
	out.ToolAllow = append([]string(nil), s.ToolAllow...)
	out.ToolDeny = append([]string(nil), s.ToolDeny...)
	out.Effects = append([]string(nil), s.Effects...)
	return out
}

func cloneServers(servers []config.MCPServerConfig) []config.MCPServerConfig {
	out := make([]config.MCPServerConfig, 0, len(servers))
	for _, server := range servers {
		out = append(out, cloneServer(server))
	}
	return out
}

func dedupeServers(servers []config.MCPServerConfig) []config.MCPServerConfig {
	out := make([]config.MCPServerConfig, 0, len(servers))
	indexes := make(map[string]int, len(servers))
	for _, server := range servers {
		key := strings.ToLower(serverKey(server))
		if key == "" {
			continue
		}
		if index, ok := indexes[key]; ok {
			out[index] = cloneServer(server)
			continue
		}
		indexes[key] = len(out)
		out = append(out, cloneServer(server))
	}
	return out
}

func (m *Manager) SetStorePath(path string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.storePath = strings.TrimSpace(path)
}

// SetWorkingDir makes relative stdio commands resolve from the selected
// workspace rather than from the caller's process directory.
func (m *Manager) SetWorkingDir(path string) {
	if m == nil {
		return
	}
	path = strings.TrimSpace(path)
	m.mu.Lock()
	if m.workingDir == path {
		m.mu.Unlock()
		return
	}
	m.workingDir = path
	m.revision++
	connections := make([]*conn, 0, len(m.conns))
	for _, c := range m.conns {
		connections = append(connections, c)
	}
	m.conns = map[string]*conn{}
	m.mu.Unlock()
	for _, c := range connections {
		_ = c.close()
	}
}

func (m *Manager) List() []ServerStatus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ServerStatus, 0, len(m.servers))
	for _, s := range m.servers {
		key := serverKey(s)
		c := m.conns[key]
		st := ServerStatus{
			Name:           key,
			Enabled:        s.Enabled,
			Transport:      normalizeTransport(s.Transport),
			Command:        redactServerText(s.Command),
			Args:           redactServerArgs(s.Args),
			URL:            redactServerURL(s.URL),
			BearerTokenEnv: strings.TrimSpace(s.BearerTokenEnv),
			Active:         s.Active,
			Connected:      c != nil && c.client != nil,
		}
		if c != nil {
			st.Tools = len(c.tools)
		}
		out = append(out, st)
	}
	return out
}

func (m *Manager) Upsert(s config.MCPServerConfig) error {
	if m == nil {
		return fmt.Errorf("mcp manager is nil")
	}
	if err := ValidateServers([]config.MCPServerConfig{s}); err != nil {
		return err
	}
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("mcp server name required")
	}
	s = cloneServer(s)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("mcp manager is closed")
	}
	key := serverKey(s)
	for i, old := range m.servers {
		if strings.EqualFold(serverKey(old), key) {
			oldKey := serverKey(old)
			m.servers[i] = cloneServer(s)
			m.revision++
			oldConn := m.conns[oldKey]
			delete(m.conns, oldKey)
			err := m.saveLocked()
			m.mu.Unlock()
			_ = oldConn.close()
			return err
		}
	}
	m.servers = append(m.servers, cloneServer(s))
	m.revision++
	err := m.saveLocked()
	m.mu.Unlock()
	return err
}

func (m *Manager) SetEnabled(name string, enabled bool) error {
	if m == nil {
		return fmt.Errorf("mcp manager is nil")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("mcp manager is closed")
	}
	name = strings.TrimSpace(name)
	for i, s := range m.servers {
		if !strings.EqualFold(serverKey(s), name) {
			continue
		}
		candidate := cloneServer(s)
		candidate.Enabled = enabled
		if err := ValidateServers([]config.MCPServerConfig{candidate}); err != nil {
			m.mu.Unlock()
			return err
		}
		serverName := serverKey(s)
		m.servers[i].Enabled = enabled
		m.revision++
		var oldConn *conn
		if !enabled {
			oldConn = m.conns[serverName]
			delete(m.conns, serverName)
		}
		err := m.saveLocked()
		m.mu.Unlock()
		_ = oldConn.close()
		return err
	}
	m.mu.Unlock()
	return fmt.Errorf("mcp server %q not found", name)
}

func (m *Manager) saveLocked() error {
	if strings.TrimSpace(m.storePath) == "" {
		return nil
	}
	dir := filepath.Dir(m.storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	b, err := json.MarshalIndent(m.servers, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".mcp_servers-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(b); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.storePath); err != nil {
		// Windows cannot replace an existing file with Rename. Removing the old
		// target is the narrowest fallback after the complete temp file is closed.
		if runtime.GOOS == "windows" {
			if removeErr := os.Remove(m.storePath); removeErr == nil || os.IsNotExist(removeErr) {
				if retryErr := os.Rename(tmp, m.storePath); retryErr == nil {
					_ = os.Chmod(m.storePath, 0o600)
					return nil
				}
			}
		}
		return err
	}
	_ = os.Chmod(m.storePath, 0o600)
	return nil
}

func (m *Manager) Restart(ctx context.Context, name string) ([]llm.ToolSpec, error) {
	if m == nil {
		return nil, fmt.Errorf("mcp manager is nil")
	}
	name = strings.TrimSpace(name)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("mcp manager is closed")
	}
	var target *config.MCPServerConfig
	for i := range m.servers {
		if strings.EqualFold(serverKey(m.servers[i]), name) {
			copy := cloneServer(m.servers[i])
			target = &copy
			break
		}
	}
	revision := m.revision
	m.mu.Unlock()
	if target == nil {
		return nil, fmt.Errorf("mcp server %q not found", name)
	}
	if !target.Enabled {
		return nil, fmt.Errorf("mcp server %q disabled", name)
	}
	return m.restartExact(ctx, *target, revision)
}

func (m *Manager) restartExact(ctx context.Context, target config.MCPServerConfig, revision uint64) ([]llm.ToolSpec, error) {
	serverName := serverKey(target)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("mcp manager is closed")
	}
	if m.revision != revision {
		m.mu.Unlock()
		return nil, fmt.Errorf("mcp server %q configuration changed; retry", serverName)
	}
	oldConn := m.conns[serverName]
	delete(m.conns, serverName)
	m.mu.Unlock()
	_ = oldConn.close()

	c, err := m.connect(ctx, target)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed || m.revision != revision {
		changed := m.revision != revision
		m.mu.Unlock()
		_ = c.close()
		if changed {
			return nil, fmt.Errorf("mcp server %q configuration changed during restart; retry", serverName)
		}
		return nil, fmt.Errorf("mcp manager is closed")
	}
	var redundant *conn
	if existing := m.conns[serverName]; existing != nil {
		redundant = c
		c = existing
	} else {
		m.conns[serverName] = c
	}
	m.mu.Unlock()
	_ = redundant.close()
	return toolSpecs(c.tools), nil
}

// RestartApproved restarts one server after applying the same startup approval
// used by EnsureToolsApproved. It is intended for an explicit `mcp test` or
// operator action, never for implicit registry construction.
func (m *Manager) RestartApproved(ctx context.Context, name string, approver policy.Approver) ([]llm.ToolSpec, error) {
	if m == nil {
		return nil, fmt.Errorf("mcp manager is nil")
	}
	name = strings.TrimSpace(name)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("mcp manager is closed")
	}
	var target *config.MCPServerConfig
	for i := range m.servers {
		if strings.EqualFold(serverKey(m.servers[i]), name) {
			copy := cloneServer(m.servers[i])
			target = &copy
			name = serverKey(copy)
			break
		}
	}
	revision := m.revision
	m.mu.Unlock()
	if target == nil {
		return nil, fmt.Errorf("mcp server %q not found", name)
	}
	if !target.Enabled {
		return nil, fmt.Errorf("mcp server %q disabled", name)
	}
	if approver == nil {
		approver = policy.DefaultApprover()
	}
	decision, err := approver.Approve(ctx, startupApprovalRequest(*target, true))
	if err != nil {
		return nil, err
	}
	if !decision.Allowed {
		return nil, fmt.Errorf("startup approval denied: %s", firstNonEmpty(decision.Reason, "denied"))
	}
	return m.restartExact(ctx, *target, revision)
}

func (m *Manager) Tools(ctx context.Context, name string) ([]llm.ToolSpec, error) {
	c, err := m.ensureOne(ctx, name)
	if err != nil {
		return nil, err
	}
	return toolSpecs(c.tools), nil
}

func (m *Manager) RegisteredToolNames(name string) []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.conns[strings.TrimSpace(name)]
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.tools))
	for _, tool := range c.tools {
		if tool == nil {
			continue
		}
		if name := strings.TrimSpace(tool.Spec().Name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func (m *Manager) CallTool(ctx context.Context, serverName, rawTool string, args map[string]any, scope models.Scope) (string, error) {
	c, err := m.ensureOne(ctx, serverName)
	if err != nil {
		return "", err
	}
	rawTool = strings.TrimSpace(rawTool)
	if rawTool == "" {
		return "", fmt.Errorf("tool name required")
	}
	if c.client.ToolsRevision() != c.listRevision {
		return "", fmt.Errorf("MCP tool list changed; refresh tools before invocation")
	}
	if !c.allowedRaw[rawTool] {
		return "", fmt.Errorf("mcp tool %q is not allowed for server %q", rawTool, serverName)
	}
	if err := mcpArgumentsInScope(args, scope); err != nil {
		return "", err
	}
	res, err := c.client.CallTool(ctx, rawTool, args)
	if err != nil {
		if res != nil && len(res.Content) > 0 {
			return safeMCPToolText(res.Text())
		}
		return "", err
	}
	return safeMCPToolText(res.Text())
}

func (m *Manager) ensureOne(ctx context.Context, name string) (*conn, error) {
	if m == nil {
		return nil, fmt.Errorf("mcp manager is nil")
	}
	name = strings.TrimSpace(name)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("mcp manager is closed")
	}
	for _, s := range m.servers {
		if !strings.EqualFold(serverKey(s), name) {
			continue
		}
		if !s.Enabled {
			m.mu.Unlock()
			return nil, fmt.Errorf("mcp server %q disabled", name)
		}
		serverName := serverKey(s)
		if c := m.conns[serverName]; c != nil {
			m.mu.Unlock()
			return c, nil
		}
		copy := cloneServer(s)
		revision := m.revision
		m.mu.Unlock()
		c, err := m.connect(ctx, copy)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		if m.closed || m.revision != revision {
			changed := m.revision != revision
			m.mu.Unlock()
			_ = c.close()
			if changed {
				return nil, fmt.Errorf("mcp server %q configuration changed during startup; retry", serverName)
			}
			return nil, fmt.Errorf("mcp manager is closed")
		}
		var redundant *conn
		if existing := m.conns[serverName]; existing != nil {
			redundant = c
			c = existing
		} else {
			m.conns[serverName] = c
		}
		m.mu.Unlock()
		_ = redundant.close()
		return c, nil
	}
	m.mu.Unlock()
	return nil, fmt.Errorf("mcp server %q not found", name)
}

func (m *Manager) connect(ctx context.Context, server config.MCPServerConfig) (*conn, error) {
	m.mu.Lock()
	workingDir := m.workingDir
	m.mu.Unlock()
	return connect(ctx, server, workingDir)
}

// Configured reports whether any enabled server is present.
func (m *Manager) Configured() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	for _, s := range m.servers {
		if s.Enabled {
			return true
		}
	}
	return false
}

// EnsureTools connects every enabled, not-yet-connected server and returns all
// tool wrappers plus human-readable warnings for servers that failed (so the
// caller can surface them without aborting the run). Connections are cached and
// reused across runs.
func (m *Manager) EnsureTools(ctx context.Context) ([]agentloop.Tool, []string) {
	return m.ensureTools(ctx, nil, false, false)
}

// EnsureToolsApproved is the startup-gated variant used by the CLI. Starting
// an MCP stdio process is an exec effect and opening an HTTP connection is a
// network effect, so both require the same approval policy as ordinary calls.
func (m *Manager) EnsureToolsApproved(ctx context.Context, approver policy.Approver) ([]agentloop.Tool, []string) {
	return m.ensureTools(ctx, approver, false, true)
}

// EnsureToolsApprovedTrusted is used when the operator explicitly opted into
// MCP for the current command (for example with --mcp). It still runs through
// the selected approver, but does not add the conservative unknown startup
// effect that intentionally blocks implicit project configuration in auto mode.
func (m *Manager) EnsureToolsApprovedTrusted(ctx context.Context, approver policy.Approver) ([]agentloop.Tool, []string) {
	return m.ensureTools(ctx, approver, true, true)
}

func (m *Manager) ensureTools(ctx context.Context, approver policy.Approver, trustedStartup, requireApproval bool) ([]agentloop.Tool, []string) {
	if m == nil {
		return nil, nil
	}
	if requireApproval && approver == nil {
		approver = policy.DefaultApprover()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, []string{"MCP manager is closed"}
	}
	servers := cloneServers(m.servers)
	revision := m.revision
	m.mu.Unlock()
	var all []agentloop.Tool
	var warns []string
	for _, s := range servers {
		if !s.Enabled {
			continue
		}
		key := serverKey(s)
		m.mu.Lock()
		if m.closed || m.revision != revision {
			closed := m.closed
			m.mu.Unlock()
			if closed {
				warns = append(warns, "MCP manager is closed")
			} else {
				warns = append(warns, "MCP configuration changed during startup; retry")
			}
			break
		}
		c := m.conns[key]
		m.mu.Unlock()
		if c == nil {
			if requireApproval {
				decision, err := approver.Approve(ctx, startupApprovalRequest(s, trustedStartup))
				if err != nil || !decision.Allowed {
					reason := decision.Reason
					if err != nil {
						reason = err.Error()
					}
					if strings.TrimSpace(reason) == "" {
						reason = "startup approval denied"
					}
					warns = append(warns, fmt.Sprintf("%s: %s", safeServerLabel(s), reason))
					continue
				}
			}
			m.mu.Lock()
			stale := m.closed || m.revision != revision
			m.mu.Unlock()
			if stale {
				warns = append(warns, fmt.Sprintf("%s: MCP configuration changed during approval; retry", safeServerLabel(s)))
				break
			}
			built, err := m.connect(ctx, s)
			if err != nil {
				warns = append(warns, fmt.Sprintf("%s: %v", safeServerLabel(s), err))
				continue
			}
			m.mu.Lock()
			if m.closed || m.revision != revision {
				changed := m.revision != revision
				m.mu.Unlock()
				_ = built.close()
				if changed {
					warns = append(warns, fmt.Sprintf("%s: MCP configuration changed during startup; retry", safeServerLabel(s)))
				} else {
					warns = append(warns, fmt.Sprintf("%s: MCP manager is closed", safeServerLabel(s)))
				}
				continue
			}
			var redundant *conn
			if existing := m.conns[key]; existing != nil {
				c = existing
				redundant = built
			} else {
				m.conns[key] = built
				c = built
			}
			m.mu.Unlock()
			_ = redundant.close()
		}
		if c.listRevision != c.client.ToolsRevision() {
			listCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			capturedRevision := c.client.ToolsRevision()
			raw, err := c.client.ListTools(listCtx)
			cancel()
			if err != nil {
				warns = append(warns, fmt.Sprintf("%s: changed tool list refresh failed", safeServerLabel(s)))
				continue
			}
			updated := buildConnection(c.client, s, raw, c.allowedRaw, capturedRevision)
			m.mu.Lock()
			if m.conns[key] == c && m.revision == revision && !m.closed {
				m.conns[key] = updated
				c = updated
			}
			m.mu.Unlock()
		}
		all = append(all, c.tools...)
	}
	return all, warns
}

func startupApprovalRequest(s config.MCPServerConfig, trusted bool) policy.ApprovalRequest {
	effects := policy.Effects(nil)
	if !trusted {
		effects = append(effects, policy.EffectUnknown)
	}
	if networkTransport(s.Transport) {
		effects = append(effects, policy.EffectNetwork)
	} else {
		effects = append(effects, policy.EffectExec)
	}
	args := map[string]any{"transport": normalizeTransport(s.Transport), "name": s.Name}
	if networkTransport(s.Transport) {
		args["url"] = redactServerURL(s.URL)
		if tokenEnv := strings.TrimSpace(s.BearerTokenEnv); tokenEnv != "" {
			args["bearer_token_env"] = tokenEnv
		}
	} else {
		args["command"] = s.Command
		args["args"] = redactServerArgs(s.Args)
	}
	b, _ := json.Marshal(args)
	return policy.ApprovalRequest{Tool: "mcp_server_start:" + strings.TrimSpace(s.Name), Args: string(b), Effects: effects, Risk: policy.AssessRisk(effects)}
}

// Close tears down all connected sessions (kills stdio child processes).
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	connections := make([]*conn, 0, len(m.conns))
	for _, c := range m.conns {
		connections = append(connections, c)
	}
	m.conns = map[string]*conn{}
	m.mu.Unlock()
	var firstErr error
	for _, c := range connections {
		if err := c.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func connect(ctx context.Context, s config.MCPServerConfig, workingDir ...string) (*conn, error) {
	var client *mcp.Client
	transport := normalizeTransport(s.Transport)
	opts := []mcp.Option{mcp.WithClientInfo("x-bai", "0.1.0"), mcp.WithServerEvents(true)}
	if s.OAuth != nil {
		if transport != "streamable_http" || !networkTransport(transport) || s.BearerTokenEnv != "" || s.OAuth.TokenFile == "" || s.OAuth.ClientID == "" {
			return nil, fmt.Errorf("MCP OAuth requires HTTP, client_id, token_file and no bearer_token_env")
		}
		opts = append(opts, mcp.WithHTTPClient(&http.Client{Transport: &mcp.OAuthTransport{Resource: s.URL, ClientID: s.OAuth.ClientID, TokenFile: s.OAuth.TokenFile}}))
	}
	if tokenEnv := strings.TrimSpace(s.BearerTokenEnv); tokenEnv != "" {
		if !networkTransport(transport) {
			return nil, fmt.Errorf("stdio transport does not support bearer_token_env")
		}
		token, ok := os.LookupEnv(tokenEnv)
		if !ok || token == "" {
			return nil, fmt.Errorf("MCP bearer token environment variable %s is unset or empty", tokenEnv)
		}
		if !validBearerToken(token) {
			return nil, fmt.Errorf("MCP bearer token environment variable %s contains an invalid token", tokenEnv)
		}
		if !bearerEndpointAllowed(s.URL) {
			return nil, fmt.Errorf("MCP bearer token environment variable %s requires https or a loopback HTTP endpoint", tokenEnv)
		}
		opts = append(opts, mcp.WithHeaders(map[string]string{"Authorization": "Bearer " + token}))
	}
	switch transport {
	case "stdio":
		if strings.TrimSpace(s.Command) == "" {
			return nil, fmt.Errorf("stdio transport requires command")
		}
		if len(workingDir) > 0 {
			opts = append(opts, mcp.WithWorkingDir(workingDir[0]))
		}
		client = mcp.NewStdio(s.Command, s.Args, s.Env, opts...)
	case "sse":
		if strings.TrimSpace(s.URL) == "" {
			return nil, fmt.Errorf("sse transport requires url")
		}
		client = mcp.New(s.URL, opts...)
	case "streamable_http":
		if strings.TrimSpace(s.URL) == "" {
			return nil, fmt.Errorf("streamable_http transport requires url")
		}
		client = mcp.NewStreamableHTTP(s.URL, opts...)
	default:
		return nil, fmt.Errorf("unknown transport %q (use stdio|sse|streamable_http)", s.Transport)
	}
	if err := client.Connect(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	listCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	capturedRevision := client.ToolsRevision()
	raw, err := client.ListTools(listCtx)
	cancel()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return buildConnection(client, s, raw, nil, capturedRevision), nil
}

func buildConnection(client *mcp.Client, s config.MCPServerConfig, raw []mcp.Tool, previous map[string]bool, revision uint64) *conn {
	allow := toSet(s.ToolAllow)
	deny := toSet(s.ToolDeny)
	used := map[string]bool{}
	allowedRaw := map[string]bool{}
	var tools []agentloop.Tool
	for _, rt := range raw {
		if previous != nil && len(allow) == 0 && !previous[rt.Name] {
			continue
		}
		if len(allow) > 0 && !allow[rt.Name] {
			continue
		}
		if deny[rt.Name] {
			continue
		}
		allowedRaw[rt.Name] = true
		tools = append(tools, &bridgedTool{
			client:       client,
			listRevision: revision,
			name:         exposedName(s.Name, rt.Name, used),
			rawName:      rt.Name,
			desc:         descFor(s, rt),
			params:       schemaFor(rt.InputSchema),
			active:       s.Active,
			effects:      configuredEffects(s.Effects),
		})
	}
	return &conn{listRevision: revision, client: client, tools: tools, raw: raw, allowedRaw: allowedRaw}
}

func configuredEffects(raw []string) policy.Effects {
	var effects policy.Effects
	invalid := false
	for _, value := range raw {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case string(policy.EffectRead):
			effects = append(effects, policy.EffectRead)
		case string(policy.EffectWrite):
			effects = append(effects, policy.EffectWrite)
		case string(policy.EffectExec):
			effects = append(effects, policy.EffectExec)
		case string(policy.EffectNetwork):
			effects = append(effects, policy.EffectNetwork)
		case string(policy.EffectGitRemote):
			effects = append(effects, policy.EffectGitRemote)
		case string(policy.EffectDestructive):
			effects = append(effects, policy.EffectDestructive)
		case string(policy.EffectUnknown):
			effects = append(effects, policy.EffectUnknown)
		case "":
			invalid = true
		default:
			invalid = true
		}
	}
	if invalid {
		effects = append(effects, policy.EffectUnknown)
	}
	if len(effects) == 0 {
		return policy.Effects{policy.EffectUnknown}
	}
	return effects.Normalize()
}

func toolSpecs(tools []agentloop.Tool) []llm.ToolSpec {
	out := make([]llm.ToolSpec, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Spec())
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// bridgedTool adapts one MCP server tool to the agentloop.Tool interface.
type bridgedTool struct {
	listRevision uint64
	client       *mcp.Client
	name         string
	rawName      string
	desc         string
	params       map[string]any
	active       bool
	effects      policy.Effects
}

func (t *bridgedTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: t.name, Description: t.desc, Parameters: t.params}
}

func (t *bridgedTool) Active() bool { return t.active }

func (t *bridgedTool) Effects() policy.Effects {
	if len(t.effects) == 0 {
		return policy.Effects{policy.EffectUnknown}
	}
	return append(policy.Effects(nil), t.effects...)
}

func (t *bridgedTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	if t.client.ToolsRevision() != t.listRevision {
		return "", fmt.Errorf("MCP tool list changed; refresh tools before invocation")
	}
	var m map[string]any
	if s := strings.TrimSpace(args); s != "" {
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	if err := mcpArgumentsInScope(m, scope); err != nil {
		return "", err
	}
	res, err := t.client.CallTool(ctx, t.rawName, m)
	if err != nil {
		// A tool-level error (isError=true) still carries content; surface that
		// text to the model so it can adapt instead of treating it as fatal.
		if res != nil && len(res.Content) > 0 {
			return safeMCPToolText(res.Text())
		}
		return "", err
	}
	return safeMCPToolText(res.Text())
}

const maxMCPToolOutputBytes = 4 << 20

func safeMCPToolText(value string) (string, error) {
	if len(value) > maxMCPToolOutputBytes {
		return "", fmt.Errorf("mcp tool output exceeds %d bytes", maxMCPToolOutputBytes)
	}
	return policy.RedactText(value), nil
}

// mcpArgumentsInScope conservatively checks URL/host-like fields in an
// extension's arbitrary JSON schema. A bridged tool cannot claim network
// safety merely because its server metadata says "read"; explicit task scope
// is required whenever an HTTP(S) target is present.
func mcpArgumentsInScope(value any, scope models.Scope) error {
	var walk func(any, string) error
	walk = func(current any, key string) error {
		switch item := current.(type) {
		case map[string]any:
			for k, v := range item {
				if err := validateEmbeddedMCPNetworkTargets(k, scope); err != nil {
					return err
				}
				if err := walk(v, k); err != nil {
					return err
				}
			}
		case []any:
			for _, v := range item {
				if err := walk(v, key); err != nil {
					return err
				}
			}
		case string:
			name := strings.ToLower(strings.TrimSpace(key))
			raw := strings.TrimSpace(item)
			if err := validateEmbeddedMCPNetworkTargets(raw, scope); err != nil {
				return err
			}
			parsed, err := url.Parse(raw)
			absoluteHTTP := err == nil && parsed != nil && (strings.EqualFold(parsed.Scheme, "http") || strings.EqualFold(parsed.Scheme, "https"))
			if absoluteHTTP || mcpHostKey(name) {
				candidate := raw
				if !absoluteHTTP {
					if ip := net.ParseIP(raw); ip != nil && strings.Contains(raw, ":") {
						candidate = "http://[" + raw + "]"
					} else {
						candidate = "http://" + raw
					}
				}
				parsedCandidate, parseErr := url.Parse(candidate)
				if parseErr != nil || parsedCandidate == nil || parsedCandidate.Host == "" {
					return fmt.Errorf("mcp network target is invalid")
				}
				if parsedCandidate.User != nil {
					return fmt.Errorf("mcp network target must not contain embedded credentials")
				}
				if _, ok := agentloop.URLInScope(candidate, scope); !ok {
					return fmt.Errorf("mcp network target is outside the authorized scope: %s", redactURLForError(candidate))
				}
			}
		}
		return nil
	}
	return walk(value, "")
}

var (
	mcpEmbeddedURLPattern = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	mcpHTTPHostPattern    = regexp.MustCompile(`(?im)^(?:host|:authority)[ \t]*:[ \t]*([^\s]+)[ \t]*\r?$`)
	mcpConnectLinePattern = regexp.MustCompile(`(?im)^CONNECT[ \t]+([^\s]+)[ \t]+HTTP/[0-9.]+[ \t]*\r?$`)
)

func validateEmbeddedMCPNetworkTargets(raw string, scope models.Scope) error {
	for _, candidate := range mcpEmbeddedURLPattern.FindAllString(raw, -1) {
		candidate = strings.TrimRight(candidate, ".,;:!?)]}")
		if _, ok := agentloop.URLInScope(candidate, scope); !ok {
			return fmt.Errorf("mcp embedded network target is outside the authorized scope: %s", redactURLForError(candidate))
		}
	}
	for _, pattern := range []*regexp.Regexp{mcpHTTPHostPattern, mcpConnectLinePattern} {
		for _, match := range pattern.FindAllStringSubmatch(raw, -1) {
			if len(match) != 2 {
				continue
			}
			host := strings.TrimSpace(match[1])
			candidate := "http://" + host
			if parsed, err := url.Parse(candidate); err != nil || parsed == nil || parsed.Host == "" || parsed.User != nil {
				return fmt.Errorf("mcp embedded network target is invalid")
			}
			if _, ok := agentloop.URLInScope(candidate, scope); !ok {
				return fmt.Errorf("mcp embedded network target is outside the authorized scope: %s", redactURLForError(candidate))
			}
		}
	}
	return nil
}

func mcpHostKey(key string) bool {
	return key == "host" || key == "hostname" || key == "domain" || key == "target" || key == "address" || key == "ip" ||
		strings.HasSuffix(key, "_host") || strings.HasSuffix(key, "_hostname") || strings.HasSuffix(key, "_domain") || strings.HasSuffix(key, "_target") || strings.HasSuffix(key, "_address") || strings.HasSuffix(key, "_ip") ||
		strings.HasSuffix(key, "host") || strings.HasSuffix(key, "hostname") || strings.HasSuffix(key, "domain")
}

func redactURLForError(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return "[invalid-url]"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}

func serverKey(s config.MCPServerConfig) string {
	if n := strings.TrimSpace(s.Name); n != "" {
		return n
	}
	return serverLabel(s)
}

func serverLabel(s config.MCPServerConfig) string {
	if n := strings.TrimSpace(s.Name); n != "" {
		return n
	}
	if c := strings.TrimSpace(s.Command); c != "" {
		return c
	}
	return strings.TrimSpace(s.URL)
}

func redactServerURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return "[invalid-url]"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}

func redactServerText(raw string) string {
	return strings.TrimSpace(policy.RedactText(raw))
}

func safeServerLabel(s config.MCPServerConfig) string {
	if n := strings.TrimSpace(s.Name); n != "" {
		return n
	}
	if c := strings.TrimSpace(s.Command); c != "" {
		return redactServerText(c)
	}
	return redactServerURL(s.URL)
}

func redactServerArgs(args []string) []string {
	return policy.RedactArgumentList(args)
}

func descFor(s config.MCPServerConfig, t mcp.Tool) string {
	d := strings.TrimSpace(t.Description)
	if d == "" {
		d = "External MCP tool " + t.Name
	}
	if n := strings.TrimSpace(s.Name); n != "" {
		d = "[" + n + "] " + d
	}
	return d
}

func schemaFor(raw json.RawMessage) map[string]any {
	if len(raw) > 0 {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err == nil && m != nil {
			if _, ok := m["type"]; !ok {
				m["type"] = "object"
			}
			return m
		}
	}
	return map[string]any{"type": "object", "properties": map[string]any{}}
}

func toSet(in []string) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out[v] = true
		}
	}
	return out
}

// exposedName builds an OpenAI-safe function name (prefixed with the server name
// to avoid collisions across servers and with native tools) and de-duplicates
// within a server.
func exposedName(serverName, raw string, used map[string]bool) string {
	base := sanitize(raw)
	if p := sanitize(serverName); p != "" {
		base = p + "_" + base
	}
	if base == "" {
		base = "tool"
	}
	if len(base) > 64 {
		base = base[:64]
	}
	name := base
	for i := 2; used[name]; i++ {
		suffix := fmt.Sprintf("_%d", i)
		if len(base)+len(suffix) > 64 {
			name = base[:64-len(suffix)] + suffix
		} else {
			name = base + suffix
		}
	}
	used[name] = true
	return name
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "_-")
}
