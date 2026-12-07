package agentcore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	agentloop "xbai/harness"
	"xbai/internal/process"
	"xbai/llm"
	models "xbai/scope"
)

const (
	maxLSPMessageBytes    = 8 << 20
	maxLSPHeaderLineBytes = 8 << 10
	maxLSPHeaderBytes     = 32 << 10
	maxLSPHeaderLines     = 64
	maxLSPDocumentBytes   = 4 << 20
)

func RegisterLSPTools(reg *agentloop.Registry, root string, owners ...string) {
	owner := ""
	if len(owners) > 0 {
		owner = strings.TrimSpace(owners[0])
	}
	base := workspaceTool{Root: root, Owner: owner}
	reg.Register(&LSPRequestTool{workspaceTool: base})
	reg.Register(&LSPSessionStartTool{workspaceTool: base})
	reg.Register(&LSPSessionRequestTool{Owner: owner})
	reg.Register(&LSPSessionStopTool{Owner: owner})
	reg.Register(&LSPSessionListTool{Owner: owner})
}

type LSPRequestTool struct{ workspaceTool }
type LSPSessionStartTool struct{ workspaceTool }
type LSPSessionRequestTool struct{ Owner string }
type LSPSessionStopTool struct{ Owner string }
type LSPSessionListTool struct{ Owner string }

func (t *LSPRequestTool) Active() bool { return false }
func (t *LSPSessionStartTool) Active() bool {
	return false
}
func (t *LSPSessionRequestTool) Active() bool { return false }
func (t *LSPSessionStopTool) Active() bool    { return false }
func (t *LSPSessionListTool) Active() bool    { return false }

var lspSessions = &lspSessionRegistry{items: map[string]*lspSession{}}

type lspSessionRegistry struct {
	mu    sync.Mutex
	items map[string]*lspSession
}

type lspSession struct {
	Owner     string    `json:"-"`
	ID        string    `json:"id"`
	Command   string    `json:"command"`
	Root      string    `json:"root"`
	StartedAt time.Time `json:"started_at"`
	Done      bool      `json:"done"`
	Exit      string    `json:"exit,omitempty"`
	nextID    int
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	reader    *bufio.Reader
	stderr    *bytes.Buffer
	mu        sync.Mutex
	opened    map[string]bool
}

func (t *LSPRequestTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_lsp_request",
		Description: "Start a language server over stdio, initialize it for the workspace, optionally open a file, send one JSON-RPC LSP request, and return the result. Useful for definition/references/documentSymbol when a language server is installed.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"command":        map[string]any{"type": "string", "description": "Language server command, e.g. gopls, typescript-language-server --stdio, pyright-langserver --stdio."},
			"method":         map[string]any{"type": "string", "description": "LSP method, e.g. textDocument/definition."},
			"params":         map[string]any{"type": "object"},
			"open_file":      map[string]any{"type": "string", "description": "Optional workspace-relative file to send textDocument/didOpen before the request."},
			"language_id":    map[string]any{"type": "string", "description": "Language id for didOpen. Defaults from extension for common languages."},
			"timeout_ms":     map[string]any{"type": "integer"},
			"max_bytes":      map[string]any{"type": "integer"},
			"initialization": map[string]any{"type": "object", "description": "Optional extra initialize params merged shallowly."},
		}, "required": []string{"command", "method"}},
	}
}

func (t *LSPSessionStartTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_lsp_session_start",
		Description: "Start and initialize a persistent language server session over stdio for repeated LSP requests.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"command":        map[string]any{"type": "string"},
			"initialization": map[string]any{"type": "object"},
			"timeout_ms":     map[string]any{"type": "integer"},
		}, "required": []string{"command"}},
	}
}

func (t *LSPSessionStartTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Command        string         `json:"command"`
		Initialization map[string]any `json:"initialization"`
		TimeoutMS      int            `json:"timeout_ms"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > 2*time.Minute {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s, initResp, err := t.startLSPSession(cctx, a.Command, a.Initialization)
	if err != nil {
		return "", err
	}
	s.Owner = strings.TrimSpace(t.Owner)
	lspSessions.mu.Lock()
	lspSessions.items[s.ID] = s
	lspSessions.mu.Unlock()
	return jsonTool(map[string]any{"id": s.ID, "command": s.Command, "root": s.Root, "started_at": s.StartedAt, "initialize": initResp}, 24000)
}

func (t *LSPSessionRequestTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_lsp_session_request",
		Description: "Send a request or notification to a persistent LSP session. Optionally didOpen a workspace file first.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"id":          map[string]any{"type": "string"},
			"method":      map[string]any{"type": "string"},
			"params":      map[string]any{"type": "object"},
			"notify":      map[string]any{"type": "boolean", "description": "Send notification without waiting for response."},
			"open_file":   map[string]any{"type": "string"},
			"language_id": map[string]any{"type": "string"},
			"timeout_ms":  map[string]any{"type": "integer"},
			"max_bytes":   map[string]any{"type": "integer"},
		}, "required": []string{"id", "method"}},
	}
}

func (t *LSPSessionRequestTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID         string         `json:"id"`
		Method     string         `json:"method"`
		Params     map[string]any `json:"params"`
		Notify     bool           `json:"notify"`
		OpenFile   string         `json:"open_file"`
		LanguageID string         `json:"language_id"`
		TimeoutMS  int            `json:"timeout_ms"`
		MaxBytes   int            `json:"max_bytes"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	s, err := getLSPSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > 2*time.Minute {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := s.request(cctx, a.Method, a.Params, a.Notify, a.OpenFile, a.LanguageID)
	if err != nil {
		return "", err
	}
	max := a.MaxBytes
	if max <= 0 || max > 64000 {
		max = 30000
	}
	return jsonTool(out, max)
}

func (t *LSPSessionStopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_lsp_session_stop", Description: "Shutdown and remove a persistent LSP session.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *LSPSessionStopTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	s, err := getLSPSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	_ = s.shutdown()
	lspSessions.mu.Lock()
	delete(lspSessions.items, strings.TrimSpace(a.ID))
	lspSessions.mu.Unlock()
	return jsonTool(map[string]any{"stopped": s.ID}, 4000)
}

func (t *LSPSessionListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_lsp_session_list", Description: "List active persistent LSP sessions.", Parameters: emptyObjectSchema()}
}

func (t *LSPSessionListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	lspSessions.mu.Lock()
	defer lspSessions.mu.Unlock()
	var out []map[string]any
	for _, s := range lspSessions.items {
		if strings.TrimSpace(t.Owner) != "" && s.Owner != strings.TrimSpace(t.Owner) {
			continue
		}
		out = append(out, map[string]any{"id": s.ID, "command": s.Command, "root": s.Root, "started_at": s.StartedAt, "done": s.Done, "exit": s.Exit})
	}
	return jsonTool(out, 12000)
}

func closeOwnedLSPSessions(owner string) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return
	}
	lspSessions.mu.Lock()
	var targets []*lspSession
	for id, s := range lspSessions.items {
		if s.Owner == owner {
			targets = append(targets, s)
			delete(lspSessions.items, id)
		}
	}
	lspSessions.mu.Unlock()
	for _, s := range targets {
		_ = s.shutdown()
	}
}

func (t *LSPRequestTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Command        string         `json:"command"`
		Method         string         `json:"method"`
		Params         map[string]any `json:"params"`
		OpenFile       string         `json:"open_file"`
		LanguageID     string         `json:"language_id"`
		TimeoutMS      int            `json:"timeout_ms"`
		MaxBytes       int            `json:"max_bytes"`
		Initialization map[string]any `json:"initialization"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Command) == "" || strings.TrimSpace(a.Method) == "" {
		return "", errors.New("command and method required")
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > 2*time.Minute {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := t.runLSPOnce(cctx, a.Command, a.Method, a.Params, a.OpenFile, a.LanguageID, a.Initialization)
	if err != nil {
		return "", err
	}
	max := a.MaxBytes
	if max <= 0 || max > 64000 {
		max = 30000
	}
	return jsonTool(out, max)
}

func (t *LSPSessionStartTool) startLSPSession(ctx context.Context, command string, initExtra map[string]any) (*lspSession, map[string]any, error) {
	cmd, err := shellCommandContext(context.Background(), command)
	if err != nil {
		return nil, nil, err
	}
	cmd.Dir = t.Root
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	s := &lspSession{ID: "lsp-" + time.Now().UTC().Format("20060102-150405.000000000"), Command: strings.TrimSpace(command), Root: t.Root, StartedAt: time.Now().UTC(), nextID: 1, cmd: cmd, stdin: stdin, reader: bufio.NewReader(stdout), stderr: stderr, opened: map[string]bool{}}
	go func() {
		err := cmd.Wait()
		s.mu.Lock()
		s.Done = true
		if err != nil {
			s.Exit = err.Error()
		} else {
			s.Exit = "0"
		}
		s.mu.Unlock()
	}()
	initialize := map[string]any{
		"processId": nil,
		"rootUri":   pathToFileURI(t.Root),
		"capabilities": map[string]any{
			"textDocument": map[string]any{},
			"workspace":    map[string]any{},
		},
	}
	for k, v := range initExtra {
		initialize[k] = v
	}
	resp, err := s.request(ctx, "initialize", initialize, false, "", "")
	if err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return nil, nil, err
	}
	_ = writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "method": "initialized", "params": map[string]any{}})
	return s, resp, nil
}

func (s *lspSession) request(ctx context.Context, method string, params map[string]any, notify bool, openFile, languageID string) (map[string]any, error) {
	if strings.TrimSpace(method) == "" {
		return nil, errors.New("method required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Done {
		return nil, errors.New("lsp session already finished")
	}
	if strings.TrimSpace(openFile) != "" {
		if err := s.didOpen(openFile, languageID); err != nil {
			return nil, err
		}
	}
	if params == nil {
		params = map[string]any{}
	}
	id := s.nextID
	s.nextID++
	msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	if !notify {
		msg["id"] = id
	}
	if err := writeLSPMessage(s.stdin, msg); err != nil {
		return nil, err
	}
	if notify {
		return map[string]any{"notified": method}, nil
	}
	type result struct {
		msg map[string]any
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := readLSPResponse(s.reader, id)
		ch <- result{msg: msg, err: err}
	}()
	select {
	case <-ctx.Done():
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		s.Done = true
		s.Exit = ctx.Err().Error()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, appendStderr(r.err, s.stderr.String())
		}
		return r.msg, nil
	}
}

func (s *lspSession) didOpen(rel, languageID string) error {
	full, err := (workspaceTool{Root: s.Root}).resolve(rel)
	if err != nil {
		return err
	}
	uri := pathToFileURI(full)
	if s.opened[uri] {
		return nil
	}
	b, err := readLSPDocument(s.Root, full)
	if err != nil {
		return err
	}
	if languageID == "" {
		languageID = languageIDForPath(full)
	}
	if err := writeLSPMessage(s.stdin, map[string]any{"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": map[string]any{"textDocument": map[string]any{"uri": uri, "languageId": languageID, "version": 1, "text": string(b)}}}); err != nil {
		return err
	}
	s.opened[uri] = true
	return nil
}

func (s *lspSession) shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Done {
		id := s.nextID
		s.nextID++
		_ = writeLSPMessage(s.stdin, map[string]any{"jsonrpc": "2.0", "id": id, "method": "shutdown", "params": nil})
		_ = writeLSPMessage(s.stdin, map[string]any{"jsonrpc": "2.0", "method": "exit"})
	}
	if s.stdin != nil {
		_ = s.stdin.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil && !s.Done {
		_ = s.cmd.Process.Kill()
	}
	s.Done = true
	return nil
}

func getLSPSession(id, owner string) (*lspSession, error) {
	lspSessions.mu.Lock()
	defer lspSessions.mu.Unlock()
	s := lspSessions.items[strings.TrimSpace(id)]
	if s == nil || strings.TrimSpace(owner) != "" && s.Owner != strings.TrimSpace(owner) {
		return nil, errors.New("lsp session not found")
	}
	return s, nil
}

func (t *LSPRequestTool) runLSPOnce(ctx context.Context, command, method string, params map[string]any, openFile, languageID string, initExtra map[string]any) (map[string]any, error) {
	cmd, err := shellCommandContext(ctx, command)
	if err != nil {
		return nil, err
	}
	cmd.Dir = t.Root
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()
	reader := bufio.NewReader(stdout)
	nextID := 1
	initialize := map[string]any{
		"processId": nil,
		"rootUri":   pathToFileURI(t.Root),
		"capabilities": map[string]any{
			"textDocument": map[string]any{},
			"workspace":    map[string]any{},
		},
	}
	for k, v := range initExtra {
		initialize[k] = v
	}
	if err := writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "id": nextID, "method": "initialize", "params": initialize}); err != nil {
		return nil, err
	}
	initResp, err := readLSPResponse(reader, nextID)
	if err != nil {
		return nil, appendStderr(err, stderr.String())
	}
	nextID++
	_ = writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "method": "initialized", "params": map[string]any{}})
	var opened map[string]any
	if strings.TrimSpace(openFile) != "" {
		full, err := t.resolve(openFile)
		if err != nil {
			return nil, err
		}
		b, err := readLSPDocument(t.Root, full)
		if err != nil {
			return nil, err
		}
		uri := pathToFileURI(full)
		if languageID == "" {
			languageID = languageIDForPath(full)
		}
		if err := writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": map[string]any{"textDocument": map[string]any{"uri": uri, "languageId": languageID, "version": 1, "text": string(b)}}}); err != nil {
			return nil, err
		}
		opened = map[string]any{"uri": uri, "languageId": languageID, "version": 1}
	}
	if params == nil {
		params = map[string]any{}
	}
	if err := writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "id": nextID, "method": method, "params": params}); err != nil {
		return nil, err
	}
	resp, err := readLSPResponse(reader, nextID)
	if err != nil {
		return nil, appendStderr(err, stderr.String())
	}
	_ = writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "id": nextID + 1, "method": "shutdown", "params": nil})
	_ = writeLSPMessage(stdin, map[string]any{"jsonrpc": "2.0", "method": "exit"})
	return map[string]any{"initialize": initResp, "opened": opened, "response": resp}, nil
}

func shellCommandContext(ctx context.Context, command string) (*exec.Cmd, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, errors.New("empty command")
	}
	if strings.ContainsAny(command, " \t\r\n\"'") {
		if filepath.Separator == '\\' {
			return backgroundprocess.CommandContext(ctx, "powershell", "-NoProfile", "-Command", command), nil
		}
		return backgroundprocess.CommandContext(ctx, "sh", "-c", command), nil
	}
	return backgroundprocess.CommandContext(ctx, command), nil
}

func writeLSPMessage(w io.Writer, msg map[string]any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(b) > maxLSPMessageBytes {
		return fmt.Errorf("outbound lsp message exceeds maximum %d bytes", maxLSPMessageBytes)
	}
	_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(b), b)
	return err
}

func readLSPResponse(r *bufio.Reader, id int) (map[string]any, error) {
	for {
		msg, err := readLSPMessage(r)
		if err != nil {
			return nil, err
		}
		if msgID, ok := numericID(msg["id"]); ok && msgID == id {
			return msg, nil
		}
	}
}

func readLSPMessage(r *bufio.Reader) (map[string]any, error) {
	length := -1
	headerBytes := 0
	headerLines := 0
	for {
		line, rawBytes, err := readLSPHeaderLine(r)
		if err != nil {
			return nil, err
		}
		headerLines++
		headerBytes += rawBytes
		if headerLines > maxLSPHeaderLines {
			return nil, fmt.Errorf("lsp header exceeds maximum %d lines", maxLSPHeaderLines)
		}
		if headerBytes > maxLSPHeaderBytes {
			return nil, fmt.Errorf("lsp header exceeds maximum %d bytes", maxLSPHeaderBytes)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "Content-Length") {
			if length >= 0 {
				return nil, errors.New("lsp message contains multiple Content-Length headers")
			}
			n, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				return nil, err
			}
			if n < 0 {
				return nil, fmt.Errorf("invalid lsp Content-Length %d", n)
			}
			if n > maxLSPMessageBytes {
				return nil, fmt.Errorf("lsp Content-Length %d exceeds maximum %d", n, maxLSPMessageBytes)
			}
			length = n
		}
	}
	if length < 0 {
		return nil, errors.New("lsp message missing Content-Length")
	}
	b := make([]byte, length)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var msg map[string]any
	if err := json.Unmarshal(b, &msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func readLSPHeaderLine(r *bufio.Reader) (string, int, error) {
	if r == nil {
		return "", 0, errors.New("nil lsp reader")
	}
	line := make([]byte, 0, min(maxLSPHeaderLineBytes, r.Size()))
	for {
		fragment, err := r.ReadSlice('\n')
		if len(line)+len(fragment) > maxLSPHeaderLineBytes {
			return "", len(line) + len(fragment), fmt.Errorf("lsp header line exceeds maximum %d bytes", maxLSPHeaderLineBytes)
		}
		line = append(line, fragment...)
		switch {
		case err == nil:
			return string(line), len(line), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return "", len(line), err
		}
	}
}

func readLSPDocument(root, path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, errors.New("lsp document must be a regular non-symlink file")
	}
	if before.Size() > maxLSPDocumentBytes {
		return nil, fmt.Errorf("lsp document exceeds maximum %d bytes", maxLSPDocumentBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("lsp document changed while opening")
	}
	body, err := io.ReadAll(io.LimitReader(file, maxLSPDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxLSPDocumentBytes {
		return nil, fmt.Errorf("lsp document exceeds maximum %d bytes", maxLSPDocumentBytes)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, current) {
		return nil, errors.New("lsp document changed while reading")
	}
	if err := (workspaceTool{Root: root}).checkCanonicalPath(path); err != nil {
		return nil, err
	}
	return body, nil
}

func numericID(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	default:
		return 0, false
	}
}

func pathToFileURI(path string) string {
	abs, _ := filepath.Abs(path)
	return "file:///" + strings.ReplaceAll(filepath.ToSlash(abs), " ", "%20")
}

func languageIDForPath(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".ts", ".tsx":
		return "typescript"
	case ".js", ".jsx":
		return "javascript"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	default:
		return strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	}
}

func appendStderr(err error, stderr string) error {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" {
		return err
	}
	return fmt.Errorf("%w; stderr: %s", err, clampString(stderr, 2000))
}
