package tool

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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	backgroundprocess "xbai/internal/process"
	"xbai/internal/processtree"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

const (
	maxLSPMsgBytes    = 8 << 20
	maxLSPHdrBytes    = 32 << 10
	maxLSPHdrLines    = 64
	maxLSPHdrLineSize = 8 << 10
	maxLSPDocBytes    = 4 << 20
)

type lspSession struct {
	Owner     string
	ID        string
	Command   string
	Root      string
	StartedAt time.Time
	Done      bool
	Exit      string

	mu     sync.Mutex
	nextID int
	cmd    *exec.Cmd
	tree   processtree.Handle
	stdin  io.WriteCloser
	reader *bufio.Reader
	stderr *bytes.Buffer
	opened map[string]bool
}

var lspRegistry = struct {
	mu    sync.Mutex
	items map[string]*lspSession
}{items: map[string]*lspSession{}}

// CloseOwnedLSPSessions shuts down and removes all persistent LSP sessions owned by owner.
func CloseOwnedLSPSessions(owner string) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return
	}
	lspRegistry.mu.Lock()
	var targets []*lspSession
	for id, s := range lspRegistry.items {
		if s.Owner == owner {
			targets = append(targets, s)
			delete(lspRegistry.items, id)
		}
	}
	lspRegistry.mu.Unlock()
	for _, s := range targets {
		s.close()
	}
}

type lspTool struct {
	name string
}

// LSPTools returns the native Language Server Protocol (LSP) toolset for
// code-intelligence queries (definition, references, documentSymbol, hover,
// diagnostics) across Go (gopls), TypeScript, Python (pyright), Rust, and C/C++.
func LSPTools() []Tool {
	return []Tool{
		lspTool{"lsp_session_start"},
		lspTool{"lsp_session_request"},
		lspTool{"lsp_session_stop"},
		lspTool{"lsp_session_list"},
		lspTool{"lsp_request"},
	}
}

func (t lspTool) Active() bool { return false }

func (t lspTool) Effects() permission.Effects {
	if t.name == "lsp_session_list" {
		return permission.Effects{permission.EffectRead}
	}
	return permission.Effects{permission.EffectExec}
}

func (t lspTool) IsConcurrencySafe(string) bool {
	return permission.IsReadOnly(t.Effects())
}

func (t lspTool) Spec() llm.ToolSpec {
	switch t.name {
	case "lsp_session_start":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Start and initialize a persistent Language Server Protocol (LSP) session over stdio (e.g. gopls, typescript-language-server --stdio, pyright-langserver --stdio).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":        map[string]any{"type": "string", "description": "Language server stdio command."},
					"initialization": map[string]any{"type": "object", "description": "Optional extra initialize params merged shallowly."},
					"timeout_ms":     map[string]any{"type": "integer"},
				},
				"required": []string{"command"},
			},
		}
	case "lsp_session_request":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Send an LSP JSON-RPC request or notification to an active persistent session, optionally opening a workspace file first.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":          map[string]any{"type": "string"},
					"method":      map[string]any{"type": "string", "description": "LSP method, e.g. textDocument/definition, textDocument/references, textDocument/documentSymbol."},
					"params":      map[string]any{"type": "object"},
					"notify":      map[string]any{"type": "boolean"},
					"open_file":   map[string]any{"type": "string", "description": "Optional workspace-relative file to didOpen before the request."},
					"language_id": map[string]any{"type": "string"},
					"timeout_ms":  map[string]any{"type": "integer"},
				},
				"required": []string{"id", "method"},
			},
		}
	case "lsp_session_stop":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Shutdown and remove a persistent LSP session.",
			Parameters: map[string]any{
				"type":       "object",
				"properties": map[string]any{"id": map[string]any{"type": "string"}},
				"required":   []string{"id"},
			},
		}
	case "lsp_session_list":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "List active persistent LSP sessions.",
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		}
	default:
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Start a language server over stdio, initialize it for the workspace, optionally didOpen a file, send one LSP request, and cleanly shut down.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":        map[string]any{"type": "string"},
					"method":         map[string]any{"type": "string"},
					"params":         map[string]any{"type": "object"},
					"open_file":      map[string]any{"type": "string"},
					"language_id":    map[string]any{"type": "string"},
					"initialization": map[string]any{"type": "object"},
					"timeout_ms":     map[string]any{"type": "integer"},
				},
				"required": []string{"command", "method"},
			},
		}
	}
}

func (t lspTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	tc := ExecutionFromContext(ctx)
	owner := ""
	root := "."
	if tc != nil {
		owner = strings.TrimSpace(tc.AgentID)
		if strings.TrimSpace(tc.WorkingDir) != "" {
			root = tc.WorkingDir
		}
	}
	marshal := func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return CaptureOnce(tc, string(raw)), nil
	}
	checkHostExec := func() error {
		if tc != nil && tc.RestrictHostSubprocess {
			return fmt.Errorf("%s refuses to spawn a host language server while RequireShellSandbox is active without an isolation backend; enable sandbox or set LANSU_ALLOW_HOST_DEBUGGER=1", t.name)
		}
		return nil
	}

	switch t.name {
	case "lsp_session_start":
		if err := checkHostExec(); err != nil {
			return "", err
		}
		var a struct {
			Command        string         `json:"command"`
			Initialization map[string]any `json:"initialization"`
			TimeoutMS      int            `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		cctx, cancel := context.WithTimeout(ctx, clampDAPTimeout(a.TimeoutMS, 30*time.Second))
		defer cancel()
		s, initResp, err := startToolLSPSession(cctx, root, owner, a.Command, a.Initialization)
		if err != nil {
			return "", err
		}
		lspRegistry.mu.Lock()
		lspRegistry.items[s.ID] = s
		lspRegistry.mu.Unlock()
		return marshal(map[string]any{"id": s.ID, "command": s.Command, "root": s.Root, "started_at": s.StartedAt, "initialize": initResp})

	case "lsp_session_request":
		var a struct {
			ID         string         `json:"id"`
			Method     string         `json:"method"`
			Params     map[string]any `json:"params"`
			Notify     bool           `json:"notify"`
			OpenFile   string         `json:"open_file"`
			LanguageID string         `json:"language_id"`
			TimeoutMS  int            `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		s, err := getToolLSPSession(a.ID, owner)
		if err != nil {
			return "", err
		}
		cctx, cancel := context.WithTimeout(ctx, clampDAPTimeout(a.TimeoutMS, 30*time.Second))
		defer cancel()
		out, err := s.request(cctx, a.Method, a.Params, a.Notify, a.OpenFile, a.LanguageID)
		if err != nil {
			return "", err
		}
		return marshal(out)

	case "lsp_session_stop":
		var a struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		s, err := getToolLSPSession(a.ID, owner)
		if err != nil {
			return "", err
		}
		s.close()
		lspRegistry.mu.Lock()
		delete(lspRegistry.items, s.ID)
		lspRegistry.mu.Unlock()
		return marshal(map[string]any{"stopped": s.ID})

	case "lsp_session_list":
		lspRegistry.mu.Lock()
		defer lspRegistry.mu.Unlock()
		out := make([]map[string]any, 0, len(lspRegistry.items))
		for _, s := range lspRegistry.items {
			if owner != "" && s.Owner != "" && s.Owner != owner {
				continue
			}
			out = append(out, map[string]any{"id": s.ID, "command": s.Command, "root": s.Root, "started_at": s.StartedAt, "done": s.Done, "exit": s.Exit})
		}
		sort.Slice(out, func(i, j int) bool {
			return out[i]["id"].(string) < out[j]["id"].(string)
		})
		return marshal(out)

	case "lsp_request":
		if err := checkHostExec(); err != nil {
			return "", err
		}
		var a struct {
			Command        string         `json:"command"`
			Method         string         `json:"method"`
			Params         map[string]any `json:"params"`
			OpenFile       string         `json:"open_file"`
			LanguageID     string         `json:"language_id"`
			Initialization map[string]any `json:"initialization"`
			TimeoutMS      int            `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		cctx, cancel := context.WithTimeout(ctx, clampDAPTimeout(a.TimeoutMS, 30*time.Second))
		defer cancel()
		s, initResp, err := startToolLSPSession(cctx, root, owner, a.Command, a.Initialization)
		if err != nil {
			return "", err
		}
		defer s.close()
		resp, err := s.request(cctx, a.Method, a.Params, false, a.OpenFile, a.LanguageID)
		if err != nil {
			return "", err
		}
		return marshal(map[string]any{"initialize": initResp, "response": resp})
	}
	return "", fmt.Errorf("unknown lsp tool %s", t.name)
}

func startToolLSPSession(ctx context.Context, root, owner, command string, initExtra map[string]any) (*lspSession, map[string]any, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, nil, errors.New("lsp command is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	var cmd *exec.Cmd
	if strings.ContainsAny(command, " \t\r\n\"'") {
		if filepath.Separator == '\\' {
			cmd = backgroundprocess.CommandContext(context.Background(), "powershell", "-NoProfile", "-Command", command)
		} else {
			cmd = backgroundprocess.CommandContext(context.Background(), "sh", "-c", command)
		}
	} else {
		cmd = backgroundprocess.CommandContext(context.Background(), command)
	}
	cmd.Dir = absRoot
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
	tree, err := processtree.Start(cmd, backgroundprocess.MemoryLimit(ctx))
	if err != nil {
		return nil, nil, fmt.Errorf("start lsp server %q: %w", command, err)
	}
	s := &lspSession{
		Owner:     owner,
		ID:        "lsp-" + time.Now().UTC().Format("20060102-150405.000000000"),
		Command:   command,
		Root:      absRoot,
		StartedAt: time.Now().UTC(),
		nextID:    1,
		cmd:       cmd,
		tree:      tree,
		stdin:     stdin,
		reader:    bufio.NewReader(stdout),
		stderr:    stderr,
		opened:    map[string]bool{},
	}
	go func() {
		waitErr := cmd.Wait()
		tree.Close()
		s.mu.Lock()
		s.Done = true
		if waitErr != nil {
			s.Exit = waitErr.Error()
		} else {
			s.Exit = "0"
		}
		s.mu.Unlock()
	}()
	initialize := map[string]any{
		"processId": nil,
		"rootUri":   "file:///" + strings.ReplaceAll(filepath.ToSlash(absRoot), " ", "%20"),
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
		s.close()
		return nil, nil, err
	}
	_ = writeToolLSPMsg(stdin, map[string]any{"jsonrpc": "2.0", "method": "initialized", "params": map[string]any{}})
	return s, resp, nil
}

func (s *lspSession) request(ctx context.Context, method string, params map[string]any, notify bool, openFile, languageID string) (map[string]any, error) {
	if strings.TrimSpace(method) == "" {
		return nil, errors.New("lsp method is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Done {
		return nil, errors.New("lsp session already finished")
	}
	if strings.TrimSpace(openFile) != "" {
		full, err := workspaceFile(s.Root, openFile)
		if err != nil {
			return nil, err
		}
		uri := "file:///" + strings.ReplaceAll(filepath.ToSlash(full), " ", "%20")
		if !s.opened[uri] {
			raw, err := os.ReadFile(full)
			if err != nil {
				return nil, err
			}
			if len(raw) > maxLSPDocBytes {
				return nil, fmt.Errorf("lsp document exceeds %d bytes", maxLSPDocBytes)
			}
			lang := strings.TrimSpace(languageID)
			if lang == "" {
				lang = lspLanguageID(full)
			}
			if err := writeToolLSPMsg(s.stdin, map[string]any{
				"jsonrpc": "2.0",
				"method":  "textDocument/didOpen",
				"params": map[string]any{
					"textDocument": map[string]any{"uri": uri, "languageId": lang, "version": 1, "text": string(raw)},
				},
			}); err != nil {
				return nil, err
			}
			s.opened[uri] = true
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
	if err := writeToolLSPMsg(s.stdin, msg); err != nil {
		return nil, err
	}
	if notify {
		return map[string]any{"notified": method}, nil
	}
	type res struct {
		msg map[string]any
		err error
	}
	ch := make(chan res, 1)
	go func() {
		for {
			m, err := readToolLSPMsg(s.reader)
			if err != nil {
				ch <- res{err: err}
				return
			}
			if mid, ok := lspNumericID(m["id"]); ok && mid == id {
				ch <- res{msg: m}
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		if s.tree != nil {
			s.tree.Terminate(s.cmd)
		}
		s.Done = true
		s.Exit = ctx.Err().Error()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			if errText := strings.TrimSpace(s.stderr.String()); errText != "" {
				return nil, fmt.Errorf("%w; stderr: %s", r.err, errText)
			}
			return nil, r.err
		}
		return r.msg, nil
	}
}

func (s *lspSession) close() {
	s.mu.Lock()
	if !s.Done {
		_ = writeToolLSPMsg(s.stdin, map[string]any{"jsonrpc": "2.0", "id": s.nextID, "method": "shutdown", "params": nil})
		s.nextID++
		_ = writeToolLSPMsg(s.stdin, map[string]any{"jsonrpc": "2.0", "method": "exit"})
	}
	if s.stdin != nil {
		_ = s.stdin.Close()
	}
	if s.tree != nil {
		s.tree.Terminate(s.cmd)
		s.tree.Close()
	} else if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	s.Done = true
	s.mu.Unlock()
}

func getToolLSPSession(id, owner string) (*lspSession, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("lsp session id is required")
	}
	lspRegistry.mu.Lock()
	s, ok := lspRegistry.items[id]
	lspRegistry.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown lsp session %q", id)
	}
	if owner != "" && s.Owner != "" && s.Owner != owner {
		return nil, fmt.Errorf("lsp session %q belongs to another session owner", id)
	}
	return s, nil
}

func writeToolLSPMsg(w io.Writer, msg map[string]any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(b) > maxLSPMsgBytes {
		return fmt.Errorf("lsp message exceeds %d bytes", maxLSPMsgBytes)
	}
	_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(b), b)
	return err
}

func readToolLSPMsg(r *bufio.Reader) (map[string]any, error) {
	length := -1
	hdrBytes, hdrLines := 0, 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdrLines++
		hdrBytes += len(line)
		if hdrLines > maxLSPHdrLines || hdrBytes > maxLSPHdrBytes || len(line) > maxLSPHdrLineSize {
			return nil, errors.New("lsp header exceeds bounds")
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "Content-Length") {
			n, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || n < 0 || n > maxLSPMsgBytes {
				return nil, errors.New("invalid lsp Content-Length")
			}
			length = n
		}
	}
	if length < 0 {
		return nil, errors.New("lsp message missing Content-Length")
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(buf, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func lspNumericID(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	default:
		return 0, false
	}
}

func lspLanguageID(path string) string {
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
	case ".c", ".h":
		return "c"
	case ".cc", ".cpp", ".hpp":
		return "cpp"
	default:
		return strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	}
}
