package agentcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	agentloop "xbai/harness"
	backgroundprocess "xbai/internal/process"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

var shellSessions = newShellSessionManager()

const (
	maxActiveShellSessions   = 8
	maxRetainedShellSessions = 64
	maxShellLogBytes         = 16 << 20
)

type shellSessionManager struct {
	notices  []completionNotice
	mu       sync.Mutex
	sessions map[string]*shellSession
	starting int
}

type shellSession struct {
	NotifyOwner  string              `json:"-"`
	Owner        string              `json:"-"`
	ID           string              `json:"id"`
	Command      string              `json:"command"`
	Shell        string              `json:"shell"`
	Program      string              `json:"program"`
	Dir          string              `json:"dir"`
	PID          int                 `json:"pid,omitempty"`
	Env          []string            `json:"env,omitempty"`
	LogPath      string              `json:"log_path,omitempty"`
	StartedAt    time.Time           `json:"started_at"`
	Done         bool                `json:"done"`
	Exit         string              `json:"exit,omitempty"`
	ExitCode     *int                `json:"exit_code,omitempty"`
	Writes       []shellSessionWrite `json:"writes,omitempty"`
	cmd          *exec.Cmd
	tree         commandProcessTree
	stdin        ioWriteCloser
	output       ringBuffer
	notify       chan struct{}
	logMu        sync.Mutex
	logFile      *os.File
	logBytes     int64
	logTruncated bool
}

type shellSessionWrite struct {
	At    time.Time `json:"at"`
	Bytes int       `json:"bytes"`
	Text  string    `json:"text,omitempty"`
}

type ioWriteCloser interface {
	Write([]byte) (int, error)
	Close() error
}

type ringBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	start int64
	total int64
}

func newShellSessionManager() *shellSessionManager {
	return &shellSessionManager{sessions: map[string]*shellSession{}}
}

func reserveShellSessionStart() error {
	shellSessions.mu.Lock()
	defer shellSessions.mu.Unlock()
	active := shellSessions.starting
	for _, session := range shellSessions.sessions {
		if !session.Done {
			active++
		}
	}
	if active >= maxActiveShellSessions {
		return fmt.Errorf("active shell sessions reached limit %d", maxActiveShellSessions)
	}
	for len(shellSessions.sessions)+shellSessions.starting >= maxRetainedShellSessions {
		var oldestID string
		var oldest time.Time
		for id, session := range shellSessions.sessions {
			if !session.Done {
				continue
			}
			if oldestID == "" || session.StartedAt.Before(oldest) {
				oldestID, oldest = id, session.StartedAt
			}
		}
		if oldestID == "" {
			return fmt.Errorf("retained shell sessions reached limit %d", maxRetainedShellSessions)
		}
		session := shellSessions.sessions[oldestID]
		delete(shellSessions.sessions, oldestID)
		if session.tree != nil {
			session.tree.Close()
		}
		session.closeLog()
	}
	shellSessions.starting++
	return nil
}

func releaseShellSessionStart() {
	shellSessions.mu.Lock()
	if shellSessions.starting > 0 {
		shellSessions.starting--
	}
	shellSessions.mu.Unlock()
}

func commitShellSessionStart(session *shellSession) {
	shellSessions.mu.Lock()
	if shellSessions.starting > 0 {
		shellSessions.starting--
	}
	shellSessions.sessions[session.ID] = session
	shellSessions.mu.Unlock()
}

func RegisterShellSessionTools(reg *agentloop.Registry, root string, owners ...string) {
	owner := ""
	if len(owners) > 0 {
		owner = strings.TrimSpace(owners[0])
	}
	base := workspaceTool{Root: root, Owner: owner}
	reg.Register(&MonitorTool{Start: &ShellStartTool{workspaceTool: base}})
	reg.Register(&ShellStartTool{workspaceTool: base})
	reg.Register(&ShellReadTool{Owner: owner})
	reg.Register(&ShellWriteTool{Owner: owner})
	reg.Register(&ShellWaitTool{Owner: owner})
	reg.Register(&ShellStopTool{Owner: owner})
	reg.Register(&ShellRemoveTool{Owner: owner})
	reg.Register(&ShellListTool{Owner: owner})
	reg.Register(&ShellStatusTool{Owner: owner})
	reg.Register(&ShellProbeTool{Owner: owner})
	reg.Register(&PortCheckTool{})
}

type ShellStartTool struct{ workspaceTool }
type ShellReadTool struct{ Owner string }
type ShellWriteTool struct{ Owner string }
type ShellWaitTool struct{ Owner string }
type ShellStopTool struct{ Owner string }
type ShellRemoveTool struct{ Owner string }
type ShellListTool struct{ Owner string }
type ShellStatusTool struct{ Owner string }
type ShellProbeTool struct{ Owner string }
type PortCheckTool struct{}

func (t *ShellStartTool) Active() bool { return false }
func (t *ShellReadTool) Active() bool  { return false }
func (t *ShellWriteTool) Active() bool { return false }
func (t *ShellWaitTool) Active() bool  { return false }
func (t *ShellStopTool) Active() bool  { return false }
func (t *ShellRemoveTool) Active() bool {
	return false
}
func (t *ShellListTool) Active() bool   { return false }
func (t *ShellStatusTool) Active() bool { return false }
func (t *ShellProbeTool) Active() bool  { return false }
func (t *PortCheckTool) Active() bool   { return true }

func (t *ShellStartTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_start", Description: "Start a long-running program directly with argv (recommended) or command text through a shell. Use the session tools for output and stdin.", Parameters: map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"argv":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Program and arguments for direct execution without a shell."},
			"command":         map[string]any{"type": "string", "description": "Command text to execute through shell. Mutually exclusive with argv."},
			"shell":           map[string]any{"type": "string", "enum": []string{"auto", "powershell", "cmd", "sh"}},
			"working_dir":     map[string]any{"type": "string"},
			"interactive":     map[string]any{"type": "boolean", "description": "Start a persistent shell and submit command as initial input. Only valid with command mode."},
			"stdin":           map[string]any{"type": "string", "description": "Initial UTF-8 stdin text; the session stdin remains open."},
			"env":             map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Additional environment variables for this session."},
			"wait_host":       map[string]any{"type": "string", "description": "Optional host to wait for after start; defaults to 127.0.0.1 when wait_port is set."},
			"wait_port":       map[string]any{"type": "integer", "description": "Optional TCP port to wait until open after the command starts."},
			"wait_timeout_ms": map[string]any{"type": "integer", "description": "Optional port wait timeout, default 30000, max 300000."},
		},
		"oneOf": []map[string]any{{"required": []string{"argv"}}, {"required": []string{"command"}}},
	}}
}

func (t *ShellStartTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Command     string            `json:"command"`
		Argv        []string          `json:"argv"`
		Shell       string            `json:"shell"`
		WorkingDir  string            `json:"working_dir"`
		Interactive bool              `json:"interactive"`
		Stdin       string            `json:"stdin"`
		Env         map[string]string `json:"env"`
		WaitHost    string            `json:"wait_host"`
		WaitPort    int               `json:"wait_port"`
		WaitTimeout int               `json:"wait_timeout_ms"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	commandProvided, argvProvided := commandModePresence(args)
	request := commandRequest{Command: a.Command, Argv: a.Argv, CommandProvided: commandProvided, ArgvProvided: argvProvided, Shell: a.Shell, Stdin: a.Stdin, Env: a.Env}
	if err := validateCommandRequest(request, a.Interactive); err != nil {
		return "", err
	}
	if err := validateWorkingDirArgument(a.WorkingDir); err != nil {
		return "", err
	}
	if a.WaitPort < 0 || a.WaitPort > 65535 {
		return "", errors.New("wait_port must be between 0 and 65535")
	}
	if a.WaitTimeout < 0 || a.WaitTimeout > 300000 {
		return "", errors.New("wait_timeout_ms must be between 0 and 300000")
	}
	if len(a.WaitHost) > 255 || hasDisallowedControl(a.WaitHost, false) {
		return "", errors.New("wait_host is invalid")
	}
	if a.WaitPort > 0 {
		if err := requireTCPInScope(firstNonEmpty(a.WaitHost, "127.0.0.1"), a.WaitPort, sc); err != nil {
			return "", err
		}
	}
	dir, err := (&RunCommandTool{t.workspaceTool}).resolveWorkingDir(a.WorkingDir)
	if err != nil {
		return "", err
	}
	plan, err := buildCommandPlan(nil, request, a.Interactive)
	if err != nil {
		return "", err
	}
	if err := reserveShellSessionStart(); err != nil {
		return "", err
	}
	reserved := true
	defer func() {
		if reserved {
			releaseShellSessionStart()
		}
	}()
	cmd := plan.Cmd
	cmd.Dir = dir
	cmd.Env = mergeCommandEnv(a.Env)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", err
	}
	id := "shell-" + time.Now().UTC().Format("20060102-150405.000000000")
	logRel, logFile, err := t.createShellLog(id)
	if err != nil {
		return "", err
	}
	s := &shellSession{Owner: strings.TrimSpace(t.Owner), ID: id, Command: plan.Display, Shell: plan.Shell, Program: plan.Program, Dir: dir, Env: sortedMapKeys(a.Env), LogPath: logRel, StartedAt: time.Now().UTC(), cmd: cmd, stdin: stdin, notify: make(chan struct{}, 1), logFile: logFile}
	s.NotifyOwner = agentloop.SessionID(ctx)
	if s.NotifyOwner == "" {
		s.NotifyOwner = s.Owner
	}
	tree, err := startCommandProcessTree(cmd, backgroundprocess.MemoryLimit(ctx))
	if err != nil {
		_ = logFile.Close()
		return "", err
	}
	s.tree = tree
	if cmd.Process != nil {
		s.PID = cmd.Process.Pid
	}
	go s.capture("stdout", stdout)
	go s.capture("stderr", stderr)
	cleanupStartedProcess := func() {
		if cmd.Process != nil {
			tree.Terminate(cmd)
		}
		_ = stdin.Close()
		_ = cmd.Wait()
		tree.Close()
		s.closeLog()
	}
	initialInput := plan.InitialInput + a.Stdin
	if initialInput != "" {
		if err := writeShellSessionInitialInput(ctx, stdin, initialInput); err != nil {
			cleanupStartedProcess()
			return "", fmt.Errorf("write initial stdin: %w", err)
		}
	}
	commitShellSessionStart(s)
	reserved = false
	go func() {
		err := cmd.Wait()
		if m, ok := tree.(interface{ MemoryError() error }); ok {
			err = errors.Join(err, m.MemoryError())
		}
		s.writeOutput(fmt.Sprintf("\n[process exited: %v]\n", err))
		shellSessions.mu.Lock()
		s.Done = true
		if cmd.ProcessState != nil {
			code := cmd.ProcessState.ExitCode()
			s.ExitCode = &code
			s.Exit = strconv.Itoa(code)
		}
		if err != nil {
			if s.Exit == "" {
				s.Exit = err.Error()
			}
		}
		if s.NotifyOwner != "" {
			shellSessions.notices = append(shellSessions.notices, completionNotice{Owner: s.NotifyOwner, Text: fmt.Sprintf("Background session %s completed; exit=%s; log=%s", s.ID, s.Exit, s.LogPath)})
			if len(shellSessions.notices) > 256 {
				shellSessions.notices = shellSessions.notices[len(shellSessions.notices)-256:]
			}
		}
		shellSessions.mu.Unlock()
		s.closeLog()
		tree.Close()
		s.signalOutput()
	}()
	out := map[string]any{"id": id, "command": plan.Display, "shell": plan.Shell, "program": plan.Program, "dir": filepath.ToSlash(dir), "pid": s.PID, "env": s.Env, "interactive": a.Interactive, "started": true, "log_path": filepath.ToSlash(logRel)}
	if len(a.Argv) > 0 {
		out["argv"] = append([]string(nil), a.Argv...)
	}
	if a.WaitPort > 0 {
		wait := waitForTCPPort(firstNonEmpty(a.WaitHost, "127.0.0.1"), a.WaitPort, normalizePortWaitTimeout(a.WaitTimeout))
		out["wait_port"] = wait
		out["port_ready"] = wait["open"]
	}
	return jsonTool(out, 8000)
}

func (t *ShellStartTool) createShellLog(id string) (string, *os.File, error) {
	dir := filepath.Join(t.Root, ".agent", "xbai", "shell-logs")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return "", nil, err
	}
	name := safeID(id) + ".log"
	if name == ".log" {
		name = id + ".log"
	}
	full := filepath.Join(dir, name)
	f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", nil, err
	}
	rel, _ := filepath.Rel(t.Root, full)
	return filepath.ToSlash(rel), f, nil
}

func (s *shellSession) capture(prefix string, r any) {
	reader, ok := r.(interface{ Read([]byte) (int, error) })
	if !ok {
		return
	}
	buffer := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buffer)
		if n > 0 {
			text := strings.ToValidUTF8(string(buffer[:n]), "\uFFFD")
			s.writeOutput("[" + prefix + "] " + text)
			s.signalOutput()
		}
		if err != nil {
			return
		}
	}
}

func writeShellSessionInitialInput(ctx context.Context, stdin ioWriteCloser, value string) error {
	if stdin == nil || value == "" {
		return nil
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	done := make(chan error, 1)
	go func() {
		n, err := stdin.Write([]byte(value))
		if err == nil && n != len(value) {
			err = io.ErrShortWrite
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("initial stdin write timed out")
	}
}

func (s *shellSession) writeOutput(text string) {
	if s == nil || text == "" {
		return
	}
	s.output.write(text)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logFile != nil {
		value := redactRecordedText(text)
		remaining := int64(maxShellLogBytes) - s.logBytes
		if remaining <= 0 {
			s.logTruncated = true
			return
		}
		marker := "\n...[shell log truncated]\n"
		if int64(len(value)) > remaining {
			s.logTruncated = true
			keep := int(remaining) - len(marker)
			if keep < 0 {
				keep = 0
			}
			for keep > 0 && !utf8.ValidString(value[:keep]) {
				keep--
			}
			value = value[:keep] + marker[:min(len(marker), int(remaining)-keep)]
		}
		n, _ := s.logFile.WriteString(value)
		s.logBytes += int64(n)
	}
}

func (s *shellSession) closeLog() {
	if s == nil {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logFile != nil {
		_ = s.logFile.Close()
		s.logFile = nil
	}
}

func (s *shellSession) signalOutput() {
	if s == nil || s.notify == nil {
		return
	}
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (b *ringBuffer) write(s string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.WriteString(s)
	b.total += int64(len(s))
	if b.buf.Len() > 128*1024 {
		x := b.buf.Bytes()
		drop := len(x) - 64*1024
		keep := append([]byte{}, x[drop:]...)
		b.buf.Reset()
		b.buf.Write(keep)
		b.start += int64(drop)
	}
}

func (b *ringBuffer) read(max int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if max <= 0 || max > 128000 {
		max = 16000
	}
	s := b.buf.String()
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func (b *ringBuffer) readSince(cursor int64, max int) (string, int64, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if max <= 0 || max > 128000 {
		max = 16000
	}
	if cursor < b.start {
		cursor = b.start
	}
	if cursor > b.total {
		cursor = b.total
	}
	s := b.buf.String()
	offset := int(cursor - b.start)
	if offset < 0 {
		offset = 0
	}
	if offset > len(s) {
		offset = len(s)
	}
	out := s[offset:]
	truncated := false
	if len(out) > max {
		out = out[len(out)-max:]
		truncated = true
	}
	return out, b.total, b.start, truncated
}

func (b *ringBuffer) stats() (int64, int64, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total, b.start, b.buf.Len()
}

func (t *ShellReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_read", Description: "Read ongoing output from a background shell session. Use cursor to read only new output since a previous next_cursor; wait_ms can wait briefly for new output.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "max_bytes": map[string]any{"type": "integer"}, "cursor": map[string]any{"type": "integer"}, "wait_ms": map[string]any{"type": "integer"}}, "required": []string{"id"}}}
}

func (t *ShellReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID       string `json:"id"`
		MaxBytes int    `json:"max_bytes"`
		Cursor   int64  `json:"cursor"`
		WaitMS   int    `json:"wait_ms"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	s, err := getShellSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	if a.WaitMS > 0 && a.WaitMS <= 30000 {
		_, next, _, _ := s.output.readSince(a.Cursor, a.MaxBytes)
		if next == a.Cursor && !shellSessionDone(s) {
			timer := time.NewTimer(time.Duration(a.WaitMS) * time.Millisecond)
			select {
			case <-s.notify:
			case <-timer.C:
			case <-ctx.Done():
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
	if a.Cursor > 0 {
		out, next, start, truncated := s.output.readSince(a.Cursor, a.MaxBytes)
		out = policy.RedactText(out)
		done, exit, exitCode := shellSessionExitState(s)
		return jsonTool(map[string]any{"id": s.ID, "done": done, "exit": exit, "exit_code": exitCode, "cursor": a.Cursor, "next_cursor": next, "buffer_start": start, "truncated": truncated, "log_path": filepath.ToSlash(s.LogPath), "output": out}, 24000)
	}
	out, next, start, truncated := s.output.readSince(0, a.MaxBytes)
	out = policy.RedactText(out)
	done, exit, exitCode := shellSessionExitState(s)
	return jsonTool(map[string]any{"id": s.ID, "done": done, "exit": exit, "exit_code": exitCode, "next_cursor": next, "buffer_start": start, "truncated": truncated, "log_path": filepath.ToSlash(s.LogPath), "output": out}, 24000)
}

func (t *ShellWriteTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_write", Description: "Write text to a running shell session stdin. Useful for interactive prompts, REPLs, and long-running tools.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "text": map[string]any{"type": "string"}, "newline": map[string]any{"type": "boolean"}}, "required": []string{"id", "text"}}}
}

func (t *ShellWriteTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID      string `json:"id"`
		Text    string `json:"text"`
		Newline bool   `json:"newline"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	s, err := getShellSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	if shellSessionDone(s) {
		return "", errors.New("shell session already finished")
	}
	text := a.Text
	if a.Newline {
		text += "\n"
	}
	if s.stdin == nil {
		return "", errors.New("shell session has no stdin")
	}
	n, err := s.stdin.Write([]byte(text))
	if err != nil {
		return "", err
	}
	shellSessions.mu.Lock()
	s.Writes = append(s.Writes, shellSessionWrite{At: time.Now().UTC(), Bytes: n, Text: clampString(a.Text, 200)})
	if len(s.Writes) > 200 {
		s.Writes = s.Writes[len(s.Writes)-200:]
	}
	shellSessions.mu.Unlock()
	return jsonTool(map[string]any{"id": s.ID, "bytes_written": n}, 4000)
}

func (t *ShellWaitTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_wait", Description: "Wait for a background shell session to finish or until timeout_ms expires. Returns final or current output, exit code, and cursor so long tests/builds can be handled without polling.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "timeout_ms": map[string]any{"type": "integer", "description": "Maximum time to wait. Default 30000, max 300000."}, "max_bytes": map[string]any{"type": "integer"}, "cursor": map[string]any{"type": "integer", "description": "Read output since this cursor; omit or 0 for buffered output."}}, "required": []string{"id"}}}
}

func (t *ShellWaitTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID        string `json:"id"`
		TimeoutMS int    `json:"timeout_ms"`
		MaxBytes  int    `json:"max_bytes"`
		Cursor    int64  `json:"cursor"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	s, err := getShellSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	timeout := normalizeShellWaitTimeout(a.TimeoutMS)
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for !shellSessionDone(s) {
		select {
		case <-s.notify:
		case <-deadline.C:
			return shellWaitResult(s, a.Cursor, a.MaxBytes, true)
		case <-ctx.Done():
			return shellWaitResult(s, a.Cursor, a.MaxBytes, true)
		}
	}
	return shellWaitResult(s, a.Cursor, a.MaxBytes, false)
}

func normalizeShellWaitTimeout(ms int) time.Duration {
	if ms <= 0 {
		ms = 30000
	}
	if ms < 1 {
		ms = 1
	}
	if ms > 300000 {
		ms = 300000
	}
	return time.Duration(ms) * time.Millisecond
}

func shellWaitResult(s *shellSession, cursor int64, maxBytes int, timedOut bool) (string, error) {
	if cursor < 0 {
		cursor = 0
	}
	out, next, start, truncated := s.output.readSince(cursor, maxBytes)
	out = policy.RedactText(out)
	done, exit, exitCode := shellSessionExitState(s)
	return jsonTool(map[string]any{
		"id":           s.ID,
		"done":         done,
		"timed_out":    timedOut && !done,
		"exit":         exit,
		"exit_code":    exitCode,
		"cursor":       cursor,
		"next_cursor":  next,
		"buffer_start": start,
		"truncated":    truncated,
		"log_path":     filepath.ToSlash(s.LogPath),
		"output":       out,
	}, 24000)
}

func (t *ShellStopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_stop", Description: "Stop a background shell session.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *ShellStopTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	s, err := getShellSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	done := shellSessionDone(s)
	if s.cmd != nil && s.cmd.Process != nil && !done {
		if s.tree != nil {
			s.tree.Terminate(s.cmd)
		} else {
			_ = s.cmd.Process.Kill()
		}
	}
	if done {
		s.closeLog()
	}
	return jsonTool(map[string]any{"id": s.ID, "stopped": true}, 4000)
}

func (t *ShellRemoveTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_remove", Description: "Remove a shell session from the local session registry. Refuses to remove running sessions unless force=true.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "force": map[string]any{"type": "boolean"}}, "required": []string{"id"}}}
}

func (t *ShellRemoveTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID    string `json:"id"`
		Force bool   `json:"force"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	id := strings.TrimSpace(a.ID)
	s, err := getShellSession(id, t.Owner)
	if err != nil {
		return "", err
	}
	done := shellSessionDone(s)
	if !done && !a.Force {
		return "", errors.New("shell session still running; set force=true or stop it first")
	}
	if !done && s.cmd != nil && s.cmd.Process != nil {
		if s.tree != nil {
			s.tree.Terminate(s.cmd)
		} else {
			_ = s.cmd.Process.Kill()
		}
	}
	s.closeLog()
	shellSessions.mu.Lock()
	delete(shellSessions.sessions, id)
	shellSessions.mu.Unlock()
	return jsonTool(map[string]any{"removed": id}, 4000)
}

func (t *ShellListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_list", Description: "List background shell sessions.", Parameters: map[string]any{"type": "object", "properties": map[string]any{}}}
}

func (t *ShellListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	shellSessions.mu.Lock()
	sessions := make([]*shellSession, 0, len(shellSessions.sessions))
	for _, s := range shellSessions.sessions {
		if strings.TrimSpace(t.Owner) != "" && s.Owner != strings.TrimSpace(t.Owner) {
			continue
		}
		sessions = append(sessions, s)
	}
	shellSessions.mu.Unlock()
	var out []map[string]any
	for _, s := range sessions {
		out = append(out, shellSessionSnapshot(s))
	}
	return jsonTool(out, 12000)
}

func (t *ShellStatusTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_status", Description: "Return structured status for one background shell session without reading output: done, exit code, cursor, buffer range, duration, and last stdin write.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *ShellStatusTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	s, err := getShellSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	return jsonTool(shellSessionSnapshot(s), 8000)
}

func (t *ShellProbeTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "shell_session_probe", Description: "Probe a background shell session in one call: structured status, optional incremental output, and optional TCP port readiness checks for dev servers, tests, scanners, or watchers.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "cursor": map[string]any{"type": "integer", "description": "Read output since this cursor; use next_cursor from prior reads."}, "max_bytes": map[string]any{"type": "integer"}, "wait_ms": map[string]any{"type": "integer", "description": "Optionally wait briefly for new output before returning."}, "read_output": map[string]any{"type": "boolean", "description": "Defaults true. Set false to return only status and port checks."}, "ports": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "host": map[string]any{"type": "string"}, "port": map[string]any{"type": "integer"}, "timeout_ms": map[string]any{"type": "integer"}}}}}, "required": []string{"id"}}}
}

func (t *ShellProbeTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID         string `json:"id"`
		Cursor     int64  `json:"cursor"`
		MaxBytes   int    `json:"max_bytes"`
		WaitMS     int    `json:"wait_ms"`
		ReadOutput *bool  `json:"read_output"`
		Ports      []struct {
			Name      string `json:"name"`
			Host      string `json:"host"`
			Port      int    `json:"port"`
			TimeoutMS int    `json:"timeout_ms"`
		} `json:"ports"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if len(a.Ports) > 20 {
		return "", errors.New("ports exceeds 20-item limit")
	}
	s, err := getShellSession(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	readOutput := true
	if a.ReadOutput != nil {
		readOutput = *a.ReadOutput
	}
	out := map[string]any{
		"id":     s.ID,
		"status": shellSessionSnapshot(s),
	}
	if readOutput {
		waitForShellOutput(ctx, s, a.Cursor, a.MaxBytes, a.WaitMS)
		text, next, start, truncated := s.output.readSince(maxInt64(a.Cursor, 0), a.MaxBytes)
		text = policy.RedactText(text)
		out["output"] = map[string]any{
			"cursor":       maxInt64(a.Cursor, 0),
			"next_cursor":  next,
			"buffer_start": start,
			"truncated":    truncated,
			"text":         text,
		}
	}
	if len(a.Ports) > 0 {
		checks := make([]map[string]any, 0, len(a.Ports))
		allOpen := true
		for i, p := range a.Ports {
			host := firstNonEmpty(p.Host, "127.0.0.1")
			if err := requireTCPInScope(host, p.Port, sc); err != nil {
				return "", fmt.Errorf("port probe %d: %w", i, err)
			}
			check := checkTCPPort(host, p.Port, normalizeDialTimeout(p.TimeoutMS))
			if strings.TrimSpace(p.Name) != "" {
				check["name"] = strings.TrimSpace(p.Name)
			}
			if check["open"] != true {
				allOpen = false
			}
			checks = append(checks, check)
		}
		out["ports"] = checks
		out["ports_ready"] = allOpen
	}
	return jsonTool(out, 24000)
}

func shellSessionSnapshot(s *shellSession) map[string]any {
	total, start, buffered := s.output.stats()
	done, exit, exitCode := shellSessionExitState(s)
	shellSessions.mu.Lock()
	writes := append([]shellSessionWrite(nil), s.Writes...)
	shellSessions.mu.Unlock()
	row := map[string]any{
		"id":             s.ID,
		"command":        policy.RedactText(s.Command),
		"shell":          s.Shell,
		"program":        s.Program,
		"dir":            policy.RedactText(filepath.ToSlash(s.Dir)),
		"pid":            s.PID,
		"env":            append([]string{}, s.Env...),
		"log_path":       filepath.ToSlash(s.LogPath),
		"done":           done,
		"exit":           exit,
		"exit_code":      exitCode,
		"started_at":     s.StartedAt,
		"duration_ms":    time.Since(s.StartedAt).Milliseconds(),
		"writes":         len(writes),
		"output_bytes":   total,
		"buffer_start":   start,
		"buffered_bytes": buffered,
		"next_cursor":    total,
	}
	if len(writes) > 0 {
		last := writes[len(writes)-1]
		row["last_write_at"] = last.At
		row["last_write"] = policy.RedactText(last.Text)
	}
	return row
}

func mergeCommandEnv(extra map[string]string) []string {
	// Do not pass the parent process's API keys, tokens, cookies, or other
	// credentials into model-requested commands by default. Normal execution
	// variables (PATH, HOME, toolchain variables, etc.) remain available, and
	// explicitly supplied variables are honored after validation by the caller.
	env := make([]string, 0, len(os.Environ())+len(extra))
	for _, item := range os.Environ() {
		key, _, ok := strings.Cut(item, "=")
		if !ok || sensitiveCommandEnvironmentKey(key) {
			continue
		}
		env = append(env, item)
	}
	index := map[string]int{}
	for i, item := range env {
		if k, _, ok := strings.Cut(item, "="); ok {
			index[strings.ToUpper(k)] = i
		}
	}
	for k, v := range extra {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		item := k + "=" + v
		key := strings.ToUpper(k)
		if i, ok := index[key]; ok {
			env[i] = item
		} else {
			index[key] = len(env)
			env = append(env, item)
		}
	}
	return env
}

func sensitiveCommandEnvironmentKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	for _, marker := range []string{"API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "COOKIE", "PRIVATE_KEY", "JWT", "CSRF", "XSRF", "SIGNATURE", "PASSPHRASE", "OTP"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func (t *PortCheckTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "port_check", Description: "Check whether a TCP host:port is accepting connections.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"host": map[string]any{"type": "string"}, "port": map[string]any{"type": "integer"}, "timeout_ms": map[string]any{"type": "integer"}}, "required": []string{"host", "port"}}}
}

func (t *PortCheckTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Host      string `json:"host"`
		Port      int    `json:"port"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	host := firstNonEmpty(a.Host, "127.0.0.1")
	if err := requireTCPInScope(host, a.Port, sc); err != nil {
		return "", err
	}
	return jsonTool(checkTCPPort(host, a.Port, normalizeDialTimeout(a.TimeoutMS)), 4000)
}

func requireTCPInScope(host string, port int, scope models.Scope) error {
	if port <= 0 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	address := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	candidate := "http://" + address
	if _, ok := agentloop.URLInScope(candidate, scope); !ok {
		return fmt.Errorf("TCP target %s is outside the authorized scope", address)
	}
	return nil
}

func waitForTCPPort(host string, port int, timeout time.Duration) map[string]any {
	start := time.Now()
	host = firstNonEmpty(strings.TrimSpace(host), "127.0.0.1")
	out := map[string]any{"host": host, "port": port, "open": false, "timeout_ms": timeout.Milliseconds()}
	if port <= 0 {
		out["error"] = "port must be positive"
		return out
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp", tcpAddress(host, port), 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			out["open"] = true
			out["duration_ms"] = time.Since(start).Milliseconds()
			return out
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	out["duration_ms"] = time.Since(start).Milliseconds()
	if lastErr != nil {
		out["error"] = lastErr.Error()
	}
	return out
}

func waitForShellOutput(ctx context.Context, s *shellSession, cursor int64, maxBytes, waitMS int) {
	if s == nil || waitMS <= 0 || waitMS > 30000 {
		return
	}
	_, next, _, _ := s.output.readSince(maxInt64(cursor, 0), maxBytes)
	if next != maxInt64(cursor, 0) || shellSessionDone(s) {
		return
	}
	timer := time.NewTimer(time.Duration(waitMS) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-s.notify:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func checkTCPPort(host string, port int, timeout time.Duration) map[string]any {
	host = firstNonEmpty(strings.TrimSpace(host), "127.0.0.1")
	out := map[string]any{"host": host, "port": port, "open": false, "timeout_ms": timeout.Milliseconds()}
	if port <= 0 {
		out["error"] = "port must be positive"
		return out
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", tcpAddress(host, port), timeout)
	out["duration_ms"] = time.Since(start).Milliseconds()
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	_ = conn.Close()
	out["open"] = true
	return out
}

func normalizeDialTimeout(ms int) time.Duration {
	if ms <= 0 {
		ms = 1000
	}
	if ms < 1 {
		ms = 1
	}
	if ms > 30000 {
		ms = 30000
	}
	return time.Duration(ms) * time.Millisecond
}

func tcpAddress(host string, port int) string {
	return net.JoinHostPort(firstNonEmpty(strings.TrimSpace(host), "127.0.0.1"), strconv.Itoa(port))
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func normalizePortWaitTimeout(ms int) time.Duration {
	if ms <= 0 {
		ms = 30000
	}
	if ms < 1 {
		ms = 1
	}
	if ms > 300000 {
		ms = 300000
	}
	return time.Duration(ms) * time.Millisecond
}

func getShellSession(id, owner string) (*shellSession, error) {
	shellSessions.mu.Lock()
	defer shellSessions.mu.Unlock()
	s := shellSessions.sessions[strings.TrimSpace(id)]
	if s == nil || strings.TrimSpace(owner) != "" && s.Owner != strings.TrimSpace(owner) {
		return nil, errors.New("shell session not found")
	}
	return s, nil
}

func shellSessionDone(s *shellSession) bool {
	done, _, _ := shellSessionExitState(s)
	return done
}

func shellSessionExitState(s *shellSession) (bool, string, *int) {
	if s == nil {
		return true, "", nil
	}
	shellSessions.mu.Lock()
	defer shellSessions.mu.Unlock()
	return s.Done, s.Exit, s.ExitCode
}

func jsonTool(v any, max int) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	out := string(b)
	if max > 0 && len(out) > max {
		out = clampString(out, max)
	}
	return out, nil
}

func stopAgentShells(agentID string) {
	shellSessions.mu.Lock()
	var owned []*shellSession
	for _, s := range shellSessions.sessions {
		if s.NotifyOwner == agentID || s.Owner == agentID {
			owned = append(owned, s)
		}
	}
	shellSessions.mu.Unlock()
	for _, s := range owned {
		if s.cmd != nil && s.cmd.Process != nil && !shellSessionDone(s) {
			if s.tree != nil {
				s.tree.Terminate(s.cmd)
			} else {
				_ = s.cmd.Process.Kill()
			}
		}
	}
}
