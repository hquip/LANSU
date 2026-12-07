package dap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	backgroundprocess "xbai/internal/process"
	"xbai/internal/processtree"
)

const (
	maxBufferedEvents = 500
	maxStderrBytes    = 64 << 10
)

// StartOptions configures a new DAP debug adapter session.
type StartOptions struct {
	Owner       string
	Root        string
	Adapter     string         // preset: "dlv"|"go"|"debugpy"|"python"|"lldb-dap"|"lldb"|"gdb"
	Command     string         // explicit adapter shell command (stdio)
	Argv        []string       // explicit adapter argv without shell (stdio)
	Address     string         // optional TCP DAP address (loopback-only unless AllowRemote)
	AllowRemote bool           // host-only opt-in for non-loopback TCP DAP servers
	Env         []string       // optional extra environment variables
	InitArgs    map[string]any // optional overrides merged into DAP initialize arguments
}

// EventRecord wraps a received DAP event with a monotonic cursor.
type EventRecord struct {
	Cursor     int64          `json:"cursor"`
	ReceivedAt time.Time      `json:"received_at"`
	Event      string         `json:"event"`
	Body       map[string]any `json:"body,omitempty"`
}

// InspectOptions configures a high-level stopped-state inspection snapshot.
type InspectOptions struct {
	ThreadID           int
	FrameID            int
	StackLevels        int
	MaxVarsPerScope    int
	Expressions        []string
	EvalContext        string // "watch" (default), "repl", "hover"
	MemoryReference    string
	MemoryOffset       int
	MemoryCount        int
	DisassembleRef     string
	DisassembleCount   int
	DisassembleOffset  int
}

// SessionSummary describes a live or finished DAP session.
type SessionSummary struct {
	ID              string    `json:"id"`
	Adapter         string    `json:"adapter,omitempty"`
	Transport       string    `json:"transport"`
	Command         string    `json:"command,omitempty"`
	Address         string    `json:"address,omitempty"`
	Root            string    `json:"root,omitempty"`
	StartedAt       time.Time `json:"started_at"`
	Done            bool      `json:"done"`
	Exit            string    `json:"exit,omitempty"`
	LastStopThread  int       `json:"last_stop_thread,omitempty"`
	LastStopReason  string    `json:"last_stop_reason,omitempty"`
	BufferedEvents  int       `json:"buffered_events"`
	LastEventCursor int64     `json:"last_event_cursor"`
}

// Session represents one active DAP connection over stdio or TCP.
type Session struct {
	ID        string
	Owner     string
	Adapter   string
	Transport string
	Command   string
	Address   string
	Root      string
	StartedAt time.Time

	writeMu sync.Mutex
	writer  io.Writer
	closer  io.Closer
	cmd     *exec.Cmd
	tree    processtree.Handle
	stderr  *boundedBuffer

	mu              sync.Mutex
	nextSeq         int
	pending         map[int]chan Message
	events          []EventRecord
	eventCursor     int64
	eventNotify     chan struct{}
	done            bool
	exitReason      string
	capabilities    map[string]any
	lastStopThread  int
	lastStopReason  string
	closedCh        chan struct{}
	closeOnce       sync.Once
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() >= b.max {
		return len(p), nil
	}
	remain := b.max - b.buf.Len()
	if len(p) > remain {
		_, _ = b.buf.Write(p[:remain])
	} else {
		_, _ = b.buf.Write(p)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// ResolveAdapterPreset resolves a friendly adapter alias into a default argv.
func ResolveAdapterPreset(adapter string) ([]string, string, error) {
	key := strings.ToLower(strings.TrimSpace(adapter))
	switch key {
	case "go", "delve", "dlv":
		return []string{"dlv", "dap"}, "go", nil
	case "python", "py", "debugpy":
		py := "python3"
		if runtime.GOOS == "windows" {
			if _, err := exec.LookPath("python3"); err != nil {
				py = "python"
			}
		}
		return []string{py, "-m", "debugpy.adapter"}, "python", nil
	case "lldb", "lldb-dap", "c", "cpp", "rust", "native":
		return []string{"lldb-dap"}, "lldb-dap", nil
	case "gdb":
		return []string{"gdb", "--interpreter=dap"}, "gdb", nil
	default:
		return nil, "", fmt.Errorf("unknown dap adapter preset %q (supported: dlv/go, debugpy/python, lldb-dap/lldb, gdb)", adapter)
	}
}

// Start spawns or connects to a DAP debug adapter and performs the initialize handshake.
func Start(ctx context.Context, opts StartOptions) (*Session, Message, error) {
	var (
		reader    *bufio.Reader
		writer    io.Writer
		closer    io.Closer
		cmd       *exec.Cmd
		tree      processtree.Handle
		stderrBuf *boundedBuffer
		transport string
		cmdLabel  string
		adapterID = strings.TrimSpace(opts.Adapter)
	)

	addr := strings.TrimSpace(opts.Address)
	if addr != "" {
		if !opts.AllowRemote && !isLoopbackAddress(addr) {
			return nil, Message{}, fmt.Errorf("dap TCP address %q must be loopback (127.0.0.1 / localhost / [::1])", addr)
		}
		dialer := net.Dialer{Timeout: 10 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, Message{}, fmt.Errorf("dial dap adapter %s: %w", addr, err)
		}
		transport = "tcp"
		reader = bufio.NewReader(conn)
		writer = conn
		closer = conn
		if adapterID == "" {
			adapterID = "tcp"
		}
	} else {
		var err error
		argv := append([]string(nil), opts.Argv...)
		if len(argv) == 0 && strings.TrimSpace(opts.Command) == "" && adapterID != "" {
			argv, adapterID, err = ResolveAdapterPreset(adapterID)
			if err != nil {
				return nil, Message{}, err
			}
		}
		if len(argv) > 0 {
			cmd = backgroundprocess.CommandContext(context.Background(), argv[0], argv[1:]...)
			cmdLabel = strings.Join(argv, " ")
		} else if strings.TrimSpace(opts.Command) != "" {
			cmd, err = adapterShellCommand(strings.TrimSpace(opts.Command))
			if err != nil {
				return nil, Message{}, err
			}
			cmdLabel = strings.TrimSpace(opts.Command)
		} else {
			return nil, Message{}, errors.New("dap start requires adapter, command, argv, or address")
		}
		if strings.TrimSpace(opts.Root) != "" {
			cmd.Dir = opts.Root
		}
		if len(opts.Env) > 0 {
			cmd.Env = append(cmd.Environ(), opts.Env...)
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, Message{}, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, Message{}, err
		}
		stderrBuf = &boundedBuffer{max: maxStderrBytes}
		cmd.Stderr = stderrBuf
		tree, err = processtree.Start(cmd, backgroundprocess.MemoryLimit(ctx))
		if err != nil {
			return nil, Message{}, fmt.Errorf("start dap adapter %q: %w", cmdLabel, err)
		}
		transport = "stdio"
		reader = bufio.NewReader(stdout)
		writer = stdin
		closer = stdin
		if adapterID == "" {
			adapterID = "custom"
		}
	}

	s := &Session{
		ID:          "dap-" + time.Now().UTC().Format("20060102-150405.000000000"),
		Owner:       strings.TrimSpace(opts.Owner),
		Adapter:     adapterID,
		Transport:   transport,
		Command:     cmdLabel,
		Address:     addr,
		Root:        opts.Root,
		StartedAt:   time.Now().UTC(),
		writer:      writer,
		closer:      closer,
		cmd:         cmd,
		tree:        tree,
		stderr:      stderrBuf,
		nextSeq:     1,
		pending:     map[int]chan Message{},
		eventNotify: make(chan struct{}),
		closedCh:    make(chan struct{}),
	}

	if cmd != nil {
		go func() {
			waitErr := cmd.Wait()
			if tree != nil {
				tree.Close()
			}
			reason := "0"
			if waitErr != nil {
				reason = waitErr.Error()
			}
			s.markDone(reason)
		}()
	}
	go s.readLoop(reader)

	initArgs := map[string]any{
		"clientID":                     "xbai",
		"clientName":                   "LANSU xbai DAP",
		"adapterID":                    adapterID,
		"pathFormat":                   "path",
		"linesStartAt1":                true,
		"columnsStartAt1":              true,
		"supportsVariableType":         true,
		"supportsMemoryReferences":     true,
		"supportsRunInTerminalRequest": false,
	}
	for k, v := range opts.InitArgs {
		initArgs[k] = v
	}

	resp, err := s.Request(ctx, "initialize", initArgs)
	if err != nil {
		_ = s.Close(context.Background(), true)
		return nil, Message{}, s.withStderr(fmt.Errorf("dap initialize failed: %w", err))
	}
	if !resp.Success {
		_ = s.Close(context.Background(), true)
		return nil, resp, s.withStderr(fmt.Errorf("dap initialize rejected: %s", resp.Message))
	}
	s.mu.Lock()
	s.capabilities = resp.Body
	s.mu.Unlock()
	return s, resp, nil
}

func (s *Session) readLoop(r *bufio.Reader) {
	defer s.markDone("eof")
	for {
		msg, err := ReadMessage(r)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.markDone(err.Error())
			}
			return
		}
		switch msg.Type {
		case "response":
			s.mu.Lock()
			ch := s.pending[msg.RequestSeq]
			delete(s.pending, msg.RequestSeq)
			s.mu.Unlock()
			if ch != nil {
				select {
				case ch <- msg:
				default:
				}
			}
		case "event":
			s.recordEvent(msg)
		case "request":
			// Automatically answer adapter reverse requests so headless debugging never deadlocks.
			s.sendReverseResponse(msg)
		}
	}
}

func (s *Session) sendReverseResponse(req Message) {
	s.mu.Lock()
	seq := s.nextSeq
	s.nextSeq++
	s.mu.Unlock()
	resp := Message{
		Seq:        seq,
		Type:       "response",
		RequestSeq: req.Seq,
		Command:    req.Command,
		Success:    false,
		Message:    fmt.Sprintf("reverse request %q is not supported in headless DAP client", req.Command),
	}
	s.writeMu.Lock()
	_ = WriteMessage(s.writer, resp)
	s.writeMu.Unlock()
}

func (s *Session) recordEvent(msg Message) {
	s.mu.Lock()
	s.eventCursor++
	rec := EventRecord{
		Cursor:     s.eventCursor,
		ReceivedAt: time.Now().UTC(),
		Event:      msg.Event,
		Body:       msg.Body,
	}
	s.events = append(s.events, rec)
	if len(s.events) > maxBufferedEvents {
		s.events = append([]EventRecord(nil), s.events[len(s.events)-maxBufferedEvents:]...)
	}
	if msg.Event == "stopped" && msg.Body != nil {
		if tid, ok := asInt(msg.Body["threadId"]); ok {
			s.lastStopThread = tid
		}
		if reason, ok := msg.Body["reason"].(string); ok {
			s.lastStopReason = reason
		}
	}
	if msg.Event == "continued" {
		s.lastStopReason = ""
	}
	old := s.eventNotify
	s.eventNotify = make(chan struct{})
	close(old)
	s.mu.Unlock()
}

func (s *Session) markDone(reason string) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.done = true
		if s.exitReason == "" {
			s.exitReason = reason
		}
		for seq, ch := range s.pending {
			delete(s.pending, seq)
			close(ch)
		}
		old := s.eventNotify
		s.eventNotify = make(chan struct{})
		close(old)
		close(s.closedCh)
		s.mu.Unlock()
	})
}

// Request sends a DAP command and waits for its matching response.
func (s *Session) Request(ctx context.Context, command string, arguments map[string]any) (Message, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return Message{}, errors.New("dap command is required")
	}
	s.mu.Lock()
	if s.done {
		reason := s.exitReason
		s.mu.Unlock()
		return Message{}, s.withStderr(fmt.Errorf("dap session %s is already closed (%s)", s.ID, reason))
	}
	seq := s.nextSeq
	s.nextSeq++
	ch := make(chan Message, 1)
	s.pending[seq] = ch
	s.mu.Unlock()

	msg := Message{
		Seq:       seq,
		Type:      "request",
		Command:   command,
		Arguments: arguments,
	}
	s.writeMu.Lock()
	writeErr := WriteMessage(s.writer, msg)
	s.writeMu.Unlock()
	if writeErr != nil {
		s.mu.Lock()
		delete(s.pending, seq)
		s.mu.Unlock()
		return Message{}, s.withStderr(fmt.Errorf("write dap %s: %w", command, writeErr))
	}

	select {
	case <-ctx.Done():
		s.mu.Lock()
		delete(s.pending, seq)
		s.mu.Unlock()
		return Message{}, s.withStderr(fmt.Errorf("dap %s timed out/canceled: %w", command, ctx.Err()))
	case resp, ok := <-ch:
		if !ok {
			return Message{}, s.withStderr(fmt.Errorf("dap session closed while awaiting %s response", command))
		}
		return resp, nil
	}
}

// Events returns buffered events with Cursor > afterCursor (optionally filtered by eventNames).
// If wait > 0 and no matching events exist yet, it waits until one arrives, wait elapses, or ctx ends.
func (s *Session) Events(ctx context.Context, afterCursor int64, eventNames []string, wait time.Duration) ([]EventRecord, int64) {
	want := map[string]bool{}
	for _, name := range eventNames {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			want[strings.ToLower(trimmed)] = true
		}
	}
	match := func(ev EventRecord) bool {
		if ev.Cursor <= afterCursor {
			return false
		}
		if len(want) == 0 {
			return true
		}
		return want[strings.ToLower(ev.Event)]
	}
	collect := func() ([]EventRecord, int64, chan struct{}, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		var out []EventRecord
		for _, ev := range s.events {
			if match(ev) {
				out = append(out, ev)
			}
		}
		return out, s.eventCursor, s.eventNotify, s.done
	}

	out, cursor, notify, done := collect()
	if len(out) > 0 || wait <= 0 || done {
		return out, cursor
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			out, cursor, _, _ = collect()
			return out, cursor
		case <-timer.C:
			out, cursor, _, _ = collect()
			return out, cursor
		case <-notify:
			out, cursor, notify, done = collect()
			if len(out) > 0 || done {
				return out, cursor
			}
		}
	}
}

// Inspect gathers a structured stopped-state snapshot (threads, stack frames,
// scopes, variables, optional evaluate expressions, readMemory, and disassemble)
// in one ergonomic operation.
func (s *Session) Inspect(ctx context.Context, opts InspectOptions) (map[string]any, error) {
	result := map[string]any{
		"session_id": s.ID,
	}

	threadsResp, err := s.Request(ctx, "threads", nil)
	if err != nil {
		return nil, err
	}
	if !threadsResp.Success {
		return nil, fmt.Errorf("dap threads failed: %s", threadsResp.Message)
	}
	threads, _ := threadsResp.Body["threads"].([]any)
	result["threads"] = threads

	threadID := opts.ThreadID
	if threadID <= 0 {
		s.mu.Lock()
		threadID = s.lastStopThread
		s.mu.Unlock()
	}
	if threadID <= 0 && len(threads) > 0 {
		if first, ok := threads[0].(map[string]any); ok {
			if id, ok := asInt(first["id"]); ok {
				threadID = id
			}
		}
	}
	result["thread_id"] = threadID

	levels := opts.StackLevels
	if levels <= 0 || levels > 50 {
		levels = 10
	}
	frameID := opts.FrameID
	if threadID > 0 {
		stackResp, err := s.Request(ctx, "stackTrace", map[string]any{
			"threadId":   threadID,
			"startFrame": 0,
			"levels":     levels,
		})
		if err != nil {
			return nil, err
		}
		if stackResp.Success {
			frames, _ := stackResp.Body["stackFrames"].([]any)
			result["stack_frames"] = frames
			if frameID <= 0 && len(frames) > 0 {
				if top, ok := frames[0].(map[string]any); ok {
					if id, ok := asInt(top["id"]); ok {
						frameID = id
					}
				}
			}
		} else {
			result["stack_error"] = stackResp.Message
		}
	}
	result["frame_id"] = frameID

	maxVars := opts.MaxVarsPerScope
	if maxVars <= 0 || maxVars > 100 {
		maxVars = 40
	}
	if frameID > 0 {
		scopesResp, err := s.Request(ctx, "scopes", map[string]any{"frameId": frameID})
		if err == nil && scopesResp.Success {
			rawScopes, _ := scopesResp.Body["scopes"].([]any)
			var scopeSnapshots []map[string]any
			for _, item := range rawScopes {
				sc, ok := item.(map[string]any)
				if !ok {
					continue
				}
				snap := map[string]any{
					"name":      sc["name"],
					"expensive": sc["expensive"],
				}
				ref, _ := asInt(sc["variablesReference"])
				snap["variables_reference"] = ref
				if ref > 0 {
					varsResp, vErr := s.Request(ctx, "variables", map[string]any{
						"variablesReference": ref,
						"count":              maxVars,
					})
					if vErr == nil && varsResp.Success {
						snap["variables"] = varsResp.Body["variables"]
					} else if vErr != nil {
						snap["error"] = vErr.Error()
					} else {
						snap["error"] = varsResp.Message
					}
				}
				scopeSnapshots = append(scopeSnapshots, snap)
			}
			result["scopes"] = scopeSnapshots
		}
	}

	if len(opts.Expressions) > 0 {
		evalCtx := strings.TrimSpace(opts.EvalContext)
		if evalCtx == "" {
			evalCtx = "watch"
		}
		evals := make([]map[string]any, 0, len(opts.Expressions))
		for _, expr := range opts.Expressions {
			expr = strings.TrimSpace(expr)
			if expr == "" {
				continue
			}
			evalArgs := map[string]any{
				"expression": expr,
				"context":    evalCtx,
			}
			if frameID > 0 {
				evalArgs["frameId"] = frameID
			}
			eResp, eErr := s.Request(ctx, "evaluate", evalArgs)
			entry := map[string]any{"expression": expr}
			if eErr != nil {
				entry["error"] = eErr.Error()
			} else if !eResp.Success {
				entry["error"] = eResp.Message
			} else {
				entry["result"] = eResp.Body["result"]
				entry["type"] = eResp.Body["type"]
				if vref, ok := asInt(eResp.Body["variablesReference"]); ok && vref > 0 {
					entry["variables_reference"] = vref
				}
			}
			evals = append(evals, entry)
		}
		result["evaluations"] = evals
	}

	if ref := strings.TrimSpace(opts.MemoryReference); ref != "" && opts.MemoryCount > 0 {
		count := min(opts.MemoryCount, 4096)
		mResp, mErr := s.Request(ctx, "readMemory", map[string]any{
			"memoryReference": ref,
			"offset":          opts.MemoryOffset,
			"count":           count,
		})
		if mErr != nil {
			result["memory_error"] = mErr.Error()
		} else if !mResp.Success {
			result["memory_error"] = mResp.Message
		} else {
			result["memory"] = mResp.Body
		}
	}

	if ref := strings.TrimSpace(opts.DisassembleRef); ref != "" && opts.DisassembleCount > 0 {
		count := min(opts.DisassembleCount, 128)
		dResp, dErr := s.Request(ctx, "disassemble", map[string]any{
			"memoryReference":   ref,
			"instructionOffset": opts.DisassembleOffset,
			"instructionCount":  count,
			"resolveSymbols":    true,
		})
		if dErr != nil {
			result["disassembly_error"] = dErr.Error()
		} else if !dResp.Success {
			result["disassembly_error"] = dResp.Message
		} else {
			result["disassembly"] = dResp.Body
		}
	}

	return result, nil
}

// Summary returns a thread-safe status snapshot of the session.
func (s *Session) Summary() SessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SessionSummary{
		ID:              s.ID,
		Adapter:         s.Adapter,
		Transport:       s.Transport,
		Command:         s.Command,
		Address:         s.Address,
		Root:            s.Root,
		StartedAt:       s.StartedAt,
		Done:            s.done,
		Exit:            s.exitReason,
		LastStopThread:  s.lastStopThread,
		LastStopReason:  s.lastStopReason,
		BufferedEvents:  len(s.events),
		LastEventCursor: s.eventCursor,
	}
}

// Capabilities returns a copy of the adapter's initialize response body.
func (s *Session) Capabilities() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.capabilities) == 0 {
		return nil
	}
	cp := make(map[string]any, len(s.capabilities))
	for k, v := range s.capabilities {
		cp[k] = v
	}
	return cp
}

// Close sends a best-effort DAP disconnect, closes transport handles, and
// kills the adapter process tree if still running.
func (s *Session) Close(ctx context.Context, terminateDebuggee bool) error {
	s.mu.Lock()
	alreadyDone := s.done
	s.mu.Unlock()
	if !alreadyDone {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, _ = s.Request(dctx, "disconnect", map[string]any{
			"restart":           false,
			"terminateDebuggee": terminateDebuggee,
		})
		cancel()
	}
	if s.closer != nil {
		_ = s.closer.Close()
	}
	if s.tree != nil {
		s.tree.Terminate(s.cmd)
		s.tree.Close()
	} else if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	s.markDone("closed")
	return nil
}

func (s *Session) withStderr(err error) error {
	if err == nil {
		return nil
	}
	stderr := s.stderr.String()
	if stderr == "" {
		return err
	}
	if len(stderr) > 2000 {
		stderr = stderr[:2000] + "..."
	}
	return fmt.Errorf("%w; stderr: %s", err, stderr)
}

func adapterShellCommand(command string) (*exec.Cmd, error) {
	if strings.TrimSpace(command) == "" {
		return nil, errors.New("empty dap adapter command")
	}
	if strings.ContainsAny(command, " \t\r\n\"'") {
		if filepath.Separator == '\\' {
			return backgroundprocess.CommandContext(context.Background(), "powershell", "-NoProfile", "-Command", command), nil
		}
		return backgroundprocess.CommandContext(context.Background(), "sh", "-c", command), nil
	}
	return backgroundprocess.CommandContext(context.Background(), command), nil
}

func isLoopbackAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case int64:
		return int(x), true
	default:
		return 0, false
	}
}
