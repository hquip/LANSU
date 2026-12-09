package mcp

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
	"strings"
	"sync"
	"sync/atomic"

	"xbai/internal/process"
)

const maxStdioMessageBytes = 8 << 20

var errStdioMessageTooLarge = errors.New("mcp stdio message exceeds size limit")

type stdioWriteReq struct {
	data  []byte
	ctx   context.Context
	state atomic.Int32 // 0=queued, 1=writing, 2=canceled
	done  chan error
}

// stdioTransport speaks newline-delimited JSON-RPC 2.0 over a child process's
// stdin/stdout — the MCP "stdio" transport. Each message is a single line of
// UTF-8 JSON with no embedded newlines. This lets the client launch and talk to
// stdio MCP servers (e.g. `npx js-reverse-mcp`) that are not exposed over SSE.
type stdioTransport struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr *ringBuffer

	writeMu     sync.Mutex
	writeCh     chan *stdioWriteReq
	writeClosed bool
	closing     chan struct{}

	nextID  int64
	mu      sync.Mutex
	pending map[int64]chan jsonrpcMessage

	done        chan struct{}
	closeMu     sync.Once
	closeTree   func()
	progress    atomic.Pointer[progressRegistry]
	peerReplies peerReplyLimiter
	peerCtx     context.Context
	peerCancel  context.CancelFunc
}

// dialStdio launches the MCP server as a child process and starts reading its
// stdout. Inherited credential-like variables are removed; env entries are
// explicit overrides supplied by the MCP configuration.
func dialStdio(_ context.Context, command string, args, env []string, workingDir ...string) (*stdioTransport, error) {
	if strings.TrimSpace(command) == "" {
		return nil, fmt.Errorf("mcp stdio: empty command")
	}
	// Deliberately NOT exec.CommandContext: the child must outlive the (short)
	// Connect context; its lifetime is owned by close().
	cmd := backgroundprocess.Command(command, args...)
	cmd.Env = childEnvironment(env)
	if len(workingDir) > 0 && strings.TrimSpace(workingDir[0]) != "" {
		cmd.Dir = strings.TrimSpace(workingDir[0])
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp stdio stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp stdio stdout: %w", err)
	}
	rb := newRingBuffer(8 << 10)
	cmd.Stderr = rb
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcp stdio start %q: %w", command, err)
	}
	closeTree, err := containMCPProcess(cmd)
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("mcp stdio process containment: %w", err)
	}
	peerCtx, peerCancel := context.WithCancel(context.Background())
	t := &stdioTransport{
		cmd:       cmd,
		stdin:     stdin,
		stdout:    stdout,
		stderr:    rb,
		pending:   map[int64]chan jsonrpcMessage{},
		done:      make(chan struct{}),
		closeTree: closeTree,
		peerCtx:   peerCtx, peerCancel: peerCancel,
	}
	go t.readLoop()
	return t, nil
}

// childEnvironment keeps ordinary process settings but strips inherited
// credentials. A configured MCP env entry is explicit and is therefore kept,
// including secret values needed by that server.
func childEnvironment(explicit []string) []string {
	values := make(map[string]string)
	order := make([]string, 0)
	add := func(raw string, inherited bool) {
		key, value, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return
		}
		if inherited && sensitiveEnvironmentKey(key) {
			return
		}
		if _, exists := values[key]; !exists {
			order = append(order, key)
		}
		values[key] = value
	}
	for _, raw := range os.Environ() {
		add(raw, true)
	}
	for _, raw := range explicit {
		add(raw, false)
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, key+"="+values[key])
	}
	return out
}

func sensitiveEnvironmentKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	for _, marker := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "COOKIE", "PRIVATE"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

// readLoop parses bounded newline-delimited JSON-RPC from the child's stdout.
func (t *stdioTransport) readLoop() {
	defer close(t.done)
	if t.peerCancel != nil {
		defer t.peerCancel()
	}
	r := bufio.NewReaderSize(t.stdout, 64*1024)
	for {
		line, err := readBoundedStdioLine(r, maxStdioMessageBytes)
		if len(line) > 0 {
			t.dispatch(line)
		}
		if err != nil {
			if errors.Is(err, errStdioMessageTooLarge) && t.cmd != nil && t.cmd.Process != nil {
				_ = t.cmd.Process.Kill()
			}
			return
		}
	}
}

func readBoundedStdioLine(reader *bufio.Reader, max int) ([]byte, error) {
	if reader == nil || max <= 0 {
		return nil, errStdioMessageTooLarge
	}
	line := make([]byte, 0, min(max, 64*1024))
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(fragment) > max-len(line) {
			return nil, errStdioMessageTooLarge
		}
		line = append(line, fragment...)
		switch {
		case err == nil:
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(line) > 0:
			return line, io.EOF
		default:
			return line, err
		}
	}
}

// dispatch routes a JSON-RPC response to the waiting caller. Non-JSON lines
// (some servers print logs to stdout) and server-initiated messages are ignored.
func (t *stdioTransport) dispatch(b []byte) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return
	}
	if handled, reply := routePeerMessage(b, t.progress.Load(), nil); handled {
		if reply != nil {
			t.peerReplies.send(t.peerCtx, reply, t.writePeerResponse, func() { _ = t.close() })
		}
		return
	}
	var msg jsonrpcMessage
	if err := json.Unmarshal(b, &msg); err != nil {
		return
	}
	if msg.ID == nil {
		return
	}
	decoded, err := decodeHTTPRPCResponse(b, *msg.ID)
	if err != nil {
		return
	}
	t.mu.Lock()
	ch, ok := t.pending[*msg.ID]
	if ok {
		delete(t.pending, *msg.ID)
	}
	t.mu.Unlock()
	if ok {
		ch <- *decoded
	}
}

func (t *stdioTransport) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := atomic.AddInt64(&t.nextID, 1)
	ch := make(chan jsonrpcMessage, 1)

	t.mu.Lock()
	t.pending[id] = ch
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.pending, id)
		t.mu.Unlock()
	}()

	if err := t.write(ctx, &jsonrpcMessage{JSONRPC: "2.0", ID: &id, Method: method, Params: mustRaw(params)}); err != nil {
		return nil, err
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, fmt.Errorf("mcp stdio: process exited waiting for %s response%s", method, t.stderrHint())
	case msg := <-ch:
		if msg.Error != nil {
			return nil, fmt.Errorf("rpc error %d: %s", msg.Error.Code, msg.Error.Message)
		}
		return msg.Result, nil
	}
}

func (t *stdioTransport) notify(ctx context.Context, method string, params any) error {
	return t.write(ctx, &jsonrpcMessage{JSONRPC: "2.0", Method: method, Params: mustRaw(params)})
}

func (t *stdioTransport) write(ctx context.Context, msg *jsonrpcMessage) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return t.writeEncoded(ctx, b)
}
func (t *stdioTransport) setProgressRegistry(registry *progressRegistry) { t.progress.Store(registry) }
func (t *stdioTransport) writePeerResponse(ctx context.Context, raw json.RawMessage) error {
	return t.writeEncoded(ctx, raw)
}

func (t *stdioTransport) initWriter() (chan *stdioWriteReq, chan struct{}, bool) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closing == nil {
		t.closing = make(chan struct{})
	}
	if t.writeClosed {
		return nil, t.closing, false
	}
	if t.writeCh == nil {
		t.writeCh = make(chan *stdioWriteReq, 16)
		go t.writeLoop(t.writeCh, t.closing)
	}
	return t.writeCh, t.closing, true
}

func (t *stdioTransport) markWriteClosed() {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closing == nil {
		t.closing = make(chan struct{})
	}
	if !t.writeClosed {
		t.writeClosed = true
		close(t.closing)
	}
}

func (t *stdioTransport) writeLoop(ch chan *stdioWriteReq, closing chan struct{}) {
	for {
		select {
		case <-closing:
			return
		case <-t.done:
			return
		case req := <-ch:
			if req == nil {
				continue
			}
			select {
			case <-closing:
				return
			case <-t.done:
				return
			default:
			}
			if req.ctx.Err() != nil || !req.state.CompareAndSwap(0, 1) {
				continue
			}
			if _, err := t.stdin.Write(req.data); err != nil {
				req.done <- fmt.Errorf("mcp stdio write: %w", err)
				continue
			}
			req.done <- nil
		}
	}
}

func (t *stdioTransport) writeEncoded(ctx context.Context, b []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(b) > maxStdioMessageBytes {
		return fmt.Errorf("mcp stdio request exceeds %d bytes", maxStdioMessageBytes)
	}
	if t.stdin == nil {
		return errors.New("mcp stdio write: transport closed")
	}
	ch, closing, ok := t.initWriter()
	if !ok {
		return errors.New("mcp stdio write: transport closed")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-closing:
		return errors.New("mcp stdio write: transport closed")
	case <-t.done:
		return errors.New("mcp stdio write: transport closed")
	default:
	}
	payload := make([]byte, len(b)+1)
	copy(payload, b)
	payload[len(b)] = '\n'
	req := &stdioWriteReq{data: payload, ctx: ctx, done: make(chan error, 1)}
	select {
	case ch <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-closing:
		return errors.New("mcp stdio write: transport closed")
	case <-t.done:
		return errors.New("mcp stdio write: transport closed")
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		if !req.state.CompareAndSwap(0, 2) {
			select {
			case err := <-req.done:
				return err
			default:
			}
			// An in-flight write may be wedged on a full pipe or partially written;
			// mark closed immediately and tear down the child so subsequent calls
			// fail fast and the writer goroutine unblocks.
			t.markWriteClosed()
			go func() { _ = t.close() }()
		}
		return ctx.Err()
	case <-closing:
		return errors.New("mcp stdio write: transport closed")
	case <-t.done:
		return errors.New("mcp stdio write: transport closed")
	}
}

func (t *stdioTransport) stderrHint() string {
	if t.stderr == nil {
		return ""
	}
	s := strings.TrimSpace(t.stderr.String())
	if s == "" {
		return ""
	}
	return ": " + truncate(s, 300)
}

func (t *stdioTransport) close() error {
	t.markWriteClosed()
	t.closeMu.Do(func() {
		if t.peerCancel != nil {
			t.peerCancel()
		}
		// Terminate the child process tree before closing stdin so an in-flight
		// synchronous pipe write on Windows unblocks instead of stalling CloseHandle.
		if t.cmd != nil && t.cmd.Process != nil {
			if t.closeTree != nil {
				t.closeTree()
			}
			_ = t.cmd.Process.Kill()
		}
		if t.stdin != nil {
			_ = t.stdin.Close()
		}
		if t.stdout != nil {
			_ = t.stdout.Close()
		}
		if t.cmd != nil {
			_ = t.cmd.Wait()
		}
	})
	return nil
}

// ringBuffer is a tiny thread-safe last-N-bytes capture used to surface a child
// process's stderr in error messages.
type ringBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func newRingBuffer(max int) *ringBuffer { return &ringBuffer{max: max} }

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	if len(r.buf) > r.max {
		r.buf = r.buf[len(r.buf)-r.max:]
	}
	return len(p), nil
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.buf)
}
