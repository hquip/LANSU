package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// jsonrpcMessage is a JSON-RPC 2.0 request, response or notification. The same
// struct serves all three so we can both send and decode with one type.
type jsonrpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonrpcError   `json:"error,omitempty"`
}

type jsonrpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// sseTransport owns the long-lived SSE GET stream plus the POST endpoint the
// server advertises, and multiplexes JSON-RPC responses back to callers by id.
type sseTransport struct {
	httpClient  *http.Client
	sseURL      string
	headers     map[string]string
	rootCtx     context.Context
	closed      atomic.Bool
	progress    atomic.Pointer[progressRegistry]
	peerReplies peerReplyLimiter

	endpoint    string // resolved POST URL, set from the `endpoint` SSE event
	endpointErr error
	endpointCh  chan struct{}
	endpointMu  sync.Once

	body   io.ReadCloser
	cancel context.CancelFunc

	nextID  int64
	mu      sync.Mutex
	pending map[int64]chan jsonrpcMessage

	done    chan struct{}
	closeMu sync.Once
}

// dialSSE opens the SSE stream and waits for the server's endpoint event so the
// transport is ready to POST requests.
func dialSSE(ctx context.Context, sseURL string, httpClient *http.Client, headers ...map[string]string) (*sseTransport, error) {
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	// Keep the stream tied to the caller so cancellation closes it, while the
	// transport's response-header timeout prevents an unreachable endpoint from
	// hanging startup forever. ResponseHeaderTimeout does not terminate the
	// already-established long-lived body.
	streamCtx, cancel := context.WithCancel(ctx)
	dialClient := withResponseHeaderTimeout(httpClient, 30*time.Second)

	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	var configuredHeaders map[string]string
	if len(headers) > 0 {
		configuredHeaders = cloneHeaders(headers[0])
		if err := validateHTTPHeaders(configuredHeaders); err != nil {
			cancel()
			return nil, fmt.Errorf("mcp sse headers: %w", err)
		}
		applyHTTPHeaders(req.Header, configuredHeaders)
	}

	resp, err := dialClient.Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("mcp sse dial %s: %s", redactURL(sseURL), redactHTTPError(err.Error(), sseURL, configuredHeaders, ""))
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("mcp sse dial %s: status %d: %s", redactURL(sseURL), resp.StatusCode, redactHTTPError(strings.TrimSpace(string(b)), sseURL, configuredHeaders, ""))
	}

	t := &sseTransport{
		httpClient: dialClient,
		sseURL:     sseURL,
		headers:    configuredHeaders,
		rootCtx:    streamCtx,
		endpointCh: make(chan struct{}),
		body:       resp.Body,
		cancel:     cancel,
		pending:    map[int64]chan jsonrpcMessage{},
		done:       make(chan struct{}),
	}
	go t.readLoop()

	// Wait for the endpoint advertisement (or failure), bounded both by the
	// caller and by a fixed handshake budget. A server that keeps the stream
	// open without advertising an endpoint must not hold CLI startup forever.
	waitTimer := time.NewTimer(30 * time.Second)
	defer waitTimer.Stop()
	select {
	case <-t.endpointCh:
		if t.endpointErr != nil {
			_ = t.close()
			return nil, t.endpointErr
		}
		return t, nil
	case <-t.done:
		return nil, fmt.Errorf("mcp sse %s: stream closed before endpoint event", redactURL(sseURL))
	case <-ctx.Done():
		_ = t.close()
		return nil, fmt.Errorf("mcp sse %s: %w (no endpoint event)", redactURL(sseURL), ctx.Err())
	case <-waitTimer.C:
		_ = t.close()
		return nil, fmt.Errorf("mcp sse %s: endpoint event timeout", redactURL(sseURL))
	}
}

// readLoop parses the SSE byte stream into events and dispatches them.
func (t *sseTransport) readLoop() {
	defer close(t.done)

	const maxSSEEventBytes = 32 << 20
	sc := bufio.NewScanner(t.body)
	sc.Buffer(make([]byte, 0, 64*1024), maxSSEEventBytes)

	var event string
	var data bytes.Buffer
	flush := func() {
		if event == "" && data.Len() == 0 {
			return
		}
		name := event
		if name == "" {
			name = "message"
		}
		payload := strings.TrimSuffix(data.String(), "\n")
		t.handleEvent(name, payload)
		event = ""
		data.Reset()
	}

	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, ":"):
			// comment / heartbeat
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(line[len("event:"):])
			if len(event) > maxSSEEventBytes {
				_ = t.body.Close()
				return
			}
		case strings.HasPrefix(line, "data:"):
			payload := strings.TrimPrefix(line[len("data:"):], " ")
			if len(payload)+1 > maxSSEEventBytes-data.Len() {
				_ = t.body.Close()
				return
			}
			data.WriteString(payload)
			data.WriteByte('\n')
		default:
			// id:, retry:, or unknown field — ignore.
		}
	}
	if sc.Err() == nil {
		flush()
	}
}

func (t *sseTransport) handleEvent(name, payload string) {
	switch name {
	case "endpoint":
		t.setEndpoint(payload)
	default: // "message" and anything else carrying JSON-RPC
		t.dispatch([]byte(payload))
	}
}

// setEndpoint resolves the advertised endpoint (absolute or relative to the SSE
// URL) and unblocks dialSSE exactly once.
func (t *sseTransport) setEndpoint(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	resolved := raw
	if base, err := url.Parse(t.sseURL); err == nil {
		if ref, err := url.Parse(raw); err == nil {
			resolved = base.ResolveReference(ref).String()
		}
	}
	if !sameOrigin(t.sseURL, resolved) {
		t.endpointMu.Do(func() {
			t.endpointErr = fmt.Errorf("mcp sse endpoint %s is outside the configured origin", redactURL(resolved))
			close(t.endpointCh)
		})
		return
	}
	t.endpointMu.Do(func() {
		t.endpoint = resolved
		close(t.endpointCh)
	})
}

func sameOrigin(a, b string) bool {
	left, errLeft := url.Parse(strings.TrimSpace(a))
	right, errRight := url.Parse(strings.TrimSpace(b))
	if errLeft != nil || errRight != nil || left == nil || right == nil {
		return false
	}
	if !((strings.EqualFold(left.Scheme, "http") || strings.EqualFold(left.Scheme, "https")) && strings.EqualFold(left.Scheme, right.Scheme)) {
		return false
	}
	if left.User != nil || right.User != nil || !strings.EqualFold(left.Hostname(), right.Hostname()) {
		return false
	}
	return effectivePort(left) == effectivePort(right)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return "[invalid-url]"
	}
	u.RawQuery = ""
	u.Fragment = ""
	if u.User != nil {
		u.User = nil
	}
	return u.String()
}

func withResponseHeaderTimeout(client *http.Client, timeout time.Duration) *http.Client {
	if client == nil {
		return &http.Client{}
	}
	clone := *client
	// MCP endpoints may carry bearer credentials and non-idempotent tool calls.
	// Disable redirects so net/http cannot rewrite POST to GET or forward a
	// credential to an endpoint the operator did not configure.
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	if base, ok := transport.(*http.Transport); ok {
		copyTransport := base.Clone()
		copyTransport.ResponseHeaderTimeout = timeout
		clone.Transport = copyTransport
	}
	return &clone
}

// dispatch routes a JSON-RPC response to the waiting caller. Server-initiated
// requests/notifications (no matching pending id) are ignored.
func (t *sseTransport) dispatch(b []byte) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return
	}
	if handled, reply := routePeerMessage(b, t.progress.Load(), func(value string) string { return redactHTTPError(value, t.endpoint, t.headers, "") }); handled {
		if reply != nil {
			t.peerReplies.send(t.rootCtx, reply, t.postPeerResponse, func() { _ = t.close() })
		}
		return
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil || fields == nil {
		return
	}
	rawID, ok := fields["id"]
	if !ok || bytes.Equal(bytes.TrimSpace(rawID), []byte("null")) {
		return // notification or request from server; not supported
	}
	var id int64
	if err := json.Unmarshal(rawID, &id); err != nil {
		return
	}
	t.mu.Lock()
	ch, pending := t.pending[id]
	t.mu.Unlock()
	if !pending {
		return
	}
	msg, err := decodeHTTPRPCResponse(b, id)
	if errors.Is(err, errNoMatchingResponse) {
		return // server-originated request with a colliding id
	}
	if err != nil {
		msg = &jsonrpcMessage{JSONRPC: "2.0", ID: &id, Error: &jsonrpcError{Code: -32603, Message: "invalid JSON-RPC response"}}
	}
	t.mu.Lock()
	ch, pending = t.pending[id]
	if pending {
		delete(t.pending, id)
	}
	t.mu.Unlock()
	if pending {
		ch <- *msg
	}
}

// call sends a JSON-RPC request and blocks until the matching response arrives,
// the context is done, or the stream closes.
func (t *sseTransport) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if t.closed.Load() {
		return nil, fmt.Errorf("mcp: SSE transport is closed")
	}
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

	if err := t.post(ctx, &jsonrpcMessage{JSONRPC: "2.0", ID: &id, Method: method, Params: mustRaw(params)}); err != nil {
		return nil, err
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, fmt.Errorf("mcp: stream closed waiting for %s response", method)
	case msg := <-ch:
		if msg.Error != nil {
			return nil, fmt.Errorf("rpc error %d: %s", msg.Error.Code, redactHTTPError(msg.Error.Message, t.endpoint, t.headers, ""))
		}
		return msg.Result, nil
	}
}

// notify sends a JSON-RPC notification (no id, no response expected).
func (t *sseTransport) notify(ctx context.Context, method string, params any) error {
	return t.post(ctx, &jsonrpcMessage{JSONRPC: "2.0", Method: method, Params: mustRaw(params)})
}

func (t *sseTransport) post(ctx context.Context, msg *jsonrpcMessage) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return t.postEncoded(ctx, b, msg.Method)
}

func (t *sseTransport) setProgressRegistry(registry *progressRegistry) { t.progress.Store(registry) }
func (t *sseTransport) postPeerResponse(ctx context.Context, raw json.RawMessage) error {
	return t.postEncoded(ctx, raw, "peer response")
}
func (t *sseTransport) postEncoded(ctx context.Context, b []byte, method string) error {
	if t.endpoint == "" {
		return fmt.Errorf("mcp: no endpoint advertised")
	}
	if t.closed.Load() {
		return fmt.Errorf("mcp: SSE transport is closed")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	requestCtx, requestCancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.rootCtx, requestCancel)
	defer func() {
		stop()
		requestCancel()
	}()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, t.endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	applyHTTPHeaders(req.Header, t.headers)
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("mcp post %s: %s", method, redactHTTPError(err.Error(), t.endpoint, t.headers, ""))
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcp post %s: status %d: %s", method, resp.StatusCode, redactHTTPError(truncate(strings.TrimSpace(string(rb)), 300), t.endpoint, t.headers, ""))
	}
	// Some servers (Streamable HTTP style) return the JSON-RPC response inline
	// on the POST instead of (or in addition to) the SSE stream; deliver it too.
	if len(bytes.TrimSpace(rb)) > 0 {
		t.dispatch(rb)
	}
	return nil
}

func (t *sseTransport) close() error {
	t.closeMu.Do(func() {
		t.closed.Store(true)
		if t.cancel != nil {
			t.cancel()
		}
		if t.body != nil {
			_ = t.body.Close()
		}
	})
	return nil
}

func mustRaw(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}
