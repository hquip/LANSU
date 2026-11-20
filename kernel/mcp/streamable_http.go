package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxStreamableResponseBytes = 8 << 20
	maxStreamableErrorBytes    = 64 << 10
	maxMCPSessionIDBytes       = 1024
)

var (
	errHTTPMessageFound         = errors.New("streamable HTTP response found")
	errNoMatchingResponse       = errors.New("no matching JSON-RPC response")
	errStreamableClosed         = errors.New("mcp streamable HTTP transport is closed")
	errStreamableSessionExpired = errors.New("mcp streamable HTTP session expired (404); reconnect required")
)

// streamableHTTPTransport sends each JSON-RPC message exactly once. It never
// retries an expired-session request because tools/call may have side effects.
type streamableHTTPTransport struct {
	endpoint        string
	httpClient      *http.Client
	headers         map[string]string
	protocolVersion string
	nextID          int64

	rootCtx     context.Context
	rootCancel  context.CancelFunc
	closed      atomic.Bool
	progress    atomic.Pointer[progressRegistry]
	peerReplies peerReplyLimiter

	sessionMu       sync.RWMutex
	sessionID       string
	pendingSession  string
	pendingInitDone bool
	expired         bool

	closeOnce sync.Once
	closeErr  error
}

func dialStreamableHTTP(endpoint string, client *http.Client, headers map[string]string, protocolVersion string) (*streamableHTTPTransport, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, fmt.Errorf("mcp streamable HTTP endpoint is invalid")
	}
	if client == nil {
		client = &http.Client{}
	}
	configuredHeaders := cloneHeaders(headers)
	if err := validateHTTPHeaders(configuredHeaders); err != nil {
		return nil, fmt.Errorf("mcp streamable HTTP headers: %w", err)
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())
	return &streamableHTTPTransport{
		endpoint: u.String(), httpClient: withResponseHeaderTimeout(client, 30*time.Second),
		headers: configuredHeaders, protocolVersion: firstProtocolVersion(protocolVersion),
		rootCtx: rootCtx, rootCancel: rootCancel,
	}, nil
}

func (t *streamableHTTPTransport) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := atomic.AddInt64(&t.nextID, 1)
	msg := &jsonrpcMessage{JSONRPC: "2.0", ID: &id, Method: method, Params: mustRaw(params)}
	response, err := t.post(ctx, msg, true)
	if err != nil {
		return nil, err
	}
	if response == nil {
		return nil, fmt.Errorf("mcp streamable HTTP returned no response for %s", method)
	}
	if response.Error != nil {
		return nil, fmt.Errorf("rpc error %d: %s", response.Error.Code, t.redactError(response.Error.Message))
	}
	return response.Result, nil
}

func (t *streamableHTTPTransport) notify(ctx context.Context, method string, params any) error {
	_, err := t.post(ctx, &jsonrpcMessage{JSONRPC: "2.0", Method: method, Params: mustRaw(params)}, false)
	return err
}

func (t *streamableHTTPTransport) post(ctx context.Context, msg *jsonrpcMessage, expectResponse bool) (*jsonrpcMessage, error) {
	requestCtx, cancel, requestSession, err := t.requestContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()

	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", t.protocolVersion)
	applyHTTPHeaders(req.Header, t.headers)
	if requestSession != "" {
		req.Header.Set("Mcp-Session-Id", requestSession)
	}

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcp streamable HTTP POST %s: %s", msg.Method, t.redactError(err.Error()))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound && requestSession != "" {
		t.expireSession()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxStreamableErrorBytes))
		return nil, errStreamableSessionExpired
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		remoteBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxStreamableErrorBytes))
		return nil, fmt.Errorf("mcp streamable HTTP status %d: %s", resp.StatusCode, t.redactError(truncate(strings.TrimSpace(string(remoteBody)), 300)))
	}

	responseSession, _, err := responseMCPSessionID(resp.Header)
	if err != nil {
		return nil, err
	}

	if !expectResponse {
		if resp.StatusCode != http.StatusAccepted {
			return nil, fmt.Errorf("mcp streamable HTTP notification returned status %d, want 202", resp.StatusCode)
		}
		responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxStreamableErrorBytes+1))
		if err != nil {
			return nil, err
		}
		if len(responseBody) != 0 {
			return nil, fmt.Errorf("mcp streamable HTTP notification returned a non-empty body")
		}
		if err := t.checkResponseSession(msg.Method, responseSession, false); err != nil {
			return nil, err
		}
		return nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mcp streamable HTTP request returned status %d, want 200", resp.StatusCode)
	}
	// Reject a changed/unsolicited session header before allowing any peer
	// progress or server request from this response into the active session.
	if err := t.checkResponseSession(msg.Method, responseSession, false); err != nil {
		return nil, err
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType == "" {
		return nil, fmt.Errorf("mcp streamable HTTP response has invalid Content-Type %q", resp.Header.Get("Content-Type"))
	}
	var response *jsonrpcMessage
	switch strings.ToLower(mediaType) {
	case "text/event-stream":
		response, err = readStreamableHTTPResponseWithPeer(resp.Body, *msg.ID, func(raw []byte) {
			if handled, reply := routePeerMessage(raw, t.progress.Load(), t.redactError); handled && reply != nil {
				t.peerReplies.send(requestCtx, reply, t.postPeerResponse, func() { _ = t.close() })
			}
		})
	case "application/json":
		var responseBody []byte
		responseBody, err = io.ReadAll(io.LimitReader(resp.Body, maxStreamableResponseBytes+1))
		if err == nil && len(responseBody) > maxStreamableResponseBytes {
			err = fmt.Errorf("mcp streamable HTTP JSON response exceeds %d bytes", maxStreamableResponseBytes)
		}
		if err == nil {
			response, err = decodeHTTPRPCResponse(responseBody, *msg.ID)
		}
	default:
		err = fmt.Errorf("mcp streamable HTTP unsupported content type %q", mediaType)
	}
	if err != nil {
		return nil, err
	}
	if err := t.checkResponseSession(msg.Method, responseSession, response.Error == nil); err != nil {
		return nil, err
	}
	return response, nil
}

// commitInitialize promotes the session header captured from initialize only
// after Client.Connect has validated the negotiated protocol version.
func (t *streamableHTTPTransport) commitInitialize() error {
	if t.closed.Load() {
		return errStreamableClosed
	}
	t.sessionMu.Lock()
	defer t.sessionMu.Unlock()
	if !t.pendingInitDone {
		return fmt.Errorf("mcp streamable HTTP initialize response was not completed")
	}
	t.sessionID = t.pendingSession
	t.pendingSession = ""
	t.pendingInitDone = false
	return nil
}

func (t *streamableHTTPTransport) checkResponseSession(method, responseSession string, rpcSucceeded bool) error {
	if method == "initialize" {
		if !rpcSucceeded {
			return nil
		}
		t.sessionMu.Lock()
		defer t.sessionMu.Unlock()
		if t.sessionID != "" {
			return fmt.Errorf("mcp streamable HTTP initialize attempted on an established session")
		}
		t.pendingSession = responseSession
		t.pendingInitDone = true
		return nil
	}
	if responseSession == "" {
		return nil
	}
	current := t.currentSessionID()
	if current == "" {
		return fmt.Errorf("mcp streamable HTTP server sent a session id outside initialize")
	}
	if responseSession != current {
		return fmt.Errorf("mcp streamable HTTP server changed the session id")
	}
	return nil
}

func readStreamableHTTPResponse(reader io.Reader, wantID int64) (*jsonrpcMessage, error) {
	return readStreamableHTTPResponseWithPeer(reader, wantID, nil)
}

func (t *streamableHTTPTransport) setProgressRegistry(registry *progressRegistry) {
	t.progress.Store(registry)
}

func (t *streamableHTTPTransport) postPeerResponse(ctx context.Context, raw json.RawMessage) error {
	requestCtx, cancel, session, err := t.requestContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, t.endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", t.protocolVersion)
	applyHTTPHeaders(req.Header, t.headers)
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("mcp peer response failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("mcp peer response rejected")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxStreamableErrorBytes))
	return nil
}

func readStreamableHTTPResponseWithPeer(reader io.Reader, wantID int64, peer func([]byte)) (*jsonrpcMessage, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), maxStreamableResponseBytes)
	var data strings.Builder
	var found *jsonrpcMessage
	total := 0
	dispatch := func() error {
		if data.Len() == 0 {
			return nil
		}
		value := strings.TrimSpace(data.String())
		data.Reset()
		if value == "" || value == "[DONE]" {
			return nil
		}
		if peer != nil {
			peer([]byte(value))
		}
		msg, err := decodeHTTPRPCResponse([]byte(value), wantID)
		if err != nil {
			if errors.Is(err, errNoMatchingResponse) {
				return nil
			}
			return err
		}
		found = msg
		return errHTTPMessageFound
	}
	for scanner.Scan() {
		line := scanner.Text()
		total += len(line) + 1
		if total > maxStreamableResponseBytes {
			return nil, fmt.Errorf("mcp streamable HTTP SSE response exceeds %d bytes", maxStreamableResponseBytes)
		}
		switch {
		case line == "":
			if err := dispatch(); err != nil {
				if errors.Is(err, errHTTPMessageFound) {
					return found, nil
				}
				return nil, err
			}
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "data:"):
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			data.WriteByte('\n')
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := dispatch(); err != nil {
		if errors.Is(err, errHTTPMessageFound) {
			return found, nil
		}
		return nil, err
	}
	return nil, fmt.Errorf("mcp streamable HTTP SSE ended without response id %d", wantID)
}

func decodeHTTPRPCResponse(body []byte, wantID int64) (*jsonrpcMessage, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, fmt.Errorf("mcp streamable HTTP response is empty")
	}
	if body[0] == '[' {
		return nil, fmt.Errorf("mcp streamable HTTP JSON-RPC batch responses are not supported")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("decode mcp JSON-RPC response: %w", err)
	}
	if fields == nil {
		return nil, fmt.Errorf("mcp streamable HTTP JSON-RPC response must be an object")
	}
	var version string
	if raw, ok := fields["jsonrpc"]; !ok || json.Unmarshal(raw, &version) != nil || version != "2.0" {
		return nil, fmt.Errorf("mcp streamable HTTP response has invalid jsonrpc version")
	}
	if rawMethod, ok := fields["method"]; ok {
		var method string
		if err := json.Unmarshal(rawMethod, &method); err != nil {
			return nil, fmt.Errorf("mcp streamable HTTP server message has invalid method")
		}
		return nil, errNoMatchingResponse
	}
	result, hasResult := fields["result"]
	rawError, hasError := fields["error"]
	if hasResult == hasError {
		return nil, fmt.Errorf("mcp streamable HTTP response must contain exactly one of result or error")
	}
	rawID, ok := fields["id"]
	if !ok {
		return nil, errNoMatchingResponse
	}
	var id int64
	if bytes.Equal(bytes.TrimSpace(rawID), []byte("null")) || json.Unmarshal(rawID, &id) != nil {
		return nil, fmt.Errorf("mcp streamable HTTP response has invalid id")
	}
	if id != wantID {
		return nil, errNoMatchingResponse
	}
	msg := &jsonrpcMessage{JSONRPC: version, ID: &id}
	if hasResult {
		msg.Result = append(json.RawMessage(nil), result...)
		return msg, nil
	}
	if bytes.Equal(bytes.TrimSpace(rawError), []byte("null")) {
		return nil, fmt.Errorf("mcp streamable HTTP response error must be an object")
	}
	var errorFields map[string]json.RawMessage
	if err := json.Unmarshal(rawError, &errorFields); err != nil {
		return nil, fmt.Errorf("mcp streamable HTTP response has invalid error: %w", err)
	}
	if errorFields == nil {
		return nil, fmt.Errorf("mcp streamable HTTP response error must be an object")
	}
	var rpcErr jsonrpcError
	rawCode, hasCode := errorFields["code"]
	rawMessage, hasMessage := errorFields["message"]
	if !hasCode || !hasMessage || json.Unmarshal(rawCode, &rpcErr.Code) != nil || json.Unmarshal(rawMessage, &rpcErr.Message) != nil {
		return nil, fmt.Errorf("mcp streamable HTTP response error requires integer code and string message")
	}
	if rawData, ok := errorFields["data"]; ok {
		rpcErr.Data = append(json.RawMessage(nil), rawData...)
	}
	msg.Error = &rpcErr
	return msg, nil
}

func responseMCPSessionID(headers http.Header) (string, bool, error) {
	values, present := headers[http.CanonicalHeaderKey("Mcp-Session-Id")]
	if !present {
		return "", false, nil
	}
	if len(values) != 1 {
		return "", true, fmt.Errorf("mcp streamable HTTP response has multiple session ids")
	}
	if err := validateMCPSessionID(values[0]); err != nil {
		return "", true, err
	}
	return values[0], true, nil
}

func validateMCPSessionID(value string) error {
	if value == "" || len(value) > maxMCPSessionIDBytes {
		return fmt.Errorf("mcp streamable HTTP session id is empty or exceeds %d bytes", maxMCPSessionIDBytes)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return fmt.Errorf("mcp streamable HTTP session id contains invalid bytes")
		}
	}
	return nil
}

func (t *streamableHTTPTransport) requestContext(ctx context.Context) (context.Context, context.CancelFunc, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if t.closed.Load() {
		return nil, nil, "", errStreamableClosed
	}
	t.sessionMu.RLock()
	expired := t.expired
	requestSession := t.sessionID
	t.sessionMu.RUnlock()
	if expired {
		return nil, nil, "", errStreamableSessionExpired
	}
	select {
	case <-t.rootCtx.Done():
		return nil, nil, "", errStreamableClosed
	default:
	}
	requestCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.rootCtx, cancel)
	return requestCtx, func() {
		stop()
		cancel()
	}, requestSession, nil
}

func (t *streamableHTTPTransport) currentSessionID() string {
	t.sessionMu.RLock()
	defer t.sessionMu.RUnlock()
	return t.sessionID
}

// setSessionID is kept as a small internal test hook for exercising close and
// expiry behavior without running a complete initialize exchange.
func (t *streamableHTTPTransport) setSessionID(value string) {
	t.sessionMu.Lock()
	t.sessionID = value
	t.sessionMu.Unlock()
}

func (t *streamableHTTPTransport) expireSession() {
	t.sessionMu.Lock()
	t.expired = true
	t.sessionID = ""
	t.pendingSession = ""
	t.pendingInitDone = false
	t.sessionMu.Unlock()
}

func (t *streamableHTTPTransport) close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		t.rootCancel()
		t.sessionMu.Lock()
		sessionID := t.sessionID
		if sessionID == "" && t.pendingInitDone {
			// initialize may have created a server-side session before the
			// client rejects its result (for example, version mismatch).
			sessionID = t.pendingSession
		}
		t.sessionID = ""
		t.pendingSession = ""
		t.pendingInitDone = false
		t.sessionMu.Unlock()
		if sessionID == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, t.endpoint, nil)
		if err != nil {
			t.closeErr = err
			return
		}
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", t.protocolVersion)
		req.Header.Set("Mcp-Session-Id", sessionID)
		applyHTTPHeaders(req.Header, t.headers)
		// Event GETs were just cancelled. Use a fresh standard transport for
		// cleanup so a cancelled stream's pooled connection cannot affect DELETE.
		cleanupClient := *t.httpClient
		if transport, ok := cleanupClient.Transport.(*http.Transport); ok {
			fresh := transport.Clone()
			cleanupClient.Transport = fresh
			defer fresh.CloseIdleConnections()
		}
		req.Close = true
		resp, err := cleanupClient.Do(req)
		if err != nil {
			t.closeErr = fmt.Errorf("mcp streamable HTTP close: %s", redactHTTPError(err.Error(), t.endpoint, t.headers, sessionID))
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxStreamableErrorBytes))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK, http.StatusAccepted, http.StatusNoContent, http.StatusNotFound, http.StatusMethodNotAllowed:
		default:
			t.closeErr = fmt.Errorf("mcp streamable HTTP close status %d", resp.StatusCode)
		}
	})
	return t.closeErr
}

func (t *streamableHTTPTransport) redactError(value string) string {
	return redactHTTPError(value, t.endpoint, t.headers, t.currentSessionID())
}

func redactHTTPError(value, endpoint string, headers map[string]string, sessionID string) string {
	value = strings.ReplaceAll(value, endpoint, redactURL(endpoint))
	for _, secret := range headers {
		if strings.TrimSpace(secret) != "" {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
			if strings.HasPrefix(strings.ToLower(secret), "bearer ") {
				value = strings.ReplaceAll(value, strings.TrimSpace(secret[len("Bearer "):]), "[REDACTED]")
			}
		}
	}
	if sessionID != "" {
		value = strings.ReplaceAll(value, sessionID, "[REDACTED]")
	}
	return value
}

func cloneHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		name = strings.TrimSpace(name)
		if name != "" {
			out[name] = value
		}
	}
	return out
}

func validateHTTPHeaders(headers map[string]string) error {
	for name, value := range headers {
		if !validHTTPHeaderName(name) {
			return fmt.Errorf("invalid header name")
		}
		for i := 0; i < len(value); i++ {
			if value[i] < 0x20 || value[i] == 0x7f {
				return fmt.Errorf("header %q contains control bytes", name)
			}
		}
	}
	return nil
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

func applyHTTPHeaders(dst http.Header, headers map[string]string) {
	for name, value := range headers {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "host", "content-length", "connection", "transfer-encoding", "accept", "content-type", "origin", "cache-control", "mcp-session-id", "mcp-protocol-version":
			continue
		}
		dst.Set(name, value)
	}
}
