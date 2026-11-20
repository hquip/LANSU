package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func streamableTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func decodeStreamableTestRequest(t *testing.T, r *http.Request) jsonrpcMessage {
	t.Helper()
	defer r.Body.Close()
	var request jsonrpcMessage
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		t.Errorf("decode request: %v", err)
	}
	return request
}

func writeStreamableTestResult(t *testing.T, w http.ResponseWriter, id int64, result any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}); err != nil {
		t.Errorf("encode response: %v", err)
	}
}

func requireStreamableRequestHeaders(t *testing.T, r *http.Request, wantSession string) {
	t.Helper()
	if got := r.Header.Get("MCP-Protocol-Version"); got != StreamableHTTPProtocolVersion {
		t.Errorf("MCP-Protocol-Version = %q, want %q", got, StreamableHTTPProtocolVersion)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
		t.Errorf("Authorization = %q, want configured bearer token", got)
	}
	if got := r.Header.Get("X-Agent-Test"); got != "streamable" {
		t.Errorf("X-Agent-Test = %q, want streamable", got)
	}
	if got := r.Header.Get("Mcp-Session-Id"); got != wantSession {
		t.Errorf("Mcp-Session-Id = %q, want %q", got, wantSession)
	}
	if r.Method == http.MethodPost {
		if got := r.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		accept := r.Header.Get("Accept")
		if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
			t.Errorf("Accept = %q, want JSON and SSE", accept)
		}
	}
}

func TestStreamableHTTPJSONAndSSEFlow(t *testing.T) {
	const sessionID = "session-test-123"
	var (
		deleteCount atomic.Int32
		mu          sync.Mutex
		methods     []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodDelete {
			requireStreamableRequestHeaders(t, r, sessionID)
			deleteCount.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		request := decodeStreamableTestRequest(t, r)
		mu.Lock()
		methods = append(methods, request.Method)
		mu.Unlock()
		switch request.Method {
		case "initialize":
			requireStreamableRequestHeaders(t, r, "")
			if request.ID == nil {
				t.Error("initialize request has no id")
				return
			}
			w.Header().Set("Mcp-Session-Id", sessionID)
			writeStreamableTestResult(t, w, *request.ID, map[string]any{
				"protocolVersion": StreamableHTTPProtocolVersion,
				"capabilities":    map[string]any{},
				"serverInfo": map[string]any{
					"name":    "streamable-test",
					"version": "1.0",
				},
			})
		case "notifications/initialized":
			requireStreamableRequestHeaders(t, r, sessionID)
			if request.ID != nil {
				t.Errorf("initialized notification unexpectedly has id %d", *request.ID)
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			requireStreamableRequestHeaders(t, r, sessionID)
			if request.ID == nil {
				t.Error("tools/list request has no id")
				return
			}
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
			_, _ = fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[{\"name\":\"echo\",\"description\":\"Echo input\"}]}}\n\n", *request.ID)
		case "tools/call":
			requireStreamableRequestHeaders(t, r, sessionID)
			if request.ID == nil {
				t.Error("tools/call request has no id")
				return
			}
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(request.Params, &params); err != nil {
				t.Errorf("decode tools/call params: %v", err)
			}
			if params.Name != "echo" || params.Arguments["text"] != "hello" {
				t.Errorf("tools/call params = %+v", params)
			}
			writeStreamableTestResult(t, w, *request.ID, map[string]any{
				"content": []map[string]any{{"type": "text", "text": "hello"}},
			})
		default:
			http.Error(w, "unexpected method", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := NewStreamableHTTP(server.URL+"/mcp", WithHeaders(map[string]string{
		"Authorization":        "Bearer test-secret",
		"X-Agent-Test":         "streamable",
		"Mcp-Session-Id":       "must-not-override-session",
		"MCP-Protocol-Version": "must-not-override-version",
	}))
	ctx := streamableTestContext(t)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if got := client.ServerInfo(); got.Name != "streamable-test" || got.Version != "1.0" {
		t.Fatalf("ServerInfo = %+v", got)
	}

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("ListTools = %+v", tools)
	}
	result, err := client.CallTool(ctx, "echo", map[string]any{"text": "hello"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if got := result.Text(); got != "hello" {
		t.Fatalf("CallTool text = %q, want hello", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := deleteCount.Load(); got != 1 {
		t.Fatalf("DELETE count = %d, want 1", got)
	}

	mu.Lock()
	gotMethods := append([]string(nil), methods...)
	mu.Unlock()
	wantMethods := []string{"initialize", "notifications/initialized", "tools/list", "tools/call"}
	if strings.Join(gotMethods, ",") != strings.Join(wantMethods, ",") {
		t.Fatalf("methods = %v, want %v", gotMethods, wantMethods)
	}
}

func TestStreamableHTTPSessionComesOnlyFromSuccessfulInitialize(t *testing.T) {
	t.Run("HTTP error cannot establish session", func(t *testing.T) {
		var deletes atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				deletes.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Mcp-Session-Id", "untrusted-error-session")
			http.Error(w, "failed", http.StatusInternalServerError)
		}))
		defer server.Close()

		err := NewStreamableHTTP(server.URL).Connect(streamableTestContext(t))
		if err == nil {
			t.Fatal("Connect succeeded after HTTP error")
		}
		if got := deletes.Load(); got != 0 {
			t.Fatalf("DELETE count = %d, session from failed initialize was adopted", got)
		}
	})

	t.Run("JSON-RPC error cannot establish session", func(t *testing.T) {
		var deletes atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				deletes.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			request := decodeStreamableTestRequest(t, r)
			w.Header().Set("Mcp-Session-Id", "untrusted-rpc-error-session")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      request.ID,
				"error":   map[string]any{"code": -32603, "message": "failed"},
			})
		}))
		defer server.Close()

		err := NewStreamableHTTP(server.URL).Connect(streamableTestContext(t))
		if err == nil {
			t.Fatal("Connect succeeded after JSON-RPC initialize error")
		}
		if got := deletes.Load(); got != 0 {
			t.Fatalf("DELETE count = %d, session from failed initialize was adopted", got)
		}
	})

	t.Run("notification cannot inject session", func(t *testing.T) {
		var deleteCount atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				deleteCount.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			request := decodeStreamableTestRequest(t, r)
			if request.Method == "notifications/test" {
				w.Header().Set("Mcp-Session-Id", "injected-by-notification")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			http.Error(w, "unexpected method", http.StatusBadRequest)
		}))
		defer server.Close()

		transport, err := dialStreamableHTTP(server.URL, nil, nil, StreamableHTTPProtocolVersion)
		if err != nil {
			t.Fatalf("dialStreamableHTTP: %v", err)
		}
		// A strict implementation may either ignore this protocol violation or
		// return an error, but it must never adopt the untrusted session value.
		_ = transport.notify(streamableTestContext(t), "notifications/test", map[string]any{})
		if got := transport.currentSessionID(); got != "" {
			t.Fatalf("notification-injected session was adopted: %q", got)
		}
		if err := transport.close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := deleteCount.Load(); got != 0 {
			t.Fatalf("DELETE count = %d without initialize session", got)
		}
	})
}

func TestStreamableHTTPRejectsInvalidOrConflictingSessionID(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sessionID string
	}{
		{name: "too long", sessionID: strings.Repeat("s", 4097)},
		{name: "non ASCII", sessionID: "session-\u00e9"},
		{name: "contains space", sessionID: "session id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var initialized atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := decodeStreamableTestRequest(t, r)
				if request.Method == "notifications/initialized" {
					initialized.Add(1)
					w.WriteHeader(http.StatusAccepted)
					return
				}
				w.Header().Set("Mcp-Session-Id", tc.sessionID)
				writeStreamableTestResult(t, w, *request.ID, map[string]any{
					"protocolVersion": StreamableHTTPProtocolVersion,
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "test", "version": "1"},
				})
			}))
			defer server.Close()

			err := NewStreamableHTTP(server.URL).Connect(streamableTestContext(t))
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "session") {
				t.Fatalf("expected session validation error, got %v", err)
			}
			if got := initialized.Load(); got != 0 {
				t.Fatalf("initialized notifications = %d after invalid session", got)
			}
		})
	}

	t.Run("conflicting later session", func(t *testing.T) {
		const original = "original-session"
		var deletedSession atomic.Value
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				deletedSession.Store(r.Header.Get("Mcp-Session-Id"))
				w.WriteHeader(http.StatusNoContent)
				return
			}
			request := decodeStreamableTestRequest(t, r)
			switch request.Method {
			case "initialize":
				w.Header().Set("Mcp-Session-Id", original)
				writeStreamableTestResult(t, w, *request.ID, map[string]any{
					"protocolVersion": StreamableHTTPProtocolVersion,
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "test", "version": "1"},
				})
			case "notifications/initialized":
				w.Header().Set("Mcp-Session-Id", "different-session")
				w.WriteHeader(http.StatusAccepted)
			}
		}))
		defer server.Close()

		err := NewStreamableHTTP(server.URL).Connect(streamableTestContext(t))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "session") {
			t.Fatalf("expected conflicting session error, got %v", err)
		}
		got, _ := deletedSession.Load().(string)
		if got != original {
			t.Fatalf("closed session = %q, want original session", got)
		}
	})
}

func TestStreamableHTTPInitializeRequiresNegotiatedProtocol(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result string
	}{
		{name: "version mismatch", result: `{"protocolVersion":"2024-11-05","serverInfo":{"name":"test"}}`},
		{name: "missing version", result: `{"serverInfo":{"name":"test"}}`},
		{name: "missing capabilities", result: `{"protocolVersion":"2025-06-18","serverInfo":{"name":"test","version":"1"}}`},
		{name: "capabilities not object", result: `{"protocolVersion":"2025-06-18","capabilities":[],"serverInfo":{"name":"test","version":"1"}}`},
		{name: "missing server name", result: `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"version":"1"}}`},
		{name: "missing server version", result: `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"test"}}`},
		{name: "malformed result", result: `"not-an-initialize-result"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var notifications atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := decodeStreamableTestRequest(t, r)
				if request.Method == "notifications/initialized" {
					notifications.Add(1)
					w.WriteHeader(http.StatusAccepted)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, *request.ID, tc.result)
			}))
			defer server.Close()

			err := NewStreamableHTTP(server.URL).Connect(streamableTestContext(t))
			if err == nil {
				t.Fatal("Connect accepted invalid initialize result")
			}
			if got := notifications.Load(); got != 0 {
				t.Fatalf("initialized notifications = %d after invalid initialize result", got)
			}
		})
	}
}

func TestStreamableHTTPRejectedInitializeDeletesPendingSession(t *testing.T) {
	const sessionID = "rejected-init-session"
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			if got := r.Header.Get("Mcp-Session-Id"); got != sessionID {
				t.Errorf("DELETE session=%q", got)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		request := decodeStreamableTestRequest(t, r)
		w.Header().Set("Mcp-Session-Id", sessionID)
		writeStreamableTestResult(t, w, *request.ID, map[string]any{
			"protocolVersion": "unsupported-version",
			"serverInfo":      map[string]any{"name": "test"},
		})
	}))
	defer server.Close()

	client := NewStreamableHTTP(server.URL)
	if err := client.Connect(streamableTestContext(t)); err == nil {
		t.Fatal("Connect accepted unsupported protocol")
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("pending initialize session DELETE calls=%d, want 1", got)
	}
}

func TestDecodeStreamableHTTPResponseIsStrictJSONRPC(t *testing.T) {
	const id = int64(7)
	for _, tc := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "result", body: `{"jsonrpc":"2.0","id":7,"result":{}}`},
		{name: "null result", body: `{"jsonrpc":"2.0","id":7,"result":null}`},
		{name: "error", body: `{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"failed"}}`},
		{name: "missing jsonrpc", body: `{"id":7,"result":{}}`, wantErr: true},
		{name: "wrong jsonrpc", body: `{"jsonrpc":"1.0","id":7,"result":{}}`, wantErr: true},
		{name: "server request with matching id", body: `{"jsonrpc":"2.0","id":7,"method":"roots/list","result":{}}`, wantErr: true},
		{name: "result and error", body: `{"jsonrpc":"2.0","id":7,"result":{},"error":{"code":-32603,"message":"failed"}}`, wantErr: true},
		{name: "neither result nor error", body: `{"jsonrpc":"2.0","id":7}`, wantErr: true},
		{name: "batch", body: `[{"jsonrpc":"2.0","id":7,"result":{}}]`, wantErr: true},
		{name: "wrong id", body: `{"jsonrpc":"2.0","id":8,"result":{}}`, wantErr: true},
		{name: "null id", body: `{"jsonrpc":"2.0","id":null,"result":{}}`, wantErr: true},
		{name: "error missing code", body: `{"jsonrpc":"2.0","id":7,"error":{"message":"failed"}}`, wantErr: true},
		{name: "error missing message", body: `{"jsonrpc":"2.0","id":7,"error":{"code":-32603}}`, wantErr: true},
		{name: "error code string", body: `{"jsonrpc":"2.0","id":7,"error":{"code":"-32603","message":"failed"}}`, wantErr: true},
		{name: "error message number", body: `{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":1}}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeHTTPRPCResponse([]byte(tc.body), id)
			if tc.wantErr && err == nil {
				t.Fatal("decode succeeded, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("decode failed: %v", err)
			}
		})
	}
}

func TestStreamableHTTPSessionHeaderMustBeSingleAndNonEmpty(t *testing.T) {
	for _, tc := range []struct {
		name    string
		values  []string
		wantErr bool
	}{
		{name: "absent"},
		{name: "valid", values: []string{"session-1"}},
		{name: "empty", values: []string{""}, wantErr: true},
		{name: "multiple", values: []string{"session-1", "session-2"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if tc.values != nil {
				headers[http.CanonicalHeaderKey("Mcp-Session-Id")] = tc.values
			}
			_, _, err := responseMCPSessionID(headers)
			if tc.wantErr && err == nil {
				t.Fatal("session header accepted, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("session header rejected: %v", err)
			}
		})
	}
}

func TestStreamableHTTPResponseContentType(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		body        func(int64) string
		wantErr     bool
	}{
		{
			name:        "JSON with charset",
			contentType: "application/json; charset=utf-8",
			body:        func(id int64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, id) },
		},
		{
			name:        "SSE with charset",
			contentType: "text/event-stream; charset=utf-8",
			body: func(id int64) string {
				return fmt.Sprintf("data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{}}\n\n", id)
			},
		},
		{
			name:    "missing content type",
			body:    func(id int64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, id) },
			wantErr: true,
		},
		{
			name:        "malformed content type",
			contentType: "application/json; charset",
			body:        func(id int64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, id) },
			wantErr:     true,
		},
		{
			name:        "unsupported content type",
			contentType: "text/plain",
			body:        func(id int64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, id) },
			wantErr:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := decodeStreamableTestRequest(t, r)
				if tc.contentType == "" {
					// An explicit empty header prevents net/http from sniffing the
					// response body and silently adding text/plain.
					w.Header()["Content-Type"] = []string{""}
				} else {
					w.Header().Set("Content-Type", tc.contentType)
				}
				_, _ = io.WriteString(w, tc.body(*request.ID))
			}))
			defer server.Close()

			transport, err := dialStreamableHTTP(server.URL, nil, nil, StreamableHTTPProtocolVersion)
			if err != nil {
				t.Fatalf("dialStreamableHTTP: %v", err)
			}
			_, err = transport.call(streamableTestContext(t), "test", map[string]any{})
			if tc.wantErr && err == nil {
				t.Fatal("call succeeded, want content-type error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("call failed: %v", err)
			}
		})
	}
}

func TestStreamableHTTPNotificationRequiresEmpty202(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{
		{name: "empty 202", status: http.StatusAccepted},
		{name: "empty 200", status: http.StatusOK, wantErr: true},
		{name: "empty 204", status: http.StatusNoContent, wantErr: true},
		{name: "202 with response body", status: http.StatusAccepted, body: `{}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := decodeStreamableTestRequest(t, r)
				if request.ID != nil {
					t.Errorf("notification has id %d", *request.ID)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()

			transport, err := dialStreamableHTTP(server.URL, nil, nil, StreamableHTTPProtocolVersion)
			if err != nil {
				t.Fatalf("dialStreamableHTTP: %v", err)
			}
			err = transport.notify(streamableTestContext(t), "notifications/test", map[string]any{})
			if tc.wantErr && err == nil {
				t.Fatal("notification succeeded, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("notification failed: %v", err)
			}
		})
	}
}

func TestStreamableHTTPSession404InvalidatesTransportWithoutReplay(t *testing.T) {
	const sessionID = "expiring-session"
	var (
		listCalls   atomic.Int32
		deleteCalls atomic.Int32
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		request := decodeStreamableTestRequest(t, r)
		switch request.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", sessionID)
			writeStreamableTestResult(t, w, *request.ID, map[string]any{
				"protocolVersion": StreamableHTTPProtocolVersion,
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "test", "version": "1"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			listCalls.Add(1)
			http.Error(w, "session expired", http.StatusNotFound)
		default:
			http.Error(w, "unexpected method", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := NewStreamableHTTP(server.URL)
	ctx := streamableTestContext(t)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if _, err := client.ListTools(ctx); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected explicit session 404, got %v", err)
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("tools/list calls = %d, request was replayed", got)
	}
	if _, err := client.ListTools(ctx); err == nil {
		t.Fatal("second tools/list succeeded after session expiry")
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("tools/list calls = %d after invalidation, want no new HTTP request", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close after expiry: %v", err)
	}
	if got := deleteCalls.Load(); got != 0 {
		t.Fatalf("DELETE calls = %d for expired session", got)
	}
}

func TestStreamableHTTPCloseIsTerminalAndDeleteStatuses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		wantErr bool
	}{
		{name: "no content", status: http.StatusNoContent},
		{name: "not found", status: http.StatusNotFound},
		{name: "method not allowed", status: http.StatusMethodNotAllowed},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				deleteCalls atomic.Int32
				postCalls   atomic.Int32
			)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					deleteCalls.Add(1)
					if got := r.Header.Get("Mcp-Session-Id"); got != "close-session" {
						t.Errorf("DELETE session = %q", got)
					}
					if got := r.Header.Get("MCP-Protocol-Version"); got != StreamableHTTPProtocolVersion {
						t.Errorf("DELETE protocol = %q", got)
					}
					if got := r.Header.Get("Authorization"); got != "Bearer close-secret" {
						t.Errorf("DELETE Authorization = %q", got)
					}
					w.WriteHeader(tc.status)
					return
				}
				postCalls.Add(1)
				request := decodeStreamableTestRequest(t, r)
				writeStreamableTestResult(t, w, *request.ID, map[string]any{})
			}))
			defer server.Close()

			transport, err := dialStreamableHTTP(server.URL, nil, map[string]string{
				"Authorization": "Bearer close-secret",
			}, StreamableHTTPProtocolVersion)
			if err != nil {
				t.Fatalf("dialStreamableHTTP: %v", err)
			}
			transport.setSessionID("close-session")
			err = transport.close()
			if tc.wantErr && err == nil {
				t.Fatal("close succeeded, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("close failed: %v", err)
			}
			if got := deleteCalls.Load(); got != 1 {
				t.Fatalf("DELETE calls = %d, want 1", got)
			}
			if err := transport.close(); err != nil && !tc.wantErr {
				t.Fatalf("second close: %v", err)
			}
			if _, err := transport.call(streamableTestContext(t), "after-close", map[string]any{}); err == nil {
				t.Fatal("call succeeded after close")
			}
			if err := transport.notify(streamableTestContext(t), "after-close", map[string]any{}); err == nil {
				t.Fatal("notification succeeded after close")
			}
			if got := postCalls.Load(); got != 0 {
				t.Fatalf("POST calls after close = %d, want 0", got)
			}
		})
	}
}
