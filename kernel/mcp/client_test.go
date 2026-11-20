package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDefaultClientInfoUsesXBaiBrand(t *testing.T) {
	clients := []*Client{
		New("http://127.0.0.1/sse"),
		NewStreamableHTTP("http://127.0.0.1/mcp"),
		NewStdio("fixture", nil, nil),
	}
	for i, client := range clients {
		if client.clientInfo.Name != "x-bai" || client.clientInfo.Version != "0.1.0" {
			t.Fatalf("client %d has stale MCP identity: %#v", i, client.clientInfo)
		}
	}
}

// mockMCP is a minimal MCP SSE server for tests: it advertises a POST endpoint
// on the SSE stream, then echoes JSON-RPC responses for requests it receives.
// handle maps a method to its result object (nil for notifications).
type mockMCP struct {
	srv *httptest.Server
	out chan []byte
}

func newMockMCP(t *testing.T, handle func(method string, params json.RawMessage) any) *mockMCP {
	t.Helper()
	m := &mockMCP{out: make(chan []byte, 64)}
	mux := http.NewServeMux()

	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			t.Errorf("response writer is not a flusher")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "event: endpoint\ndata: /msg\n\n")
		fl.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case b := <-m.out:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
				fl.Flush()
			}
		}
	})

	mux.HandleFunc("/msg", func(w http.ResponseWriter, r *http.Request) {
		var req jsonrpcMessage
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		if req.ID == nil {
			return // notification: nothing to reply
		}
		result := handle(req.Method, req.Params)
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}
		b, _ := json.Marshal(resp)
		select {
		case m.out <- b:
		case <-time.After(time.Second):
			t.Errorf("timed out pushing response for %s", req.Method)
		}
	})

	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

// burpLikeHandler answers the handshake plus tools/list and a couple of tools.
func burpLikeHandler(method string, _ json.RawMessage) any {
	switch method {
	case "initialize":
		return map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{},
			"serverInfo":      map[string]any{"name": "mock-burp", "version": "1.0"},
		}
	case "tools/list":
		return map[string]any{"tools": []map[string]any{
			{"name": "send_http1_request", "description": "Issues an HTTP/1.1 request"},
			{"name": "get_proxy_http_history", "description": "Proxy history"},
		}}
	case "tools/call":
		return map[string]any{"content": []map[string]any{{"type": "text", "text": "HTTP/1.1 200 OK"}}}
	default:
		return map[string]any{}
	}
}

func TestClientConnectAndList(t *testing.T) {
	m := newMockMCP(t, burpLikeHandler)
	c := New(m.srv.URL + "/sse")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	if got := c.ServerInfo().Name; got != "mock-burp" {
		t.Errorf("serverInfo.name = %q, want mock-burp", got)
	}

	tools, err := c.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("want 2 tools, got %d: %+v", len(tools), tools)
	}
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.Name] = true
	}
	if !names["send_http1_request"] || !names["get_proxy_http_history"] {
		t.Errorf("missing expected tools: %v", names)
	}
}

func TestClientCallTool(t *testing.T) {
	// Echo the arguments back as text so we can assert round-tripping.
	m := newMockMCP(t, func(method string, params json.RawMessage) any {
		switch method {
		case "initialize":
			return map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "mock", "version": "1"}}
		case "tools/call":
			var p struct {
				Name string         `json:"name"`
				Args map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(params, &p)
			return map[string]any{"content": []map[string]any{
				{"type": "text", "text": fmt.Sprintf("tool=%s host=%v", p.Name, p.Args["targetHostname"])},
			}}
		default:
			return map[string]any{}
		}
	})

	c := New(m.srv.URL + "/sse")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	res, err := c.CallTool(ctx, "send_http1_request", map[string]any{"targetHostname": "example.com"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if got := res.Text(); got != "tool=send_http1_request host=example.com" {
		t.Errorf("unexpected tool text: %q", got)
	}
}

func TestClientToolError(t *testing.T) {
	m := newMockMCP(t, func(method string, _ json.RawMessage) any {
		switch method {
		case "initialize":
			return map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "mock", "version": "1"}}
		case "tools/call":
			return map[string]any{
				"isError": true,
				"content": []map[string]any{{"type": "text", "text": "boom"}},
			}
		default:
			return map[string]any{}
		}
	})
	c := New(m.srv.URL + "/sse")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	if _, err := c.CallTool(ctx, "whatever", nil); err == nil {
		t.Fatal("expected error when tool result isError=true")
	}
}

func TestClientListToolsFollowsBoundedPagination(t *testing.T) {
	m := newMockMCP(t, func(method string, params json.RawMessage) any {
		switch method {
		case "initialize":
			return map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "paged", "version": "1"},
			}
		case "tools/list":
			var input struct {
				Cursor string `json:"cursor"`
			}
			_ = json.Unmarshal(params, &input)
			if input.Cursor == "" {
				return map[string]any{
					"tools":      []map[string]any{{"name": "first"}},
					"nextCursor": "page-2",
				}
			}
			if input.Cursor != "page-2" {
				t.Errorf("unexpected cursor %q", input.Cursor)
			}
			return map[string]any{"tools": []map[string]any{{"name": "second"}}}
		default:
			return map[string]any{}
		}
	})
	client := New(m.srv.URL + "/sse")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()
	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 2 || tools[0].Name != "first" || tools[1].Name != "second" {
		t.Fatalf("paginated tools=%+v", tools)
	}
}

func TestConnectNoServer(t *testing.T) {
	c := New("http://127.0.0.1:1/sse") // nothing listening
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err == nil {
		t.Fatal("expected connect error against dead endpoint")
	}
}
