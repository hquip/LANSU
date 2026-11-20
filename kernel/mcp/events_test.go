package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerGETResumesWithoutRepostingTool(t *testing.T) {
	var gets atomic.Int32
	resumed := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			n := gets.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			if n == 1 {
				fmt.Fprint(w, "id: cursor-1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
				return
			}
			if r.Header.Get("Last-Event-ID") != "cursor-1" {
				t.Errorf("missing cursor: %q", r.Header.Get("Last-Event-ID"))
			}
			fmt.Fprint(w, "id: cursor-2\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
			w.(http.Flusher).Flush()
			select {
			case resumed <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "initialize" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "session")
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": StreamableHTTPProtocolVersion, "capabilities": map[string]any{}, "serverInfo": Info{Name: "test", Version: "1"}}})
			return
		}
		if req.Method != "notifications/initialized" {
			t.Errorf("unexpected POST replay: %s", req.Method)
		}
		w.WriteHeader(202)
	}))
	defer srv.Close()
	c := NewStreamableHTTP(srv.URL, WithServerEvents(true))
	if e := c.Connect(context.Background()); e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	select {
	case <-resumed:
	case <-time.After(3 * time.Second):
		t.Fatal("GET stream did not resume")
	}
	deadline := time.Now().Add(time.Second)
	for c.ToolsRevision() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if c.ToolsRevision() != 2 {
		t.Fatal("resumed notification lost")
	}
}
