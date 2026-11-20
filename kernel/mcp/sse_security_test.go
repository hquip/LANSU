package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSSEEndpointMustStayOnConfiguredOrigin(t *testing.T) {
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: %s/msg\n\n", other.URL)
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := New(server.URL + "/sse").Connect(ctx); err == nil || !strings.Contains(err.Error(), "outside the configured origin") {
		t.Fatalf("expected cross-origin endpoint rejection, got %v", err)
	}
}

func TestSSEDialHonorsCallerContextBeforeHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := New(server.URL + "/sse").Connect(ctx)
	if err == nil {
		t.Fatal("expected context timeout")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("SSE dial ignored context for %s: %v", elapsed, err)
	}
}

func TestSSEOriginHelpers(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		ok   bool
	}{
		{"https://example.test/sse", "https://example.test/msg", true},
		{"https://example.test/sse", "http://example.test/msg", false},
		{"https://example.test/sse", "https://other.test/msg", false},
		{"https://user:pass@example.test/sse", "https://example.test/msg", false},
	} {
		if got := sameOrigin(tc.a, tc.b); got != tc.ok {
			t.Errorf("sameOrigin(%q,%q)=%v, want %v", tc.a, tc.b, got, tc.ok)
		}
	}
	if got := redactURL("https://example.test/sse?token=secret#frag"); got != "https://example.test/sse" {
		t.Fatalf("redactURL=%q", got)
	}
}

func TestLegacySSEValidatesResponsesAndRedactsRPCSecrets(t *testing.T) {
	const secret = "legacy-sse-secret"
	out := make(chan []byte, 8)
	var listCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "event: endpoint\ndata: /msg\n\n")
		flusher.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case payload := <-out:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/msg", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Errorf("Authorization=%q", got)
		}
		var request jsonrpcMessage
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		if request.ID == nil {
			return
		}
		var response any
		switch request.Method {
		case "initialize":
			response = map[string]any{
				"jsonrpc": "2.0", "id": *request.ID,
				"result": map[string]any{
					"protocolVersion": ProtocolVersion,
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "legacy-test", "version": "1"},
				},
			}
		case "tools/list":
			listCalls++
			if listCalls == 1 {
				response = map[string]any{
					"jsonrpc": "2.0", "id": *request.ID,
					"error": map[string]any{"code": -32603, "message": "echo Bearer " + secret},
				}
			} else {
				response = map[string]any{"jsonrpc": "1.0", "id": *request.ID, "result": map[string]any{}}
			}
		default:
			response = map[string]any{"jsonrpc": "2.0", "id": *request.ID, "result": map[string]any{}}
		}
		payload, _ := json.Marshal(response)
		out <- payload
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := New(server.URL+"/sse", WithHeaders(map[string]string{"Authorization": "Bearer " + secret}))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()
	if _, err := client.ListTools(ctx); err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("legacy RPC error was not safely redacted: %v", err)
	}
	if _, err := client.ListTools(ctx); err == nil || !strings.Contains(err.Error(), "invalid JSON-RPC response") {
		t.Fatalf("malformed legacy response was accepted: %v", err)
	}
}
