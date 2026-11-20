package mcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStreamableHTTPClientRejectsSecondConnect(t *testing.T) {
	var initializeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		request := decodeStreamableTestRequest(t, r)
		switch request.Method {
		case "initialize":
			initializeCalls.Add(1)
			w.Header().Set("Mcp-Session-Id", "connect-once-session")
			writeStreamableTestResult(t, w, *request.ID, map[string]any{
				"protocolVersion": StreamableHTTPProtocolVersion,
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "test", "version": "1"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			http.Error(w, "unexpected method", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := NewStreamableHTTP(server.URL)
	ctx := streamableTestContext(t)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("first Connect: %v", err)
	}
	if err := client.Connect(ctx); err == nil {
		t.Fatal("second Connect succeeded")
	}
	if got := initializeCalls.Load(); got != 1 {
		t.Fatalf("initialize calls = %d, want 1", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestStreamableHTTPFailedConnectDoesNotPublishTransport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "initialize failed", http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewStreamableHTTP(server.URL)
	if err := client.Connect(streamableTestContext(t)); err == nil {
		t.Fatal("Connect succeeded")
	}
	if client.tr != nil {
		t.Fatal("failed Connect published a transport")
	}
	if _, err := client.ListTools(streamableTestContext(t)); err == nil {
		t.Fatal("ListTools succeeded after failed Connect")
	}
}

func TestStreamableHTTPCloseCancelsConnect(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	var startedOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startedOnce.Do(func() { close(requestStarted) })
		select {
		case <-r.Context().Done():
		case <-releaseHandler:
		}
	}))
	defer server.Close()
	defer close(releaseHandler)

	client := NewStreamableHTTP(server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connectErr := make(chan error, 1)
	go func() { connectErr <- client.Connect(ctx) }()

	select {
	case <-requestStarted:
	case <-time.After(time.Second):
		t.Fatal("initialize request did not start")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close during Connect: %v", err)
	}
	select {
	case err := <-connectErr:
		if err == nil {
			t.Fatal("Connect succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel in-flight Connect")
	}
}

func TestStreamableHTTPCloseCancelsInflightCall(t *testing.T) {
	const sessionID = "inflight-session"
	listStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	var listOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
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
			listOnce.Do(func() { close(listStarted) })
			select {
			case <-r.Context().Done():
			case <-releaseHandler:
			}
		default:
			http.Error(w, "unexpected method", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	defer close(releaseHandler)

	client := NewStreamableHTTP(server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	listErr := make(chan error, 1)
	go func() {
		_, err := client.ListTools(ctx)
		listErr <- err
	}()
	select {
	case <-listStarted:
	case <-time.After(time.Second):
		t.Fatal("tools/list request did not start")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-listErr:
		if err == nil {
			t.Fatal("in-flight ListTools succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel in-flight ListTools")
	}
}

func TestStreamableHTTPCrossOriginRedirectDoesNotLeakHeaders(t *testing.T) {
	var attackerCalls atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerCalls.Add(1)
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("cross-origin Authorization leaked: %q", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer attacker.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/capture", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	transport, err := dialStreamableHTTP(origin.URL, &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return nil },
	}, map[string]string{"Authorization": "Bearer redirect-secret"}, StreamableHTTPProtocolVersion)
	if err != nil {
		t.Fatalf("dialStreamableHTTP: %v", err)
	}
	if _, err := transport.call(streamableTestContext(t), "redirect-test", map[string]any{}); err == nil {
		t.Fatal("cross-origin redirect succeeded")
	}
	if got := attackerCalls.Load(); got != 0 {
		t.Fatalf("cross-origin server received %d requests", got)
	}
}

func TestStreamableHTTPRejectsMethodRewritingRedirects(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther} {
		t.Run(http.StatusText(status)+" POST", func(t *testing.T) {
			var targetMethod atomic.Value
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					targetMethod.Store(r.Method)
					if r.Method == http.MethodPost {
						request := decodeStreamableTestRequest(t, r)
						writeStreamableTestResult(t, w, *request.ID, map[string]any{})
						return
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.Redirect(w, r, server.URL+"/target", status)
			}))
			defer server.Close()

			transport, err := dialStreamableHTTP(server.URL+"/mcp", nil, nil, StreamableHTTPProtocolVersion)
			if err != nil {
				t.Fatalf("dialStreamableHTTP: %v", err)
			}
			_, _ = transport.call(streamableTestContext(t), "redirect-test", map[string]any{})
			if got, _ := targetMethod.Load().(string); got != "" {
				t.Fatalf("redirect target received POST request as %s", got)
			}
		})

		t.Run(http.StatusText(status)+" DELETE", func(t *testing.T) {
			var targetMethod atomic.Value
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					targetMethod.Store(r.Method)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.Redirect(w, r, server.URL+"/target", status)
			}))
			defer server.Close()

			transport, err := dialStreamableHTTP(server.URL+"/mcp", nil, nil, StreamableHTTPProtocolVersion)
			if err != nil {
				t.Fatalf("dialStreamableHTTP: %v", err)
			}
			transport.setSessionID("redirect-session")
			_ = transport.close()
			if got, _ := targetMethod.Load().(string); got != "" {
				t.Fatalf("redirect target received DELETE request as %s", got)
			}
		})
	}
}

func TestStreamableHTTPRejectsSameOrigin307(t *testing.T) {
	var targetCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			targetCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, server.URL+"/target", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	transport, err := dialStreamableHTTP(server.URL+"/mcp", nil, nil, StreamableHTTPProtocolVersion)
	if err != nil {
		t.Fatalf("dialStreamableHTTP: %v", err)
	}
	if _, err := transport.call(streamableTestContext(t), "redirect-test", map[string]any{"value": 1}); err == nil {
		t.Fatal("same-origin 307 redirect succeeded")
	}
	if got := targetCalls.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests", got)
	}
}

func TestStreamableHTTPRedirectLimit(t *testing.T) {
	var calls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) >= 25 {
			http.Error(w, "test redirect cap", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, server.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	transport, err := dialStreamableHTTP(server.URL, nil, nil, StreamableHTTPProtocolVersion)
	if err != nil {
		t.Fatalf("dialStreamableHTTP: %v", err)
	}
	if _, err := transport.call(streamableTestContext(t), "redirect-loop", map[string]any{}); err == nil {
		t.Fatal("redirect loop succeeded")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("redirect loop made %d requests, want immediate rejection", got)
	}
}

func TestStreamableHTTPDoesNotMutateCallerRedirectPolicy(t *testing.T) {
	wantErr := errors.New("redirect forbidden by caller")
	var targetCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			targetCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, server.URL+"/target", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	callerClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return wantErr },
	}
	transport, err := dialStreamableHTTP(server.URL+"/mcp", callerClient, nil, StreamableHTTPProtocolVersion)
	if err != nil {
		t.Fatalf("dialStreamableHTTP: %v", err)
	}
	if _, err = transport.call(streamableTestContext(t), "redirect-test", map[string]any{}); err == nil {
		t.Fatal("redirect succeeded")
	}
	if got := targetCalls.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests", got)
	}
	if callerClient.CheckRedirect == nil || !errors.Is(callerClient.CheckRedirect(nil, nil), wantErr) {
		t.Fatal("dialStreamableHTTP mutated the caller's redirect policy")
	}
}

func TestResponseHeaderTimeoutDoesNotMutateCallerTransport(t *testing.T) {
	const originalTimeout = 123 * time.Millisecond
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.ResponseHeaderTimeout = originalTimeout
	client := &http.Client{Transport: base}

	clone := withResponseHeaderTimeout(client, 30*time.Second)
	if base.ResponseHeaderTimeout != originalTimeout {
		t.Fatalf("caller transport timeout mutated to %s", base.ResponseHeaderTimeout)
	}
	clonedTransport, ok := clone.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("cloned transport type = %T", clone.Transport)
	}
	if clonedTransport == base {
		t.Fatal("HTTP transport was not cloned")
	}
	if clonedTransport.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("cloned response header timeout = %s", clonedTransport.ResponseHeaderTimeout)
	}
}
