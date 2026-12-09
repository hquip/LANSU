package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func progressTestNotification(token any, progress float64, total *float64, message string) []byte {
	params := map[string]any{"progressToken": token, "progress": progress, "message": message}
	if total != nil {
		params["total"] = *total
	}
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": params})
	return raw
}
func progressTestWait(t *testing.T, updates <-chan Progress) Progress {
	t.Helper()
	select {
	case update := <-updates:
		return update
	case <-time.After(3 * time.Second):
		t.Fatal("progress callback not delivered")
		return Progress{}
	}
}

func TestMCPProgressTokenIsolationFiniteMonotonicAndRevocation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := newProgressRegistry(nil)
	updates := make(chan Progress, 8)
	token, stop, err := registry.subscribe(ctx, func(p Progress) { updates <- p })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	otherToken, otherStop, err := registry.subscribe(ctx, func(Progress) { t.Error("another active call received wrong progress") })
	if err != nil {
		t.Fatal(err)
	}
	defer otherStop()
	if token == otherToken {
		t.Fatal("active requests reused progress token")
	}
	routePeerMessage(progressTestNotification(token, 0, nil, "initial"), registry, nil)
	if got := progressTestWait(t, updates); got.Progress != 0 || got.Total != nil {
		t.Fatalf("unknown total incorrectly fabricated: %+v", got)
	}
	for _, params := range []string{
		`{"progressToken":"unregistered","progress":1}`,
		fmt.Sprintf(`{"progressToken":%q,"progress":0}`, token),
		fmt.Sprintf(`{"progressToken":%q,"progress":-1}`, token),
		fmt.Sprintf(`{"progressToken":%q,"progress":1e400}`, token),
		fmt.Sprintf(`{"progressToken":%q,"progress":null}`, token),
		fmt.Sprintf(`{"progressToken":%q,"progress":1,"total":0}`, token),
		fmt.Sprintf(`{"progressToken":%q,"progress":1,"total":null}`, token),
		`{"progressToken":1.5,"progress":1}`,
	} {
		registry.dispatch(json.RawMessage(params), nil)
	}
	if len(updates) != 0 {
		t.Fatal("invalid/nonmonotonic or foreign progress delivered")
	}
	routePeerMessage(progressTestNotification(token, 1.5, nil, "next"), registry, nil)
	if got := progressTestWait(t, updates); got.Progress != 1.5 {
		t.Fatalf("floating progress changed: %+v", got)
	}
	stop()
	routePeerMessage(progressTestNotification(token, 2, nil, "late"), registry, nil)
	if len(updates) != 0 {
		t.Fatal("late progress delivered after return/revocation")
	}
}

func TestMCPProgressBoundedCoalescingDoesNotBlockReaderAndCancellationDoesNotWait(t *testing.T) {
	registry := newProgressRegistry(nil)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	token, stop, err := registry.subscribe(context.Background(), func(Progress) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	routePeerMessage(progressTestNotification(token, 0, nil, ""), registry, nil)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("observer never started")
	}
	for i := 1; i <= 10000; i++ {
		routePeerMessage(progressTestNotification(token, float64(i), nil, ""), registry, nil)
	}
	registry.mu.Lock()
	sub := registry.active["s:"+token]
	registry.mu.Unlock()
	if len(sub.queue) > 1 {
		t.Fatal("unbounded observer queue")
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("cancellation waited for arbitrary observer")
	}
	close(release)
	select {
	case <-sub.done:
	case <-time.After(3 * time.Second):
		t.Fatal("revocation failed to drain observer")
	}
	if calls.Load() != 1 {
		t.Fatalf("queued progress ran after revocation: %d", calls.Load())
	}
}

type progressCompletionTestTransport struct {
	invoke func(context.Context, any) (json.RawMessage, error)
}

func (t *progressCompletionTestTransport) call(ctx context.Context, _ string, params any) (json.RawMessage, error) {
	return t.invoke(ctx, params)
}
func (*progressCompletionTestTransport) notify(context.Context, string, any) error { return nil }
func (*progressCompletionTestTransport) close() error                              { return nil }

func TestMCPProgressNormalCompletionFlushesSameFrameAfterBlockedObserver(t *testing.T) {
	firstStarted, releaseFirst, sameFrameWritten := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	defer release()
	updates := make(chan Progress, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request jsonrpcMessage
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("invalid same-frame fixture request")
			w.WriteHeader(400)
			return
		}
		switch request.Method {
		case "initialize":
			writeStreamableTestResult(t, w, *request.ID, map[string]any{"protocolVersion": StreamableHTTPProtocolVersion, "capabilities": map[string]any{}, "serverInfo": Info{Name: "same-frame-fixture", Version: "1"}})
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			var params struct {
				Meta struct {
					Token string `json:"progressToken"`
				} `json:"_meta"`
			}
			_ = json.Unmarshal(request.Params, &params)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", progressTestNotification(params.Meta.Token, 0, nil, "first"))
			w.(http.Flusher).Flush()
			select {
			case <-firstStarted:
			case <-r.Context().Done():
				return
			case <-time.After(3 * time.Second):
				t.Error("observer did not start")
				return
			}
			// One write, no timer or acknowledgement between the final progress
			// notification and RPC result. The first observer is still blocked.
			_, _ = fmt.Fprintf(w, "data: %s\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"same-frame final\"}]}}\n\n", progressTestNotification(params.Meta.Token, 2, nil, "final"), *request.ID)
			w.(http.Flusher).Flush()
			close(sameFrameWritten)
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	client := NewStreamableHTTP(server.URL)
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	callDone := make(chan error, 1)
	go func() {
		result, err := client.CallToolWithProgress(ctx, "fixture", nil, func(update Progress) {
			if update.Progress == 0 {
				close(firstStarted)
				<-releaseFirst
			}
			updates <- update
		})
		if err == nil && result.Text() != "same-frame final" {
			err = fmt.Errorf("result changed: %+v", result)
		}
		callDone <- err
	}()
	select {
	case <-sameFrameWritten:
	case <-time.After(3 * time.Second):
		t.Fatal("same-frame final not written")
	}
	// Wait for RPC completion to revoke the token while the observer remains
	// blocked; this proves the reader reached the result without waiting.
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		client.progress.mu.Lock()
		inactive := len(client.progress.active) == 0
		client.progress.mu.Unlock()
		if inactive {
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("reader was blocked by observer")
		}
	}
	release()
	select {
	case err := <-callDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("normal completion did not flush within budget")
	}
	first, final := progressTestWait(t, updates), progressTestWait(t, updates)
	if first.Progress != 0 || final.Progress != 2 || final.Message != "final" {
		t.Fatalf("same-frame final progress was lost: first=%+v final=%+v", first, final)
	}
	if len(updates) != 0 {
		t.Fatal("unexpected progress delivery after normal completion")
	}
}

func TestMCPProgressArbitraryBlockedObserverCannotHangCompletionOrCancellation(t *testing.T) {
	for _, mode := range []string{"normal completion budget", "cancellation"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			firstStarted, releaseFirst, observerReturned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
			defer release()
			registry := newProgressRegistry(nil)
			worker := make(chan *progressSubscription, 1)
			var calls atomic.Int32
			transport := &progressCompletionTestTransport{invoke: func(ctx context.Context, params any) (json.RawMessage, error) {
				token := params.(map[string]any)["_meta"].(map[string]any)["progressToken"].(string)
				registry.mu.Lock()
				sub := registry.active["s:"+token]
				registry.mu.Unlock()
				worker <- sub
				routePeerMessage(progressTestNotification(token, 0, nil, "blocked"), registry, nil)
				select {
				case <-firstStarted:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				routePeerMessage(progressTestNotification(token, 2, nil, "queued final"), registry, nil)
				if mode == "cancellation" {
					cancel()
					return nil, ctx.Err()
				}
				return json.RawMessage(`{"content":[{"type":"text","text":"done"}]}`), nil
			}}
			client := &Client{state: clientConnected, tr: transport, progress: registry}
			defer client.Close()
			callDone := make(chan error, 1)
			started := time.Now()
			go func() {
				_, err := client.CallToolWithProgress(ctx, "fixture", nil, func(Progress) { calls.Add(1); close(firstStarted); <-releaseFirst; close(observerReturned) })
				callDone <- err
			}()
			select {
			case err := <-callDone:
				if mode == "cancellation" && err == nil {
					t.Fatal("cancellation was reported as success")
				}
				if mode == "normal completion budget" && err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				release()
				t.Fatal("arbitrary observer made exit unbounded")
			}
			if mode == "cancellation" && time.Since(started) > 300*time.Millisecond {
				t.Fatalf("cancellation waited for completion budget: %v", time.Since(started))
			}
			registry.mu.Lock()
			active := len(registry.active)
			registry.mu.Unlock()
			if active != 0 {
				t.Fatal("terminal call retained progress token")
			}
			release()
			select {
			case <-observerReturned:
			case <-time.After(time.Second):
				t.Fatal("fixture observer did not exit")
			}
			sub := <-worker
			select {
			case <-sub.done:
			case <-time.After(time.Second):
				t.Fatal("stopped observer worker did not exit")
			}
			if calls.Load() != 1 {
				t.Fatalf("queued callback began after call returned: %d", calls.Load())
			}
		})
	}
}

func TestMCPProgressMessagePreservesDesktopRedactionBoundaryAndRejectsOversize(t *testing.T) {
	registry := newProgressRegistry(func(s string) string { return strings.ReplaceAll(s, "service-secret", "[REDACTED]") })
	updates := make(chan Progress, 4)
	token, stop, err := registry.subscribe(context.Background(), func(p Progress) { updates <- p })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	message := strings.Repeat("x", 2044) + "desktop-only-secret" + strings.Repeat("z", 4096) + "service-secret"
	routePeerMessage(progressTestNotification(token, 1, nil, message), registry, nil)
	got := progressTestWait(t, updates)
	if !strings.Contains(got.Message, "desktop-only-secret") || strings.Contains(got.Message, "service-secret") || len(got.Message) < 6000 {
		t.Fatal("message was truncated before owning desktop could redact complete task key")
	}
	routePeerMessage(progressTestNotification(token, 2, nil, strings.Repeat("x", 65537)), registry, nil)
	if len(updates) != 0 {
		t.Fatal("oversize progress message was partially accepted")
	}
}

func TestMCPProgressNumericTokenTypeIdentityAndCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	registry := newProgressRegistry(nil)
	updates := make(chan Progress, 4)
	token, stop, err := registry.subscribe(ctx, func(p Progress) { updates <- p })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	registry.mu.Lock()
	registry.active["i:42"] = registry.active["s:"+token]
	registry.mu.Unlock()
	routePeerMessage(progressTestNotification("42", 1, nil, "wrong string type"), registry, nil)
	if len(updates) != 0 {
		t.Fatal("numeric token matched a string token")
	}
	routePeerMessage(progressTestNotification(42, 1, nil, "numeric token"), registry, nil)
	if got := progressTestWait(t, updates); got.Progress != 1 {
		t.Fatal("active integer token not accepted")
	}
	cancel()
	routePeerMessage(progressTestNotification(42, 2, nil, "canceled"), registry, nil)
	if len(updates) != 0 {
		t.Fatal("canceled operation accepted progress")
	}
	registry.mu.Lock()
	delete(registry.active, "i:42")
	registry.mu.Unlock()
}

func TestMCPProgressFloodCoalescesLatestAndLimitsObserverRate(t *testing.T) {
	registry := newProgressRegistry(nil)
	type timed struct {
		progress float64
		at       time.Time
	}
	updates := make(chan timed, 8)
	token, stop, err := registry.subscribe(context.Background(), func(p Progress) { updates <- timed{p.Progress, time.Now()} })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	routePeerMessage(progressTestNotification(token, 0, nil, ""), registry, nil)
	var first timed
	select {
	case first = <-updates:
	case <-time.After(3 * time.Second):
		t.Fatal("first progress missing")
	}
	for i := 1; i <= 1000; i++ {
		routePeerMessage(progressTestNotification(token, float64(i), nil, ""), registry, nil)
	}
	prev := first
	delivered := 0
	deadline := time.After(3 * time.Second)
	for {
		select {
		case next := <-updates:
			delivered++
			if delta := next.at.Sub(prev.at); delta < 200*time.Millisecond {
				t.Fatalf("progress rate limit violated on callback #%d: %+v duration=%v", delivered, next, delta)
			}
			if next.progress <= prev.progress {
				t.Fatalf("progress regressed: prev=%v next=%v", prev.progress, next.progress)
			}
			prev = next
			if next.progress == 1000 {
				if delivered > 10 {
					t.Fatalf("expected 1000-event flood to coalesce heavily, got %d callbacks", delivered)
				}
				return
			}
		case <-deadline:
			t.Fatalf("latest progress 1000 not delivered (last=%v delivered=%d)", prev.progress, delivered)
		}
	}
}

func TestMCPProgressClientCloseTombstoneAndObserverReentrancy(t *testing.T) {
	registry := newProgressRegistry(nil)
	finished := make(chan struct{})
	token, stop, err := registry.subscribe(context.Background(), func(Progress) { registry.closeAll(); close(finished) })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	routePeerMessage(progressTestNotification(token, 1, nil, ""), registry, nil)
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("observer closing client deadlocked")
	}
	if _, _, err := registry.subscribe(context.Background(), func(Progress) {}); err == nil {
		t.Fatal("closed progress registry accepted a new call")
	}
	registry.mu.Lock()
	count := len(registry.active)
	registry.mu.Unlock()
	if count != 0 {
		t.Fatal("close retained active progress token")
	}
}

func TestMCPProgressStreamableRejectsChangedSessionBeforeObserver(t *testing.T) {
	var callbacks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		var message jsonrpcMessage
		_ = json.NewDecoder(r.Body).Decode(&message)
		switch message.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "correct-session")
			writeStreamableTestResult(t, w, *message.ID, map[string]any{"protocolVersion": StreamableHTTPProtocolVersion, "capabilities": map[string]any{}, "serverInfo": Info{Name: "session-fixture", Version: "1"}})
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			var params struct {
				Meta struct {
					Token string `json:"progressToken"`
				} `json:"_meta"`
			}
			_ = json.Unmarshal(message.Params, &params)
			w.Header().Set("Mcp-Session-Id", "wrong-session")
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", progressTestNotification(params.Meta.Token, 1, nil, "wrong session notification"))
			_, _ = fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":%d,"result":{"content":[]}}`+"\n\n", *message.ID)
		}
	}))
	defer server.Close()
	client := NewStreamableHTTP(server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, err := client.CallToolWithProgress(ctx, "fixture", nil, func(Progress) { callbacks.Add(1) })
	if err == nil || !strings.Contains(err.Error(), "changed the session") || callbacks.Load() != 0 {
		t.Fatalf("wrong session progress reached observer: count=%d err=%v", callbacks.Load(), err)
	}
}

func TestMCPProgressStreamableChangingTotalsAndUnknownTotalRoundTrip(t *testing.T) {
	zero, ten, twenty := float64(0), float64(10), float64(20)
	sequence := []Progress{{Progress: 0, Total: &zero}, {Progress: 5, Total: &ten}, {Progress: 6, Total: &twenty}, {Progress: 7}}
	acknowledged := make(chan Progress, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request jsonrpcMessage
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("invalid total fixture request")
			w.WriteHeader(400)
			return
		}
		switch request.Method {
		case "initialize":
			writeStreamableTestResult(t, w, *request.ID, map[string]any{"protocolVersion": StreamableHTTPProtocolVersion, "capabilities": map[string]any{}, "serverInfo": Info{Name: "changing-total-fixture", Version: "1"}})
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			var params struct {
				Meta struct {
					Token string `json:"progressToken"`
				} `json:"_meta"`
			}
			if json.Unmarshal(request.Params, &params) != nil || params.Meta.Token == "" {
				t.Error("missing total fixture token")
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			for _, expected := range sequence {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", progressTestNotification(params.Meta.Token, expected.Progress, expected.Total, "total-update"))
				w.(http.Flusher).Flush()
				select {
				case actual := <-acknowledged:
					if actual.Progress != expected.Progress || (actual.Total == nil) != (expected.Total == nil) || actual.Total != nil && *actual.Total != *expected.Total {
						t.Errorf("changing total update changed: actual=%+v expected=%+v", actual, expected)
					}
				case <-r.Context().Done():
					return
				case <-time.After(3 * time.Second):
					t.Errorf("valid total update was dropped: %+v", expected)
					return
				}
			}
			_, _ = fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"changing totals accepted"}]}}`+"\n\n", *request.ID)
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	client := NewStreamableHTTP(server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.CallToolWithProgress(ctx, "fixture", nil, func(update Progress) { acknowledged <- update })
	if err != nil || result.Text() != "changing totals accepted" {
		t.Fatalf("valid changing totals rejected: result=%+v err=%v", result, err)
	}
}

func TestMCPProgressServerRequestsKeepStringAndIntegerIDsAndNeverBecomeResponses(t *testing.T) {
	for _, id := range []string{`"peer-id"`, `9007199254740993`, `-42`} {
		handled, reply := routePeerMessage([]byte(`{"jsonrpc":"2.0","id":`+id+`,"method":"sampling/createMessage","params":{"secret":"not-a-prompt"}}`), nil, nil)
		var decoded struct {
			ID    json.RawMessage `json:"id"`
			Error jsonrpcError    `json:"error"`
		}
		if !handled || json.Unmarshal(reply, &decoded) != nil || string(decoded.ID) != id || decoded.Error.Code != -32601 || strings.Contains(string(reply), "not-a-prompt") {
			t.Fatalf("unsupported request not rejected with original id: %s", reply)
		}
	}
	if handled, reply := routePeerMessage([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`), nil, nil); handled || reply != nil {
		t.Fatal("legitimate response was mistaken for server request")
	}
	handled, reply := routePeerMessage([]byte(`{"jsonrpc":"2.0","id":"health-ping","method":"ping"}`), nil, nil)
	var pong map[string]json.RawMessage
	if !handled || json.Unmarshal(reply, &pong) != nil || string(pong["result"]) != "{}" || string(pong["id"]) != `"health-ping"` || pong["error"] != nil {
		t.Fatalf("health ping left unanswered: %s", reply)
	}
}

func TestMCPProgressStreamableHTTPAndMethodNotFoundRoundTrip(t *testing.T) {
	updates := make(chan Progress, 8)
	replies := make(chan string, 2)
	var advertisedToken string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		var message map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&message) != nil {
			t.Error("bad fixture request")
			w.WriteHeader(400)
			return
		}
		var method string
		_ = json.Unmarshal(message["method"], &method)
		if _, ok := message["error"]; ok {
			var rpcErr jsonrpcError
			_ = json.Unmarshal(message["error"], &rpcErr)
			if rpcErr.Code != -32601 || r.Header.Get("Mcp-Session-Id") != "progress-session" {
				t.Error("bad server-request response or missing session")
			}
			replies <- string(message["id"])
			w.WriteHeader(202)
			return
		}
		switch method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "progress-session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"progress-fixture","version":"1"},"capabilities":{}}}`, message["id"])
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			var params struct {
				Meta struct {
					Token string `json:"progressToken"`
				} `json:"_meta"`
			}
			_ = json.Unmarshal(message["params"], &params)
			advertisedToken = params.Meta.Token
			if advertisedToken == "" {
				t.Error("tools/call omitted progress metadata")
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", "progress-session")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", progressTestNotification(advertisedToken, 1, nil, "Bearer fixture-secret progress-session"))
			_, _ = fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":"peer-string","method":"elicitation/create","params":{}}`+"\n\n")
			_, _ = fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":%s,"method":"sampling/createMessage","params":{}}`+"\n\n", message["id"])
			w.(http.Flusher).Flush()
			for i := 0; i < 2; i++ {
				select {
				case <-replies:
				case <-r.Context().Done():
					return
				case <-time.After(3 * time.Second):
					t.Error("server request left unanswered")
					return
				}
			}
			select {
			case <-updates:
			case <-r.Context().Done():
				return
			case <-time.After(3 * time.Second):
				t.Error("streamable progress unavailable")
				return
			}
			_, _ = fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"streamable fixture"}]}}`+"\n\n", message["id"])
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	client := NewStreamableHTTP(server.URL, WithHeaders(map[string]string{"Authorization": "Bearer fixture-secret"}))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.CallToolWithProgress(ctx, "fixture", nil, func(p Progress) {
		if p.Total != nil || strings.Contains(p.Message, "fixture-secret") || strings.Contains(p.Message, "progress-session") {
			t.Errorf("progress leaked secret/created total: %+v", p)
		}
		updates <- p
	})
	if err != nil || result.Text() != "streamable fixture" {
		t.Fatalf("streamable progress changed result: %v %+v", err, result)
	}
	client.progress.mu.Lock()
	count := len(client.progress.active)
	client.progress.mu.Unlock()
	if count != 0 {
		t.Fatal("completed call kept live progress token")
	}
}

func TestMCPProgressLegacySSEAndMethodNotFoundRoundTrip(t *testing.T) {
	out := make(chan []byte, 16)
	replies := make(chan string, 2)
	updates := make(chan Progress, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case raw := <-out:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
				w.(http.Flusher).Flush()
			}
		}
	})
	mux.HandleFunc("/message", func(w http.ResponseWriter, r *http.Request) {
		var message map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&message)
		w.WriteHeader(202)
		if _, ok := message["error"]; ok {
			replies <- string(message["id"])
			return
		}
		var method string
		_ = json.Unmarshal(message["method"], &method)
		if method == "initialize" {
			out <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"legacy-progress","version":"1"},"capabilities":{}}}`, message["id"]))
			return
		}
		if method != "tools/call" {
			return
		}
		var params struct {
			Meta struct {
				Token string `json:"progressToken"`
			} `json:"_meta"`
		}
		_ = json.Unmarshal(message["params"], &params)
		out <- progressTestNotification(params.Meta.Token, 1, nil, "Bearer fixture-secret")
		out <- []byte(`{"jsonrpc":"2.0","id":"peer-sse","method":"elicitation/create","params":{}}`)
		out <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"sampling/createMessage","params":{}}`, message["id"]))
		for i := 0; i < 2; i++ {
			select {
			case <-replies:
			case <-r.Context().Done():
				return
			case <-time.After(3 * time.Second):
				t.Error("legacy SSE did not reject server request")
				return
			}
		}
		select {
		case <-updates:
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			t.Error("legacy progress not delivered")
			return
		}
		out <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"SSE fixture"}]}}`, message["id"]))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := New(server.URL+"/sse", WithHeaders(map[string]string{"Authorization": "Bearer fixture-secret"}))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.CallToolWithProgress(ctx, "fixture", nil, func(p Progress) {
		if strings.Contains(p.Message, "fixture-secret") {
			t.Error("legacy progress leaked header")
		}
		updates <- p
	})
	if err != nil || result.Text() != "SSE fixture" {
		t.Fatalf("legacy progress changed result: %v %+v", err, result)
	}
}

func TestMCPProgressStdioHelper(t *testing.T) {
	if os.Getenv("MCP_PROGRESS_HELPER") != "1" {
		return
	}
	reader := bufio.NewScanner(os.Stdin)
	writer := json.NewEncoder(os.Stdout)
	var callID json.RawMessage
	replies := 0
	for reader.Scan() {
		var message map[string]json.RawMessage
		if json.Unmarshal(reader.Bytes(), &message) != nil {
			os.Exit(2)
		}
		if _, ok := message["error"]; ok {
			var rpcErr jsonrpcError
			_ = json.Unmarshal(message["error"], &rpcErr)
			if rpcErr.Code != -32601 {
				os.Exit(3)
			}
			replies++
			if replies == 2 {
				time.Sleep(300 * time.Millisecond)
				_ = writer.Encode(map[string]any{"jsonrpc": "2.0", "id": callID, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": "stdio fixture"}}}})
			}
			continue
		}
		var method string
		_ = json.Unmarshal(message["method"], &method)
		switch method {
		case "initialize":
			_ = writer.Encode(map[string]any{"jsonrpc": "2.0", "id": message["id"], "result": map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{}, "serverInfo": map[string]string{"name": "stdio-progress", "version": "1"}}})
		case "tools/call":
			callID = message["id"]
			var params struct {
				Meta struct {
					Token string `json:"progressToken"`
				} `json:"_meta"`
			}
			_ = json.Unmarshal(message["params"], &params)
			if params.Meta.Token == "" {
				os.Exit(4)
			}
			fmt.Fprintln(os.Stdout, string(progressTestNotification(params.Meta.Token, 1, nil, os.Getenv("FIXTURE_API_KEY"))))
			_ = writer.Encode(map[string]any{"jsonrpc": "2.0", "id": "stdio-peer", "method": "sampling/createMessage", "params": map[string]any{}})
			_ = writer.Encode(map[string]any{"jsonrpc": "2.0", "id": callID, "method": "elicitation/create", "params": map[string]any{}})
		}
	}
	os.Exit(0)
}

func TestMCPProgressStdioAndMethodNotFoundRoundTrip(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	client := NewStdio(executable, []string{"-test.run=^TestMCPProgressStdioHelper$"}, []string{"MCP_PROGRESS_HELPER=1", "FIXTURE_API_KEY=stdio-private-key"})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var mu sync.Mutex
	updates := []Progress{}
	result, err := client.CallToolWithProgress(ctx, "fixture", nil, func(p Progress) { mu.Lock(); defer mu.Unlock(); updates = append(updates, p) })
	if err != nil || result.Text() != "stdio fixture" {
		t.Fatalf("stdio progress changed result: %v %+v", err, result)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(updates) != 1 || updates[0].Progress != 1 || strings.Contains(updates[0].Message, "stdio-private-key") {
		t.Fatalf("stdio progress missing/unredacted: %+v", updates)
	}
}
