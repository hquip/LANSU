package proxy

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"lansu/captureengine/internal/store"
)

func TestParseEditedRequestAndResponseRecalculateContentLength(t *testing.T) {
	// Longer body than stale Content-Length must not be truncated.
	rawLong := "POST /api HTTP/1.1\r\nHost: demo.test\r\nContent-Length: 3\r\n\r\n{\"hello\":\"world-longer-body\"}"
	req := parseEditedRequest(rawLong, "", "https")
	if req == nil {
		t.Fatal("parseEditedRequest returned nil for longer body")
	}
	b, _ := io.ReadAll(req.Body)
	if string(b) != `{"hello":"world-longer-body"}` || req.ContentLength != int64(len(b)) {
		t.Fatalf("unexpected body=%q cl=%d", string(b), req.ContentLength)
	}

	// Shorter body than stale Content-Length must not fail with unexpected EOF.
	rawShort := "POST /api HTTP/1.1\r\nHost: demo.test\r\nContent-Length: 999\r\n\r\nhi"
	req = parseEditedRequest(rawShort, "", "https")
	if req == nil {
		t.Fatal("parseEditedRequest returned nil for shorter body")
	}
	b, _ = io.ReadAll(req.Body)
	if string(b) != "hi" || req.ContentLength != 2 {
		t.Fatalf("unexpected short body=%q cl=%d", string(b), req.ContentLength)
	}

	// Header-only draft without trailing blank line must still parse cleanly.
	req = parseEditedRequest("GET /ping HTTP/1.1\nHost: demo.test", "", "http")
	if req == nil || req.URL.Path != "/ping" {
		t.Fatalf("missing trailing CRLF failed to parse: %+v", req)
	}

	// Edited response with stale Content-Length must not silently fail.
	resp := &http.Response{Header: make(http.Header)}
	rawResp := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nmodified-longer-response"
	if !parseEditedResponse(rawResp, resp) {
		t.Fatal("parseEditedResponse failed on longer body with stale Content-Length")
	}
	rb, _ := io.ReadAll(resp.Body)
	if string(rb) != "modified-longer-response" {
		t.Fatalf("unexpected resp body=%q", string(rb))
	}
}

func TestRepeaterTargetHostOverridePreservesHostHeader(t *testing.T) {
	var gotHost, gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)

	raw := "POST /check HTTP/1.1\r\nHost: spoofed.internal.test\r\nContent-Length: 1\r\n\r\nfull-payload-body"
	res := SendRaw("http", u.Host, raw)
	if res.Error != "" || res.Status != 200 {
		t.Fatalf("SendRaw failed: %+v", res)
	}
	if gotHost != "spoofed.internal.test" {
		t.Fatalf("expected Host header spoofed.internal.test, got %q", gotHost)
	}
	if gotBody != "full-payload-body" {
		t.Fatalf("expected full body, got %q", gotBody)
	}
}

func TestDisablingInterceptForwardsHeldRequests(t *testing.T) {
	px, err := New(store.New(50))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	px.SetInterceptEnabled(true)

	done := make(chan bool, 1)
	go func() {
		_, drop := px.icept.hold("request", "http", "demo.test", "GET / HTTP/1.1\r\nHost: demo.test\r\n\r\n")
		done <- drop
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(px.icept.Queue()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(px.icept.Queue()) != 1 {
		t.Fatalf("expected 1 held request, got %d", len(px.icept.Queue()))
	}

	px.SetInterceptEnabled(false)
	select {
	case drop := <-done:
		if drop {
			t.Fatal("expected held request to be forwarded, not dropped")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held request was not released when intercept was disabled")
	}
}

func TestIntruderCancelAndTurboContentLength(t *testing.T) {
	var mu sync.Mutex
	var received []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("echo:" + string(b)))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)

	// Turbo Gate mode with varying payload lengths and stale Content-Length.
	turboRes, err := RunTurboContext(context.Background(), TurboConfig{
		Scheme:   "http",
		Host:     u.Host,
		Raw:      "POST /race HTTP/1.1\r\nHost: " + u.Host + "\r\nContent-Length: 2\r\n\r\nid=§X§",
		Payloads: []string{"1", "long-payload-999999"},
		Gate:     true,
		DelayMs:  10,
	})
	if err != nil {
		t.Fatalf("RunTurboContext: %v", err)
	}
	if len(turboRes) != 2 {
		t.Fatalf("expected 2 turbo results, got %d", len(turboRes))
	}
	for _, r := range turboRes {
		if r.Error != "" || r.Status != 200 || !strings.Contains(r.RespRaw, "echo:id="+r.Payload) {
			t.Fatalf("unexpected turbo result: %+v", r)
		}
	}

	// Intruder respects ctx cancellation promptly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	itrRes, err := RunIntruderContext(ctx, IntruderConfig{
		Scheme:      "http",
		Host:        u.Host,
		Template:    "GET /?q=§A§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n",
		Mode:        IntruderSniper,
		PayloadSets: [][]string{{"1", "2", "3", "4"}},
		Concurrency: 2,
		DelayMs:     5000,
	})
	if err != nil {
		t.Fatalf("RunIntruderContext: %v", err)
	}
	if len(itrRes) != 4 || itrRes[0].Error != "已取消" {
		t.Fatalf("expected cancelled intruder results, got %+v", itrRes)
	}
}

func TestSessionSplitHeadBodySupportsLFOnly(t *testing.T) {
	raw := "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"csrf\":\"abc123\"}"
	vals := extractValues(raw, []Extractor{{Name: "csrf", Source: "body", Expr: `"csrf":"([^"]+)"`}})
	if vals["csrf"] != "abc123" {
		t.Fatalf("expected csrf=abc123 from LF-only response, got %+v", vals)
	}
}

func TestTurboGateHEADDoesNotHang(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			http.Error(w, "expected HEAD", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Length", "999999")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)

	start := time.Now()
	res, err := RunTurboContext(context.Background(), TurboConfig{
		Scheme:  "http",
		Host:    u.Host,
		Raw:     "HEAD /check HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n",
		Count:   2,
		Gate:    true,
		DelayMs: 10,
	})
	if err != nil {
		t.Fatalf("RunTurboContext HEAD: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("HEAD gate request took too long (%v), likely waited for body", elapsed)
	}
	for _, r := range res {
		if r.Error != "" || r.Status != http.StatusOK {
			t.Fatalf("unexpected HEAD gate result: %+v", r)
		}
	}
}

func TestTurboGateContentEncodingRecompressesOrStrips(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ce := r.Header.Get("Content-Encoding")
		var body []byte
		var err error
		if ce == "gzip" {
			gz, gzErr := gzip.NewReader(r.Body)
			if gzErr != nil {
				http.Error(w, "bad gzip: "+gzErr.Error(), http.StatusBadRequest)
				return
			}
			body, err = io.ReadAll(gz)
			_ = gz.Close()
		} else if ce != "" {
			http.Error(w, "unexpected Content-Encoding: "+ce, http.StatusBadRequest)
			return
		} else {
			body, err = io.ReadAll(r.Body)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ce=" + ce + " body=" + string(body)))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)

	// Gzip plaintext body from history is recompressed with matching Content-Length.
	gzipRes, err := RunTurboContext(context.Background(), TurboConfig{
		Scheme:   "http",
		Host:     u.Host,
		Raw:      "POST /api HTTP/1.1\r\nHost: " + u.Host + "\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\n{\"id\":\"§X§\"}",
		Payloads: []string{"1", "long-payload-999"},
		Gate:     true,
		DelayMs:  10,
	})
	if err != nil {
		t.Fatalf("gzip gate: %v", err)
	}
	for _, r := range gzipRes {
		want := `ce=gzip body={"id":"` + r.Payload + `"}`
		if r.Error != "" || r.Status != 200 || !strings.Contains(r.RespRaw, want) {
			t.Fatalf("gzip gate result mismatch: got=%+v want=%q", r, want)
		}
	}

	// Zstd (cannot be recompressed by compress()) strips stale Content-Encoding so server reads plaintext.
	zstdRes, err := RunTurboContext(context.Background(), TurboConfig{
		Scheme:   "http",
		Host:     u.Host,
		Raw:      "POST /api HTTP/1.1\r\nHost: " + u.Host + "\r\nContent-Encoding: zstd\r\n\r\n{\"id\":\"§X§\"}",
		Payloads: []string{"abc"},
		Gate:     true,
		DelayMs:  10,
	})
	if err != nil {
		t.Fatalf("zstd gate: %v", err)
	}
	if len(zstdRes) != 1 || zstdRes[0].Error != "" || zstdRes[0].Status != 200 || !strings.Contains(zstdRes[0].RespRaw, `ce= body={"id":"abc"}`) {
		t.Fatalf("zstd gate result mismatch: %+v", zstdRes)
	}
}
