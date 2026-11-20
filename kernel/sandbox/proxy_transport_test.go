package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyWireRoundTripConcurrentAndLargeResponses(t *testing.T) {
	var requests atomic.Int32
	body := strings.Repeat("recorded-utf8-body-", 100000)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "synthetic.invalid" || r.Header.Get("X-Synthetic") != "capture-check" {
			t.Error("proxy did not receive original HTTP request")
		}
		requests.Add(1)
		io.WriteString(w, body)
	}))
	defer upstream.Close()
	proxyURL, _ := url.Parse(upstream.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	host := newHostProxyWire(ctx, &proxyRoute{url: proxyURL}, writer)
	defer host.close()
	worker, err := NewWorkerProxy(ctx, cancel, &NetworkConfig{Scheme: "http"}, bufio.NewReader(reader), host)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	localURL, _ := url.Parse(strings.TrimPrefix(worker.Environment()[0], "HTTP_PROXY="))
	transport := &http.Transport{Proxy: http.ProxyURL(localURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://synthetic.invalid/local-fixture", nil)
			req.Header.Set("X-Synthetic", "capture-check")
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			if err != nil || string(data) != body {
				t.Errorf("proxy response was corrupted: bytes=%d err=%v", len(data), err)
			}
		}()
	}
	wg.Wait()
	if requests.Load() != 4 {
		t.Fatalf("captured requests=%d", requests.Load())
	}
	if err = worker.Result(Response{Output: "local fixture complete"}); err != nil {
		t.Fatal(err)
	}
	data, err := host.response()
	if err != nil {
		t.Fatal(err)
	}
	var result Response
	if json.Unmarshal(data, &result) != nil || result.Output != "local fixture complete" {
		t.Fatal("final command result was lost")
	}
}

func TestProxyWireRejectsUntrustedHostDestinationAndOversizedFrames(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u, _ := url.Parse("http://127.0.0.1:1")
	h := newHostProxyWire(ctx, &proxyRoute{url: u}, io.Discard)
	defer h.close()
	if _, err := h.Write([]byte("{\"type\":\"data\",\"id\":1}\n")); err == nil {
		t.Fatal("protocol accepted traffic before readiness")
	}
	for _, env := range [][]string{{"HTTP_PROXY=http://user:secret@127.0.0.1:3"}, {"HTTP_PROXY=file:///etc/passwd"}, {"HTTP_PROXY=http://127.0.0.1:3", "HTTPS_PROXY=http://127.0.0.1:4"}} {
		if _, _, err := networkFromEnvironment(env); err == nil {
			t.Fatal("invalid trusted proxy configuration was accepted")
		}
	}
	if cfg, route, err := networkFromEnvironment([]string{"ANTHROPIC_API_KEY=synthetic-not-forwarded"}); err != nil || cfg != nil || route != nil {
		t.Fatal("unrelated environment became worker network configuration")
	}
	h = newHostProxyWire(ctx, &proxyRoute{url: u}, io.Discard)
	defer h.close()
	if _, err := h.Write([]byte(strings.Repeat("x", (8<<20)+1))); err == nil {
		t.Fatal("oversized protocol line was accepted")
	}
}

func TestWorkerProxyInputEOFClosesChildRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader, writer := io.Pipe()
	worker, err := NewWorkerProxy(ctx, cancel, &NetworkConfig{Scheme: "http"}, bufio.NewReader(reader), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	defer reader.Close()
	writer.Close()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("host cancellation did not cancel worker transport")
	}
}
