package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"lansu/captureengine/internal/store"
)

// startH2Server starts an httptest TLS server with HTTP/2 enabled.
func startH2Server(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	trustFixtureCA(t)
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestUpstreamTransportNegotiatesHTTP2(t *testing.T) {
	srv := startH2Server(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proto=%s", r.Proto)
	})

	tr := newUpstreamTransport(true)
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("roundtrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("ProtoMajor = %d, want 2 (proto %q)", resp.ProtoMajor, resp.Proto)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "proto=HTTP/2.0" {
		t.Fatalf("server saw %q, want proto=HTTP/2.0", string(body))
	}
}

func TestUpstreamTransportHTTP1Default(t *testing.T) {
	srv := startH2Server(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proto=%s", r.Proto)
	})

	// The HTTP/1.1 transport must NOT upgrade even against an h2-capable server.
	tr := newUpstreamTransport(false)
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("roundtrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatalf("ProtoMajor = %d, want 1 (proto %q)", resp.ProtoMajor, resp.Proto)
	}
}

// TestDownstreamHTTP2 drives a real HTTP/2 client through the capx MITM proxy
// (CONNECT + ALPN h2) to an h2 upstream, asserting the client<->capx hop is
// HTTP/2 (i.e. capx served h2 downstream, not just upstream) and the request
// was proxied and recorded.
func TestDownstreamHTTP2(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	upstream := startH2Server(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proto=%s path=%s", r.Proto, r.URL.Path)
	})

	p, err := New(store.New(100))
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}
	p.SetHTTP2Enabled(true) // advertise h2 downstream + use h2 upstream
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Stop()
	_, paddr := p.Status()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.CA().CertPEM()) {
		t.Fatal("could not load capx CA")
	}
	proxyURL, _ := url.Parse("http://" + paddr)
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	resp, err := client.Get(upstream.URL + "/h2path")
	if err != nil {
		t.Fatalf("client get: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("client<->capx proto = %s, want HTTP/2", resp.Proto)
	}
	body, _ := io.ReadAll(resp.Body)
	if !contains(string(body), "path=/h2path") {
		t.Fatalf("unexpected body %q", string(body))
	}
	// The transaction should have been recorded by the proxy.
	if len(p.st.ListHTTPTx("")) == 0 {
		t.Fatal("no HTTP tx recorded for downstream h2 request")
	}
}

// TestTransparentPlainInterception connects straight to the inline listener (no
// CONNECT, as an OS redirect would), and verifies capx recovers the destination
// from the Host header, proxies to the upstream, and records the transaction.
// (The TLS inline path shares serveDecryptedHTTP, exercised by the h2 tests; it
// routes by SNI, which cannot carry a port, so this covers the plain path.)
func TestTransparentPlainInterception(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok path=%s host=%s", r.URL.Path, r.Host)
	}))
	defer upstream.Close()
	upHost := strings.TrimPrefix(upstream.URL, "http://")

	p, err := New(store.New(100))
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}
	if err := p.StartTransparent("127.0.0.1:0"); err != nil {
		t.Fatalf("start transparent: %v", err)
	}
	defer p.StopTransparent()
	_, taddr := p.TransparentStatus()

	conn, err := net.Dial("tcp", taddr)
	if err != nil {
		t.Fatalf("dial inline: %v", err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "GET /inline HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", upHost); err != nil {
		t.Fatalf("write req: %v", err)
	}
	raw, _ := io.ReadAll(conn) // Connection: close => read to EOF
	resp := string(raw)
	if !contains(resp, "path=/inline") {
		t.Fatalf("unexpected inline response: %q", resp)
	}
	if len(p.st.ListHTTPTx("")) == 0 {
		t.Fatal("transparent request not recorded")
	}
	if v6On, v6Addr := p.TransparentStatusV6(); v6On && v6Addr != "" {
		c6, err := net.Dial("tcp6", v6Addr)
		if err != nil {
			t.Fatalf("dial inline v6 %s: %v", v6Addr, err)
		}
		defer c6.Close()
		if _, err := fmt.Fprintf(c6, "GET /inline-v6 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", upHost); err != nil {
			t.Fatalf("write v6 req: %v", err)
		}
		raw6, _ := io.ReadAll(c6)
		if !contains(string(raw6), "path=/inline-v6") {
			t.Fatalf("unexpected inline v6 response: %q", string(raw6))
		}
	}
}

func TestResolveHTTPSAuthorityPreservesCustomPort(t *testing.T) {
	cases := []struct {
		sni, reqHost, want string
	}{
		{"api.example.com", "api.example.com:8443", "api.example.com:8443"},
		{"api.example.com", "API.EXAMPLE.COM:9443", "api.example.com:9443"},
		{"api.example.com", "evil.example.com:8443", "api.example.com"},
		{"api.example.com:443", "api.example.com:8443", "api.example.com:443"},
		{"api.example.com", "api.example.com", "api.example.com"},
		{"", "119.29.29.29:8443", "119.29.29.29:8443"},
	}
	for _, tc := range cases {
		if got := resolveHTTPSAuthority(tc.sni, tc.reqHost); got != tc.want {
			t.Fatalf("resolveHTTPSAuthority(%q, %q) = %q, want %q", tc.sni, tc.reqHost, got, tc.want)
		}
	}
}

func TestPeekClientHelloSNIAndDropExcluded(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "pinned.wechat.example", InsecureSkipVerify: true})
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	br := bufio.NewReader(c2)
	if got := peekClientHelloSNI(br); got != "pinned.wechat.example" {
		t.Fatalf("peekClientHelloSNI = %q, want pinned.wechat.example", got)
	}
	// Verify peek did not consume the record header byte (0x16).
	first, err := br.Peek(1)
	if err != nil || first[0] != 0x16 {
		t.Fatalf("peek consumed client hello bytes: %v %x", err, first)
	}

	st := store.New(16)
	p := &Proxy{st: st, scope: newScope()}
	p.scope.SetRules(nil, []ScopeRule{{Enabled: true, Host: "noise.example", Subtree: true}})
	p.scope.SetOptions(true, true)
	reqNoise, _ := http.NewRequest("GET", "https://sub.noise.example/a", nil)
	reqKeep, _ := http.NewRequest("GET", "https://target.example/b", nil)
	p.record("https", reqNoise, nil, "", "", 0, time.Now(), "c1", "")
	p.record("https", reqKeep, nil, "", "", 0, time.Now(), "c2", "")
	txs := st.ListHTTPTx("")
	if len(txs) != 1 || txs[0].Host != "target.example" {
		t.Fatalf("drop_excluded failed: got %+v", txs)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestProxyTransportToggle(t *testing.T) {
	p := &Proxy{tr: newUpstreamTransport(false), trH2: newUpstreamTransport(true)}
	if p.HTTP2Enabled() {
		t.Fatal("http2 should default off")
	}
	if p.transport() != p.tr {
		t.Fatal("default transport should be the HTTP/1.1 one")
	}
	p.SetHTTP2Enabled(true)
	if !p.HTTP2Enabled() || p.transport() != p.trH2 {
		t.Fatal("after enabling, transport should be the HTTP/2 one")
	}
}
