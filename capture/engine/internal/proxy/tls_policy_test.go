package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/captureengine/internal/store"
)

// Trust only the loopback fixture's certificate for the duration of this test.
// No operating-system trust settings or production verification are changed.
func trustFixtureCA(t *testing.T) {
	t.Helper()
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert := fixture.Certificate()
	fixture.Close()
	path := filepath.Join(t.TempDir(), "fixture-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPX_UPSTREAM_CA_FILE", path)
}

func TestUpstreamTLSRejectsUntrustedAndAcceptsExplicitCA(t *testing.T) {
	t.Setenv("CAPX_UPSTREAM_CA_FILE", "")
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer fixture.Close()
	tr := newUpstreamTransport(false)
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	defer tr.CloseIdleConnections()
	if _, err := (&http.Client{Transport: tr}).Get(fixture.URL); err == nil {
		t.Fatal("accepted an untrusted origin")
	}
	trustFixtureCA(t)
	trusted := newUpstreamTransport(false)
	defer trusted.CloseIdleConnections()
	response, err := (&http.Client{Transport: trusted}).Get(fixture.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal(response.StatusCode)
	}
	// Changing the expected name must still reject a trusted certificate.
	config, err := upstreamTLSConfig("wrong.example")
	if err != nil {
		t.Fatal(err)
	}
	if config.InsecureSkipVerify {
		t.Fatal("verification disabled")
	}
	if _, err := fixture.Certificate().Verify(x509.VerifyOptions{Roots: config.RootCAs, DNSName: config.ServerName}); err == nil {
		t.Fatal("accepted a hostname mismatch")
	}
}

func TestInvalidConfiguredCAFailsClosed(t *testing.T) {
	t.Setenv("CAPX_UPSTREAM_CA_FILE", filepath.Join(t.TempDir(), "missing.pem"))
	if _, err := upstreamTLSConfig(""); err == nil {
		t.Fatal("accepted missing configured CA")
	}
}

func TestUpstreamTLSCompatCiphersAndProxyErrorRecording(t *testing.T) {
	t.Setenv("CAPX_UPSTREAM_CA_FILE", "")
	cfg, err := upstreamTLSConfig("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Renegotiation != tls.RenegotiateFreelyAsClient {
		t.Fatalf("expected RenegotiateFreelyAsClient, got %v", cfg.Renegotiation)
	}
	hasLegacyRSA := false
	for _, id := range cfg.CipherSuites {
		if id == tls.TLS_RSA_WITH_AES_128_GCM_SHA256 || id == tls.TLS_RSA_WITH_AES_256_CBC_SHA {
			hasLegacyRSA = true
			break
		}
	}
	if !hasLegacyRSA {
		t.Fatal("expected legacy RSA TLS 1.2 cipher suites for compatibility")
	}

	var buf bytes.Buffer
	writeProxyErrorConn(&buf, http.StatusBadGateway, errors.New("net/http: TLS handshake timeout"))
	wire := buf.String()
	if !strings.Contains(wire, "X-Capx-Proxy-Error: 1") || !strings.Contains(wire, "capx proxy upstream error: net/http: TLS handshake timeout") {
		t.Fatalf("unexpected proxy error wire response: %q", wire)
	}

	st := store.New(16)
	p, err := New(st)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://origin.test/api", nil)
	p.recordUpstreamError("https", "px-99", req, "POST /api HTTP/1.1\r\nHost: origin.test\r\n\r\n", http.StatusBadGateway, errors.New("net/http: TLS handshake timeout"), time.Now(), "198.18.0.10:443")
	txs := st.ListHTTPTx("")
	if len(txs) != 1 {
		t.Fatalf("expected 1 recorded tx, got %d", len(txs))
	}
	if txs[0].Status != 502 || txs[0].RespHdr["X-Capx-Proxy-Error"] != "1" || !strings.Contains(txs[0].RespRaw, "TLS handshake timeout") || txs[0].ServerAddr != "198.18.0.10:443" {
		t.Fatalf("unexpected recorded upstream error tx: %+v", txs[0])
	}
}

func TestClientHelloSinglePacketAndTLS12Fallback(t *testing.T) {
	t.Setenv("CAPX_UPSTREAM_CA_FILE", "")
	// 1) Verify upstreamTLSConfig sends a compact single-packet ClientHello (< 512 bytes, no ~1.2KB PQ X25519MLKEM768).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotLen := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c.Read(buf)
		gotLen <- n
	}()
	cfg, err := upstreamTLSConfig("example.test")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tconn := tls.Client(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	_ = tconn.HandshakeContext(ctx)
	cancel()
	_ = raw.Close()
	n := <-gotLen
	if n <= 0 || n >= 512 {
		t.Fatalf("expected compact single-packet ClientHello (<512B), got %d bytes", n)
	}

	// 2) Verify dialUpstreamTLSWithFallback falls back to TLS 1.2 when a middlebox blackholes TLS 1.3.
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	fixture.StartTLS()
	defer fixture.Close()

	srvCert := fixture.TLS.Certificates[0]
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	attempts := 0
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			attempts++
			if attempts == 1 {
				// Simulate a middlebox silently dropping TLS 1.3 ClientHello until client times out.
				go func(conn net.Conn) {
					time.Sleep(1500 * time.Millisecond)
					_ = conn.Close()
				}(c)
				continue
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{srvCert},
					MaxVersion:   tls.VersionTLS12,
				})
				_ = tc.Handshake()
			}(c)
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	baseCfg := &tls.Config{
		ServerName:       "127.0.0.1",
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: classicalCurves,
	}
	c, err := dialUpstreamTLSWithFallback(context.Background(), "tcp", ln2.Addr().String(), baseCfg, 250*time.Millisecond, 2*time.Second)
	if err != nil {
		t.Fatalf("expected TLS 1.2 fallback to succeed, got: %v", err)
	}
	defer c.Close()
	tc := c.(*tls.Conn)
	if tc.ConnectionState().Version != tls.VersionTLS12 {
		t.Fatalf("expected negotiated TLS 1.2 on fallback, got 0x%x", tc.ConnectionState().Version)
	}
}
