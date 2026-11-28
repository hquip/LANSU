package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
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
