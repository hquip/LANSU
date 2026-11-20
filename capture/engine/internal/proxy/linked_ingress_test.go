package proxy

import (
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

func TestTaskTransparentIngressCarriesTrustedIdentity(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "task-bound") }))
	defer origin.Close()
	p, err := New(store.New(100))
	if err != nil {
		t.Fatal(err)
	}
	defer p.tr.CloseIdleConnections()
	ingress, err := p.OpenLinkedTransparent("wechat-task")
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	target, _ := url.Parse(origin.URL)
	conn, err := net.DialTimeout("tcp", ingress.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /native HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target.Host)
	body, err := io.ReadAll(conn)
	conn.Close()
	if err != nil || !strings.Contains(string(body), "task-bound") {
		t.Fatal("transparent request failed", err)
	}
	ingress.Close()
	rows := p.st.ListHTTPTx("")
	if len(rows) != 1 || rows[0].CapturePeer != "wechat-task" || rows[0].CaptureMode != "lansu_linked" {
		t.Fatal("transparent request lost its task identity")
	}
}

func TestLinkedIngressKeepsTrustedChannelThroughTLSAndHTTP2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "https"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("CAPX_DATA_DIR", t.TempDir())
			origin := startH2Server(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
			st := store.New(100)
			p, err := New(st)
			if err != nil {
				t.Fatal(err)
			}
			defer p.tr.CloseIdleConnections()
			defer p.trH2.CloseIdleConnections()
			p.SetHTTP2Enabled(h2)
			ingress, err := p.OpenLinkedIngress("trusted-channel")
			if err != nil {
				t.Fatal(err)
			}
			defer ingress.Close()
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(p.CA().CertPEM())
			proxyURL, _ := url.Parse("http://" + ingress.Address)
			transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{RootCAs: roots}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
			req, _ := http.NewRequest("GET", origin.URL+"/test", nil)
			req.Header.Set("X-Lansu-Capture-Channel", "spoofed")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatal(resp.Status)
			}
			if h2 && resp.ProtoMajor != 2 {
				t.Fatal("HTTP2 fixture did not negotiate HTTP2")
			}
			for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
				rows := st.ListHTTPTx("")
				if len(rows) > 0 {
					if rows[0].CaptureMode != "lansu_linked" || rows[0].CapturePeer != "trusted-channel" {
						t.Fatalf("lost trusted CONNECT provenance: %#v", rows[0])
					}
					break
				}
				time.Sleep(time.Millisecond)
			}
			if len(st.ListHTTPTx("")) != 1 {
				t.Fatal("linked TLS transaction not recorded")
			}
			if err = ingress.Close(); err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp", ingress.Address, time.Second)
			if err == nil {
				conn.Close()
				t.Fatal("linked listener still open")
			}
		})
	}
}
