package proxy

// Transparent (inline) interception. A normal proxy only sees traffic from
// clients that honour system proxy settings. With an OS-level redirect (e.g.
// WinDivert/NFQUEUE or `iptables -j REDIRECT`) pointing :80/:443 at this
// listener, capx intercepts apps that ignore proxy settings entirely: it peeks
// the first bytes to tell TLS from plain HTTP, recovers the destination from
// the TLS SNI (or the HTTP Host header), and feeds the connection into the same
// MITM pipeline used for explicit CONNECT.

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"lansu/captureengine/internal/model"
)

// transparentServer is the inline interception listener.
type transparentServer struct {
	p *Proxy

	mu      sync.Mutex
	ln      net.Listener
	addr    string
	ln6     net.Listener
	addr6   string
	running bool
}

// TransparentStatus reports the inline listener state.
func (p *Proxy) TransparentStatus() (running bool, addr string) {
	p.mu.Lock()
	t := p.transparent
	p.mu.Unlock()
	if t == nil {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.running, t.addr
}

// TransparentStatusV6 reports the companion IPv6 loopback inline listener state.
func (p *Proxy) TransparentStatusV6() (running bool, addr string) {
	p.mu.Lock()
	t := p.transparent
	p.mu.Unlock()
	if t == nil {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.running && t.ln6 != nil, t.addr6
}

// StartTransparent binds the transparent interception listener on addr.
func (p *Proxy) StartTransparent(addr string) error {
	p.mu.Lock()
	if p.transparent == nil {
		p.transparent = &transparentServer{p: p}
	}
	t := p.transparent
	p.mu.Unlock()
	t.mu.Lock()
	if t.running {
		t.mu.Unlock()
		return fmt.Errorf("transparent listener already running on %s", t.addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.mu.Unlock()
		return err
	}
	var ln6 net.Listener
	var addr6 string
	if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		ip := net.ParseIP(host)
		if host == "" || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) && ip.To4() != nil) {
			if l6, err6 := net.Listen("tcp6", "[::1]:0"); err6 == nil {
				ln6, addr6 = l6, l6.Addr().String()
			}
		}
	}
	t.ln, t.addr, t.ln6, t.addr6, t.running = ln, ln.Addr().String(), ln6, addr6, true
	t.mu.Unlock()

	p.st.Publish(model.Event{Source: model.SourceProxy, Kind: "transparent_started",
		Data: map[string]string{"addr": t.addr, "addr6": addr6}})
	go t.serve(ln)
	if ln6 != nil {
		go t.serve(ln6)
	}
	if err := p.StartHTTP3Extra(t.addr); err != nil {
		p.st.Publish(model.Event{Source: model.SourceProxy, Kind: "http3_error",
			Data: map[string]string{"addr": t.addr, "error": err.Error()}})
	}
	return nil
}

// StopTransparent shuts the transparent listener down.
func (p *Proxy) StopTransparent() error {
	p.mu.Lock()
	t := p.transparent
	p.mu.Unlock()
	if t == nil {
		return fmt.Errorf("transparent listener not running")
	}
	t.mu.Lock()
	ln := t.ln
	ln6 := t.ln6
	t.running = false
	t.ln = nil
	t.ln6 = nil
	t.addr6 = ""
	t.mu.Unlock()
	_ = p.StopHTTP3Extra()
	if ln6 != nil {
		_ = ln6.Close()
	}
	if ln == nil {
		return fmt.Errorf("transparent listener not running")
	}
	return ln.Close()
}

func (t *transparentServer) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go t.handle(c)
	}
}

// peekConn wraps a net.Conn with a buffered reader so the first bytes can be
// peeked (to classify TLS vs HTTP) without consuming them.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (t *transparentServer) handle(c net.Conn) {
	t.handleContext(context.Background(), c, "")
}

// ServeVPNConn accepts a stream already authenticated by the WireGuard peer.
// It does not create a listener, install a CA, or modify the host network.
func (p *Proxy) ServeVPNConn(ctx context.Context, c net.Conn, destination string) {
	info := model.CaptureTransport(ctx)
	info.Mode = "mobile-vpn"
	info.ClientAddr = c.RemoteAddr().String()
	ctx = model.WithCaptureTransport(ctx, info)
	(&transparentServer{p: p}).handleContext(ctx, c, destination)
}

func (t *transparentServer) handleContext(ctx context.Context, c net.Conn, destination string) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	pc := &peekConn{Conn: c, r: br}

	// TLS records start with a handshake content type (0x16).
	if first[0] == 0x16 {
		if t.p.scope != nil && t.p.scope.PassthroughExcluded() {
			if sni := peekClientHelloSNI(br); sni != "" && t.p.scope.IsExcluded("https", sni, "/") {
				target := net.JoinHostPort(sni, "443")
				if destination != "" {
					if _, port, err := net.SplitHostPort(destination); err == nil && port != "" {
						target = net.JoinHostPort(sni, port)
					}
				}
				t.passthroughTLS(ctx, pc, sni, target)
				return
			}
		}
		t.handleTLSContext(ctx, pc, destination)
		return
	}
	t.handlePlainContext(ctx, pc, br)
}

// peekClientHelloSNI inspects a buffered TLS ClientHello record without
// consuming bytes, returning the SNI hostname if present.
func peekClientHelloSNI(br *bufio.Reader) string {
	hdr, err := br.Peek(5)
	if err != nil || len(hdr) < 5 || hdr[0] != 0x16 {
		return ""
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen < 42 || recLen > 16384 {
		return ""
	}
	rec, err := br.Peek(5 + recLen)
	if err != nil || len(rec) < 5+recLen {
		return ""
	}
	b := rec[5:]
	// HandshakeType ClientHello = 1
	if b[0] != 0x01 || len(b) < 38 {
		return ""
	}
	off := 4 + 2 + 32 // handshake header(4) + legacy_version(2) + random(32)
	if off >= len(b) {
		return ""
	}
	sidLen := int(b[off])
	off += 1 + sidLen
	if off+2 > len(b) {
		return ""
	}
	csLen := int(b[off])<<8 | int(b[off+1])
	off += 2 + csLen
	if off+1 > len(b) {
		return ""
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off+2 > len(b) {
		return ""
	}
	extTotal := int(b[off])<<8 | int(b[off+1])
	off += 2
	end := off + extTotal
	if end > len(b) {
		end = len(b)
	}
	for off+4 <= end {
		extType := int(b[off])<<8 | int(b[off+1])
		extLen := int(b[off+2])<<8 | int(b[off+3])
		off += 4
		if off+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listLen := int(b[off])<<8 | int(b[off+1])
			p := off + 2
			listEnd := p + listLen
			if listEnd > off+extLen {
				listEnd = off + extLen
			}
			for p+3 <= listEnd {
				nameType := b[p]
				nameLen := int(b[p+1])<<8 | int(b[p+2])
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return string(b[p : p+nameLen])
				}
				p += nameLen
			}
		}
		off += extLen
	}
	return ""
}

// passthroughTLS relays an excluded TLS connection verbatim without MITM decryption.
func (t *transparentServer) passthroughTLS(ctx context.Context, client net.Conn, sni, target string) {
	up, err := t.p.dialRoutedTarget(ctx, "http", target, nil)
	if err != nil {
		t.p.st.Publish(model.Event{Source: model.SourceProxy, Kind: "transparent_passthrough_error",
			Data: map[string]string{"host": sni, "target": target, "error": err.Error()}})
		return
	}
	defer up.Close()
	t.p.st.Publish(model.Event{Source: model.SourceProxy, Kind: "transparent_passthrough",
		Data: map[string]string{"host": sni, "target": target}})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
	<-done
}

// handleTLS terminates TLS with a leaf chosen from the ClientHello SNI, then
// serves the decrypted HTTP through the shared pipeline.
func (t *transparentServer) handleTLS(c net.Conn) {
	t.handleTLSContext(context.Background(), c, "")
}

func (t *transparentServer) handleTLSContext(ctx context.Context, c net.Conn, destination string) {
	var sni string
	cfg := t.p.leafTLSConfig(destination)
	// Wrap GetCertificate to also capture the SNI for the upstream authority.
	base := cfg.GetCertificate
	cfg.GetCertificate = func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if chi.ServerName != "" {
			sni = chi.ServerName
		}
		return base(chi)
	}
	tlsConn := tls.Server(c, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.p.st.Publish(model.Event{Source: model.SourceProxy, Kind: "transparent_tls_error",
			Data: map[string]string{"host": sni, "stage": "client_tls", "error": err.Error()}})
		return
	}
	defer tlsConn.Close()
	host := sni
	if host != "" && destination != "" {
		if _, port, err := net.SplitHostPort(destination); err == nil && port != "443" {
			host = net.JoinHostPort(host, port)
		}
	}
	if host == "" {
		host = destination
	}
	if host == "" && t.p.origDst != nil {
		host = t.p.origDst(c)
	}
	t.p.serveDecryptedHTTPContext(ctx, tlsConn, host, t.p.nextConnID())
}

// handlePlain handles a transparently-redirected plain HTTP connection: it
// reads requests, fills in the absolute target from the Host header, and runs
// them through the same forward path as the explicit proxy.
func (t *transparentServer) handlePlain(c net.Conn, br *bufio.Reader) {
	t.handlePlainContext(context.Background(), c, br)
}

func (t *transparentServer) handlePlainContext(ctx context.Context, c net.Conn, br *bufio.Reader) {
	connID := t.p.nextConnID()
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Host == "" {
			return
		}
		req.URL.Scheme = "http"
		req = req.WithContext(ctx)
		req.URL.Host = req.Host
		if isWebSocketUpgrade(req) {
			t.p.tunnelWebSocketConn(c, br, req, "ws")
			return
		}
		if !t.p.forwardConn(c, req, "http", connID) {
			return
		}
	}
}
