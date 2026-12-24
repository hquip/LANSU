package sandbox

// The only host socket reachable through this channel is the trusted recording
// proxy selected by the application. Commands never select a host-side dial
// destination. Forwarding over the existing worker pipes also works across WSL
// and Docker without exposing a listener on a host network interface.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	proxyChunkSize      = 24 << 10
	maxProxyConnections = 256
	maxProxyTotalCalls  = 16384
	hostStreamSendQueue = 64
)

type NetworkConfig struct {
	Scheme string `json:"scheme"`
	CA     []byte `json:"ca,omitempty"`
}

type proxyRoute struct {
	url *url.URL
}

type proxyFrame struct {
	Type      string `json:"type"`
	ID        uint64 `json:"id,omitempty"`
	Data      []byte `json:"data,omitempty"`
	Error     string `json:"error,omitempty"`
	Output    string `json:"output,omitempty"`
	ToolError bool   `json:"tool_error,omitempty"`
}

func networkFromEnvironment(env []string) (*NetworkConfig, *proxyRoute, error) {
	values := map[string]string{}
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = value
		}
	}
	address := values["HTTP_PROXY"]
	if address == "" {
		address = values["http_proxy"]
	}
	if address == "" {
		address = values["HTTPS_PROXY"]
	}
	if address == "" {
		address = values["https_proxy"]
	}
	if address == "" {
		address = values["ALL_PROXY"]
	}
	if address == "" {
		address = values["all_proxy"]
	}
	if address == "" {
		return nil, nil, nil
	}
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, nil, errors.New("invalid trusted sandbox proxy")
	}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return nil, nil, errors.New("unsupported trusted sandbox proxy")
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if value := values[key]; value != "" && value != address {
			return nil, nil, errors.New("sandbox proxy routes must agree")
		}
	}
	cfg := &NetworkConfig{Scheme: u.Scheme}
	if cfg.Scheme == "https" {
		// TLS to the proxy itself is terminated by the host transport.
		cfg.Scheme = "http"
	} else if cfg.Scheme == "socks5" {
		// Inside a --network none container there is no local DNS resolver;
		// force socks5h so hostnames resolve remotely through the proxy.
		cfg.Scheme = "socks5h"
	}
	path := values["CURL_CA_BUNDLE"]
	if path == "" {
		path = values["SSL_CERT_FILE"]
	}
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, nil, errors.New("recording proxy certificate is unavailable")
		}
		defer file.Close()
		cfg.CA, err = io.ReadAll(io.LimitReader(file, (256<<10)+1))
		if err != nil || len(cfg.CA) > 256<<10 || bytes.Contains(cfg.CA, []byte("PRIVATE KEY")) || !x509.NewCertPool().AppendCertsFromPEM(cfg.CA) {
			return nil, nil, errors.New("invalid recording proxy certificate")
		}
	}
	return cfg, &proxyRoute{url: u}, nil
}

type frameWriter struct {
	mu       sync.Mutex
	w        io.Writer
	finished bool
}

func (w *frameWriter) send(frame proxyFrame) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return io.ErrClosedPipe
	}
	return json.NewEncoder(w.w).Encode(frame)
}

func (w *frameWriter) finish(frame proxyFrame) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return io.ErrClosedPipe
	}
	w.finished = true
	return json.NewEncoder(w.w).Encode(frame)
}

type hostProxyStream struct {
	conn   net.Conn
	sendCh chan []byte
	closed bool
}

type hostProxyWire struct {
	ctx        context.Context
	cancel     context.CancelFunc
	route      *proxyRoute
	input      *frameWriter
	onProgress func(string)
	mu         sync.Mutex
	conns      map[uint64]*hostProxyStream
	seen       map[uint64]bool
	buf        []byte
	result     []byte
	ready      bool
	err        error
	wg         sync.WaitGroup
}

func (h *hostProxyWire) setProgress(fn func(string)) {
	h.onProgress = fn
}

func newHostProxyWire(ctx context.Context, route *proxyRoute, input io.Writer) *hostProxyWire {
	ctx, cancel := context.WithCancel(ctx)
	return &hostProxyWire{ctx: ctx, cancel: cancel, route: route, input: &frameWriter{w: input}, conns: map[uint64]*hostProxyStream{}, seen: map[uint64]bool{}}
}

// Write consumes trusted worker protocol output, never raw command stdout.
func (h *hostProxyWire) Write(data []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	h.buf = append(h.buf, data...)
	for {
		index := bytes.IndexByte(h.buf, '\n')
		if index < 0 {
			break
		}
		if index > 8<<20 {
			h.err = errors.New("sandbox proxy frame exceeds limit")
			return 0, h.err
		}
		var frame proxyFrame
		if err := json.Unmarshal(h.buf[:index], &frame); err != nil {
			h.err = errors.New("invalid sandbox proxy frame")
			return 0, h.err
		}
		h.buf = h.buf[index+1:]
		if err := h.handle(frame); err != nil {
			h.err = err
			return 0, err
		}
	}
	if len(h.buf) > 8<<20 {
		h.err = errors.New("sandbox proxy frame exceeds limit")
		return 0, h.err
	}
	return len(data), nil
}

func (h *hostProxyWire) handle(frame proxyFrame) error {
	if frame.Type == "ready" && !h.ready {
		h.ready = true
		return nil
	}
	if !h.ready || h.result != nil {
		return errors.New("invalid sandbox proxy protocol order")
	}
	switch frame.Type {
	case "open":
		if frame.ID == 0 {
			return errors.New("invalid sandbox proxy stream")
		}
		h.mu.Lock()
		if h.seen[frame.ID] || len(h.conns) >= maxProxyConnections || len(h.seen) >= maxProxyTotalCalls {
			h.mu.Unlock()
			// Reject only this stream gracefully rather than aborting the whole command.
			_ = h.input.send(proxyFrame{Type: "opened", ID: frame.ID, Error: "sandbox proxy stream limit exceeded"})
			return nil
		}
		h.seen[frame.ID] = true
		h.conns[frame.ID] = &hostProxyStream{sendCh: make(chan []byte, hostStreamSendQueue)}
		h.mu.Unlock()
		h.wg.Add(1)
		go h.open(frame.ID)
	case "data":
		if len(frame.Data) > proxyChunkSize {
			return errors.New("sandbox proxy chunk exceeds limit")
		}
		h.mu.Lock()
		st := h.conns[frame.ID]
		var sendCh chan []byte
		if st != nil && !st.closed {
			sendCh = st.sendCh
		}
		h.mu.Unlock()
		if sendCh == nil {
			if h.seen[frame.ID] {
				return nil
			}
			return errors.New("sandbox proxy stream is unavailable")
		}
		chunk := append([]byte(nil), frame.Data...)
		select {
		case sendCh <- chunk:
		case <-h.ctx.Done():
			return nil
		default:
			// Backpressure overflow on one stream: close just that stream instead of
			// head-of-line blocking all other streams or the final result frame.
			h.closeStream(frame.ID)
			_ = h.input.send(proxyFrame{Type: "close", ID: frame.ID})
		}
	case "close":
		h.closeStream(frame.ID)
	case "progress":
		if h.onProgress != nil && frame.Output != "" {
			h.onProgress(frame.Output)
		}
	case "result":
		h.result, _ = json.Marshal(Response{Output: frame.Output, Error: frame.Error, ToolError: frame.ToolError})
	default:
		return errors.New("unknown sandbox proxy frame")
	}
	return nil
}

func (h *hostProxyWire) open(id uint64) {
	defer h.wg.Done()
	u := h.route.url
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
	}
	// This address comes only from the host application's trusted BashEnv.
	address := net.JoinHostPort(u.Hostname(), port)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(h.ctx, "tcp", address)
	if err == nil && u.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		err = tlsConn.HandshakeContext(h.ctx)
		if err != nil {
			conn.Close()
		} else {
			conn = tlsConn
		}
	}
	if err != nil {
		h.closeStream(id)
		_ = h.input.send(proxyFrame{Type: "opened", ID: id, Error: "recording proxy connection failed"})
		return
	}
	h.mu.Lock()
	st, exists := h.conns[id]
	if h.ctx.Err() == nil && exists && st != nil && !st.closed {
		st.conn = conn
	} else {
		exists = false
	}
	h.mu.Unlock()
	if !exists || h.ctx.Err() != nil {
		conn.Close()
		return
	}
	defer h.closeStream(id)
	// Per-stream async writer goroutine drains outbound chunks so handle() never
	// head-of-line blocks on a slow socket write.
	h.wg.Add(1)
	go func(streamID uint64, c net.Conn, ch <-chan []byte) {
		defer h.wg.Done()
		for {
			select {
			case <-h.ctx.Done():
				return
			case payload, ok := <-ch:
				if !ok {
					return
				}
				_ = c.SetWriteDeadline(time.Now().Add(20 * time.Second))
				if _, werr := c.Write(payload); werr != nil {
					h.closeStream(streamID)
					_ = h.input.send(proxyFrame{Type: "close", ID: streamID})
					return
				}
			}
		}
	}(id, conn, st.sendCh)
	if h.input.send(proxyFrame{Type: "opened", ID: id}) != nil {
		return
	}
	buffer := make([]byte, proxyChunkSize)
	for {
		n, err := conn.Read(buffer)
		if n > 0 && h.input.send(proxyFrame{Type: "data", ID: id, Data: buffer[:n]}) != nil {
			return
		}
		if err != nil {
			_ = h.input.send(proxyFrame{Type: "close", ID: id})
			return
		}
	}
}

func (h *hostProxyWire) closeStream(id uint64) {
	h.mu.Lock()
	st := h.conns[id]
	delete(h.conns, id)
	var conn net.Conn
	if st != nil && !st.closed {
		st.closed = true
		conn = st.conn
		close(st.sendCh)
	}
	h.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

func (h *hostProxyWire) close() {
	h.cancel()
	h.mu.Lock()
	var toClose []net.Conn
	for id, st := range h.conns {
		if st != nil && !st.closed {
			st.closed = true
			if st.conn != nil {
				toClose = append(toClose, st.conn)
			}
			close(st.sendCh)
		}
		delete(h.conns, id)
	}
	h.mu.Unlock()
	for _, conn := range toClose {
		conn.Close()
	}
	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (h *hostProxyWire) response() ([]byte, error) {
	if h.err != nil {
		return nil, h.err
	}
	if !h.ready || h.result == nil || len(bytes.TrimSpace(h.buf)) != 0 {
		return nil, fmt.Errorf("sandbox proxy transport did not return a complete result")
	}
	return h.result, nil
}
