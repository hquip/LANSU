package proxy

import (
	"context"
	"fmt"
	"lansu/captureengine/internal/model"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// LinkedIngress is an explicit task capture channel. Identity comes from this
// listener's server context, never from a request header or a guessed peer.
type LinkedIngress struct {
	Channel     string
	owner       *Proxy
	Address     string
	server      *http.Server
	listener    net.Listener
	mu          sync.Mutex
	guard       atomic.Pointer[func(*http.Request) bool]
	handlers    sync.WaitGroup
	connections map[net.Conn]struct{}
	closed      bool
	done        chan struct{}
}
type linkedConn struct {
	net.Conn
	owner *LinkedIngress
	once  sync.Once
}

func (c *linkedConn) Close() error {
	var err error
	c.once.Do(func() { err = c.Conn.Close(); c.owner.mu.Lock(); delete(c.owner.connections, c); c.owner.mu.Unlock() })
	return err
}

type linkedListener struct {
	net.Listener
	owner *LinkedIngress
}

func (l linkedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	wrapped := &linkedConn{Conn: conn, owner: l.owner}
	l.owner.mu.Lock()
	if l.owner.closed {
		l.owner.mu.Unlock()
		conn.Close()
		return nil, net.ErrClosed
	}
	l.owner.connections[wrapped] = struct{}{}
	l.owner.mu.Unlock()
	return wrapped, nil
}
func (p *Proxy) OpenLinkedIngress(channel string) (*LinkedIngress, error) {
	if channel == "" || len(channel) > 128 {
		return nil, fmt.Errorf("invalid capture channel")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ingress := &LinkedIngress{Channel: channel, owner: p, Address: listener.Addr().String(), listener: listener, connections: map[net.Conn]struct{}{}, done: make(chan struct{})}
	ingress.server = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ingress.beginHandler() {
			http.Error(w, "capture channel stopped", 503)
			return
		}
		defer ingress.handlers.Done()
		if guard := ingress.guard.Load(); guard != nil && !(*guard)(r) {
			http.Error(w, "outside this capture channel scope", http.StatusForbidden)
			return
		}
		p.serve(w, r)
	}), ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return model.WithCaptureTransport(ctx, model.CaptureTransportInfo{Mode: "lansu_linked", PeerID: channel, ClientAddr: c.RemoteAddr().String()})
	}}
	p.linkedMu.Lock()
	if p.linked == nil {
		p.linked = map[string]*LinkedIngress{}
	}
	p.linked[ingress.Address] = ingress
	p.linkedMu.Unlock()
	go func() { defer close(ingress.done); _ = ingress.server.Serve(linkedListener{listener, ingress}) }()
	return ingress, nil
}
func (i *LinkedIngress) Close() error {
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		<-i.done
		return nil
	}
	i.closed = true
	i.owner.linkedMu.Lock()
	delete(i.owner.linked, i.Address)
	i.owner.linkedMu.Unlock()
	connections := make([]net.Conn, 0, len(i.connections))
	for conn := range i.connections {
		connections = append(connections, conn)
	}
	i.mu.Unlock()
	if i.server != nil {
		_ = i.server.Close()
	}
	_ = i.listener.Close()
	for _, conn := range connections {
		_ = conn.Close()
	}
	<-i.done
	i.handlers.Wait()
	return nil
}

// OwnsLinkedPort only accepts live loopback listeners created by this proxy.
func (p *Proxy) OwnsLinkedPort(port int) bool {
	p.linkedMu.Lock()
	defer p.linkedMu.Unlock()
	for address := range p.linked {
		_, raw, err := net.SplitHostPort(address)
		if err == nil && raw == strconv.Itoa(port) {
			return true
		}
	}
	return false
}

// CloseLinkedIngresses also closes hijacked CONNECT connections on shutdown.
func (p *Proxy) CloseLinkedIngresses() {
	p.linkedMu.Lock()
	all := make([]*LinkedIngress, 0, len(p.linked))
	for _, ingress := range p.linked {
		all = append(all, ingress)
	}
	p.linkedMu.Unlock()
	for _, ingress := range all {
		_ = ingress.Close()
	}
}

func (p *Proxy) ServeLinkedConn(ctx context.Context, c net.Conn, destination, channel string) {
	ctx = model.WithCaptureTransport(ctx, model.CaptureTransportInfo{Mode: "lansu_linked", PeerID: channel, ClientAddr: c.RemoteAddr().String()})
	(&transparentServer{p: p}).handleContext(ctx, c, destination)
}
func (p *Proxy) OpenLinkedTransparent(channel string) (*LinkedIngress, error) {
	if channel == "" || len(channel) > 128 {
		return nil, fmt.Errorf("invalid capture channel")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ingress := &LinkedIngress{Channel: channel, owner: p, Address: listener.Addr().String(), listener: listener, connections: map[net.Conn]struct{}{}, done: make(chan struct{})}
	p.linkedMu.Lock()
	if p.linked == nil {
		p.linked = map[string]*LinkedIngress{}
	}
	p.linked[ingress.Address] = ingress
	p.linkedMu.Unlock()
	go func() {
		defer close(ingress.done)
		wrapped := linkedListener{listener, ingress}
		for {
			conn, err := wrapped.Accept()
			if err != nil {
				return
			}
			if !ingress.beginHandler() {
				conn.Close()
				continue
			}
			go func() { defer ingress.handlers.Done(); p.ServeLinkedConn(context.Background(), conn, "", channel) }()
		}
	}()
	return ingress, nil
}

func (i *LinkedIngress) beginHandler() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return false
	}
	i.handlers.Add(1)
	return true
}

func (p *Proxy) LinkedPort(channel string) (int, bool) {
	p.linkedMu.Lock()
	defer p.linkedMu.Unlock()
	for _, ingress := range p.linked {
		if ingress.Channel == channel {
			_, raw, _ := net.SplitHostPort(ingress.Address)
			port, err := strconv.Atoi(raw)
			return port, err == nil
		}
	}
	return 0, false
}

// SetRequestGuard is a server-owned policy hook for explicit HTTP/CONNECT.
// Rejected requests never enter the capture pipeline or persistence layer.
func (i *LinkedIngress) SetRequestGuard(guard func(*http.Request) bool) {
	if guard == nil {
		i.guard.Store(nil)
	} else {
		i.guard.Store(&guard)
	}
}
