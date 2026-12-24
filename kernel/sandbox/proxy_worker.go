package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type workerProxyStream struct {
	conn  net.Conn
	ready chan error
}

// WorkerProxy is constructed only by the trusted sandbox worker. It exposes a
// loopback relay in the child's own network namespace; the parent permits it to
// reach exactly one recording/egress proxy, never arbitrary host sockets.
type WorkerProxy struct {
	ctx      context.Context
	cancel   context.CancelFunc
	out      *frameWriter
	listener net.Listener
	mu       sync.Mutex
	streams  map[uint64]*workerProxyStream
	next     uint64
	certPath string
	env      []string
}

func NewWorkerProxy(ctx context.Context, cancel context.CancelFunc, cfg *NetworkConfig, input *bufio.Reader, output io.Writer) (*WorkerProxy, error) {
	if cfg == nil {
		return nil, errors.New("missing worker proxy configuration")
	}
	if cfg.Scheme != "http" && cfg.Scheme != "socks5" && cfg.Scheme != "socks5h" {
		return nil, errors.New("unsupported worker proxy scheme")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &WorkerProxy{ctx: ctx, cancel: cancel, out: &frameWriter{w: output}, listener: ln, streams: map[uint64]*workerProxyStream{}}
	address := cfg.Scheme + "://" + ln.Addr().String()
	p.env = []string{"HTTP_PROXY=" + address, "HTTPS_PROXY=" + address, "http_proxy=" + address, "https_proxy=" + address, "NO_PROXY=127.0.0.1,localhost,::1", "no_proxy=127.0.0.1,localhost,::1", "NODE_USE_ENV_PROXY=1"}
	if cfg.Scheme == "socks5" || cfg.Scheme == "socks5h" {
		// Only set ALL_PROXY for SOCKS relays; setting ALL_PROXY=http://... hijacks
		// non-HTTP protocols (redis/mysql/ssh/ftp) when a controlled bridge is enabled.
		p.env = append(p.env, "ALL_PROXY="+address, "all_proxy="+address)
	}
	if len(cfg.CA) > 0 {
		if len(cfg.CA) > 256<<10 {
			p.Close()
			return nil, errors.New("worker proxy certificate exceeds limit")
		}
		file, err := os.CreateTemp("", "lansu-recording-ca-*.pem")
		if err != nil {
			p.Close()
			return nil, err
		}
		p.certPath = file.Name()
		_, err = file.Write(cfg.CA)
		file.Close()
		if err != nil {
			p.Close()
			return nil, err
		}
		for _, key := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"} {
			p.env = append(p.env, key+"="+p.certPath)
		}
	}
	if err = p.out.send(proxyFrame{Type: "ready"}); err != nil {
		p.Close()
		return nil, err
	}
	go p.read(input)
	go p.accept()
	return p, nil
}

func (p *WorkerProxy) Environment() []string { return append([]string(nil), p.env...) }

func (p *WorkerProxy) Progress(msg string) error {
	if msg == "" {
		return nil
	}
	return p.out.send(proxyFrame{Type: "progress", Output: msg})
}

func (p *WorkerProxy) Result(result Response) error {
	return p.out.finish(proxyFrame{Type: "result", Output: result.Output, Error: result.Error, ToolError: result.ToolError})
}

func (p *WorkerProxy) accept() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		if len(p.streams) >= maxProxyConnections || p.next >= maxProxyTotalCalls || p.ctx.Err() != nil {
			p.mu.Unlock()
			conn.Close()
			continue
		}
		p.next++
		id := p.next
		stream := &workerProxyStream{conn: conn, ready: make(chan error, 1)}
		p.streams[id] = stream
		p.mu.Unlock()
		go p.forward(id, stream)
	}
}

func (p *WorkerProxy) forward(id uint64, stream *workerProxyStream) {
	defer p.drop(id)
	if p.out.send(proxyFrame{Type: "open", ID: id}) != nil {
		return
	}
	select {
	case <-p.ctx.Done():
		return
	case err := <-stream.ready:
		if err != nil {
			return
		}
	}
	buffer := make([]byte, proxyChunkSize)
	for {
		n, err := stream.conn.Read(buffer)
		if n > 0 && p.out.send(proxyFrame{Type: "data", ID: id, Data: buffer[:n]}) != nil {
			return
		}
		if err != nil {
			_ = p.out.send(proxyFrame{Type: "close", ID: id})
			return
		}
	}
}

func (p *WorkerProxy) read(input *bufio.Reader) {
	defer p.cancel()
	defer p.Close()
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	for scanner.Scan() {
		var frame proxyFrame
		if json.Unmarshal(scanner.Bytes(), &frame) != nil || len(frame.Data) > proxyChunkSize {
			return
		}
		p.mu.Lock()
		stream := p.streams[frame.ID]
		p.mu.Unlock()
		if stream == nil {
			continue // late close/data for a stream already closed by the command
		}
		switch frame.Type {
		case "opened":
			var err error
			if frame.Error != "" {
				err = errors.New("recording proxy connection failed")
			}
			select {
			case stream.ready <- err:
			default:
				return
			}
		case "data":
			_ = stream.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, err := stream.conn.Write(frame.Data); err != nil {
				// Notify host before dropping local slot so host releases its stream slot immediately.
				_ = p.out.send(proxyFrame{Type: "close", ID: frame.ID})
				p.drop(frame.ID)
			}
		case "close":
			p.drop(frame.ID)
		default:
			return
		}
	}
}

func (p *WorkerProxy) drop(id uint64) {
	p.mu.Lock()
	stream := p.streams[id]
	delete(p.streams, id)
	p.mu.Unlock()
	if stream != nil {
		stream.conn.Close()
	}
}

func (p *WorkerProxy) Close() {
	if p.listener != nil {
		p.listener.Close()
	}
	p.mu.Lock()
	for id, stream := range p.streams {
		stream.conn.Close()
		delete(p.streams, id)
	}
	p.mu.Unlock()
	if p.certPath != "" {
		_ = os.Remove(p.certPath)
	}
}

func ApplyWorkerEnvironment(env []string) error {
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			return errors.New("invalid worker environment")
		}
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	return nil
}
