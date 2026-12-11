package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/store"
)

func TestBuildReadWSFrameRoundTrip(t *testing.T) {
	payloads := [][]byte{
		[]byte("hi"),
		bytes.Repeat([]byte("a"), 125),   // 1-byte length
		bytes.Repeat([]byte("b"), 126),   // 16-bit extended length
		bytes.Repeat([]byte("c"), 70000), // 64-bit extended length
	}
	for _, masked := range []bool{false, true} {
		for _, p := range payloads {
			frame := buildWSFrame(0x1, p, masked)
			br := bufio.NewReader(bytes.NewReader(frame))
			_, opcode, got, err := readWSFrame(br)
			if err != nil {
				t.Fatalf("masked=%v len=%d: %v", masked, len(p), err)
			}
			if opcode != 0x1 {
				t.Fatalf("opcode = %#x", opcode)
			}
			if !bytes.Equal(got, p) {
				t.Fatalf("masked=%v len=%d: payload mismatch", masked, len(p))
			}
		}
	}
}

func TestInterceptWSFrameDisabled(t *testing.T) {
	p := newTestProxy() // WS interception off
	wc := &wsConn{scheme: "https", host: "x", path: "/"}
	out, drop, changed := p.interceptWSFrame(wc, model.WSSend, 0x1, []byte("hello"))
	if drop || changed || string(out) != "hello" {
		t.Fatalf("disabled WS interception must pass through: drop=%v changed=%v out=%q", drop, changed, out)
	}
}

func TestInterceptWSFrameEdit(t *testing.T) {
	p := newTestProxy()
	p.SetInterceptWSEnabled(true)
	wc := &wsConn{id: "ws-1", url: "wss://x/s", scheme: "https", host: "x", path: "/s"}

	type res struct {
		out     []byte
		drop    bool
		changed bool
	}
	ch := make(chan res, 1)
	go func() {
		out, drop, changed := p.interceptWSFrame(wc, model.WSSend, 0x1, []byte(`{"act":"ping"}`))
		ch <- res{out, drop, changed}
	}()

	held := waitForHeld(t, p)
	if held.Kind != "ws" || held.Dir != "send" || held.Opcode != "text" || held.ConnID != "ws-1" {
		t.Fatalf("unexpected held WS frame: %+v", held)
	}
	p.icept.Decide(held.ID, `{"act":"pwn"}`, false)

	r := <-ch
	if r.drop || !r.changed || string(r.out) != `{"act":"pwn"}` {
		t.Fatalf("edit result = %+v", r)
	}
}

func TestInterceptWSFrameDrop(t *testing.T) {
	p := newTestProxy()
	p.SetInterceptWSEnabled(true)
	wc := &wsConn{id: "ws-1", scheme: "https", host: "x", path: "/"}

	ch := make(chan bool, 1)
	go func() {
		_, drop, _ := p.interceptWSFrame(wc, model.WSRecv, 0x1, []byte("x"))
		ch <- drop
	}()
	held := waitForHeld(t, p)
	p.icept.Decide(held.ID, "", true)
	if !<-ch {
		t.Fatal("expected drop")
	}
}

func TestReplayWSInjectsMaskedFrame(t *testing.T) {
	p := newTestProxy()
	p.st = store.New(16)

	c1, c2 := net.Pipe() // c1 = "up" side capx writes to; c2 = upstream peer
	wc := &wsConn{url: "wss://x/s", scheme: "https", host: "x", path: "/s", up: c1}
	p.ws.register(wc)

	// Read what capx injects toward the server.
	type frameRes struct {
		payload []byte
		err     error
	}
	got := make(chan frameRes, 1)
	go func() {
		br := bufio.NewReader(c2)
		_, _, payload, err := readWSFrame(br)
		got <- frameRes{payload, err}
	}()

	if _, err := p.ReplayWS(wc.id, "send", "text", "replayed!"); err != nil {
		t.Fatalf("ReplayWS: %v", err)
	}
	fr := <-got
	if fr.err != nil {
		t.Fatalf("read injected frame: %v", fr.err)
	}
	if string(fr.payload) != "replayed!" {
		t.Fatalf("injected payload = %q", fr.payload)
	}
	// The frame should have been recorded in history.
	if msgs := p.st.ListWS(); len(msgs) != 1 || msgs[0].Data != "replayed!" {
		t.Fatalf("history = %+v", msgs)
	}
}

func TestReplayWSUnknownConn(t *testing.T) {
	p := newTestProxy()
	p.st = store.New(16)
	if _, err := p.ReplayWS("nope", "send", "text", "x"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not-found error, got %v", err)
	}
}

func TestWSMatchReplaceTextFrame(t *testing.T) {
	p := newTestProxy()
	wc := &wsConn{url: "wss://x/s", scheme: "https", host: "x", path: "/s"}
	if _, err := p.wsRules.Add(&WSMatchRule{Enabled: true, URL: "x/s", Dir: "send", Opcode: "text", Match: `"role":"user"`, Replace: `"role":"admin"`}); err != nil {
		t.Fatal(err)
	}
	out, drop, changed := p.wsRules.apply(wc, model.WSSend, 0x1, []byte(`{"role":"user"}`))
	if drop || !changed || string(out) != `{"role":"admin"}` {
		t.Fatalf("apply = out=%q drop=%v changed=%v", out, drop, changed)
	}
	if got := p.wsRules.List()[0].Hits; got != 1 {
		t.Fatalf("hits = %d", got)
	}
}

func TestWSMatchDropBinaryFrame(t *testing.T) {
	p := newTestProxy()
	wc := &wsConn{url: "wss://x/s", scheme: "https", host: "x", path: "/s"}
	if _, err := p.wsRules.Add(&WSMatchRule{Enabled: true, Opcode: "binary", Match: "AQID", Action: "drop"}); err != nil {
		t.Fatal(err)
	}
	_, drop, changed := p.wsRules.apply(wc, model.WSRecv, 0x2, []byte{1, 2, 3})
	if !drop || changed {
		t.Fatalf("expected drop without changed, got drop=%v changed=%v", drop, changed)
	}
}

func TestWSPumpDoesNotHoldUpstreamLockAcrossHandshake(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	handshakeStarted := make(chan struct{})
	releaseHandshake := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		close(handshakeStarted)
		<-releaseHandshake
		hash := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(hash[:]))
	}))
	defer origin.Close()

	p, err := New(store.New(32))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	_, proxyAddr := p.Status()

	originURL, _ := url.Parse(origin.URL)
	rawConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = fmt.Fprintf(rawConn, "GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", originURL.Host, originURL.Host)

	select {
	case <-handshakeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("origin never received upgrade request")
	}
	// While upstream readHeaderBlock is blocked, upstreamMu must NOT be held!
	if !p.upstreamMu.TryLock() {
		close(releaseHandshake)
		t.Fatal("upstreamMu was held across blocking WS handshake")
	}
	p.upstreamMu.Unlock()
	close(releaseHandshake)

	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	statusLine, _, err := readHeaderBlock(bufio.NewReader(rawConn))
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 after releasing handshake, got status=%q err=%v", statusLine, err)
	}
}

func TestWSTunnelPreservesBufferedEarlyFrames(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	origin, _ := routedWSOrigin(t, false)
	p, err := New(store.New(32))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	_, proxyAddr := p.Status()
	originURL, _ := url.Parse(origin.URL)

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Pipeline the HTTP upgrade request AND a masked WS text frame in one write.
	req := fmt.Sprintf("GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", originURL.Host, originURL.Host)
	earlyFrame := buildWSFrame(0x1, []byte("early-pipelined-frame"), true)
	if _, err := conn.Write(append([]byte(req), earlyFrame...)); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	statusLine, _, err := readHeaderBlock(br)
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101, got %q err=%v", statusLine, err)
	}
	_, opcode, payload, err := readWSFrame(br)
	if err != nil || opcode != 0x1 || string(payload) != "early-pipelined-frame" {
		t.Fatalf("buffered early frame lost: opcode=%#x payload=%q err=%v", opcode, payload, err)
	}
}

func TestWSCloseFrameGracePeriodRelaysPeerCloseReply(t *testing.T) {
	p := newTestProxy()
	p.st = store.New(16)

	clientPeer, proxyClient := net.Pipe()
	proxyUp, serverPeer := net.Pipe()
	defer clientPeer.Close()
	defer serverPeer.Close()

	wc := &wsConn{
		url:     "ws://example.test/ws",
		scheme:  "http",
		host:    "example.test",
		path:    "/ws",
		client:  proxyClient,
		clientR: bufio.NewReader(proxyClient),
		up:      proxyUp,
		upR:     bufio.NewReader(proxyUp),
	}

	relayDone := make(chan struct{})
	go func() {
		p.runWSRelay(wc)
		_ = proxyClient.Close()
		_ = proxyUp.Close()
		close(relayDone)
	}()

	closePayload := make([]byte, 2)
	binary.BigEndian.PutUint16(closePayload, 1000)

	// Server waits for client's Close frame, pauses briefly, then sends Close reply.
	serverErr := make(chan error, 1)
	go func() {
		_, op, pl, err := readWSFrame(bufio.NewReader(serverPeer))
		if err != nil {
			serverErr <- err
			return
		}
		if op != 0x8 || !bytes.Equal(pl, closePayload) {
			serverErr <- fmt.Errorf("unexpected server frame: op=%#x pl=%x", op, pl)
			return
		}
		time.Sleep(60 * time.Millisecond)
		_, err = serverPeer.Write(buildWSFrame(0x8, closePayload, false))
		serverErr <- err
	}()

	// Client sends Close and waits for server's Close reply.
	if _, err := clientPeer.Write(buildWSFrame(0x8, closePayload, true)); err != nil {
		t.Fatal(err)
	}
	_ = clientPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, op, pl, err := readWSFrame(bufio.NewReader(clientPeer))
	if err != nil || op != 0x8 || !bytes.Equal(pl, closePayload) {
		t.Fatalf("client did not receive peer Close reply (would be 1006): op=%#x pl=%x err=%v", op, pl, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("runWSRelay did not finish after close handshake")
	}
}
