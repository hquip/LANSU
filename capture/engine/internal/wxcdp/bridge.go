package wxcdp

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

type cdpCommand struct {
	ID     int    `json:"id"`
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

const (
	// DebugPort is where the patched WeChat WMPF runtime connects its remote
	// debug WebSocket back to (a fixed WMPF convention).
	DebugPort    = 9421
	cdpPortStart = 62000
	cdpPortEnd   = 65535
)

// Bridge bridges the WeChat WMPF debug WebSocket (protobuf-framed, on :9421)
// to a plain Chrome DevTools Protocol WebSocket (on a free 62000-65535 port)
// that Chrome's bundled DevTools frontend can attach to.
type Bridge struct {
	mu       sync.Mutex
	writeMu  sync.Mutex
	running  bool
	debugSrv *http.Server
	cdpSrv   *http.Server
	cdpPort  int
	seq      uint32
	opid     uint64
	miniapp    *websocket.Conn
	miniappSeq uint64
	devtools   map[*websocket.Conn]bool
	pending  map[int]chan string // server-issued CDP eval id -> response sink
	evalID   int
	// subs receives every CDP message coming back from the mini-program, so
	// in-process consumers (the network tap) see the same stream the DevTools
	// frontend does.
	subs  map[int]chan string
	subID int
	logf  func(string)
}

// New returns a Bridge. logf (optional) receives human-readable status lines.
func New(logf func(string)) *Bridge {
	if logf == nil {
		logf = func(string) {}
	}
	return &Bridge{
		devtools: map[*websocket.Conn]bool{},
		pending:  map[int]chan string{},
		subs:     map[int]chan string{},
		evalID:   800000,
		logf:     logf,
	}
}

// Subscribe registers an in-process consumer for mini-program CDP messages.
// Messages are delivered without blocking: a consumer that falls behind drops
// its oldest queued message instead of stalling the bridge. The returned func
// unregisters the subscriber and closes the channel.
func (b *Bridge) Subscribe(buffer int) (<-chan string, func()) {
	if buffer <= 0 {
		buffer = 256
	}
	b.mu.Lock()
	b.subID++
	id := b.subID
	ch := make(chan string, buffer)
	b.subs[id] = ch
	b.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			if cur, ok := b.subs[id]; ok {
				delete(b.subs, id)
				close(cur)
			}
			b.mu.Unlock()
		})
	}
}

// Connected reports whether a mini-program is currently attached.
func (b *Bridge) Connected() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.miniapp != nil
}

// SessionSeq returns a monotonically increasing counter bumped every time a
// mini-program attaches to the debug WebSocket, letting observers re-arm CDP
// domains automatically across mini-program reloads/reconnects.
func (b *Bridge) SessionSeq() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.miniappSeq
}

// Eval runs a JS expression in the connected mini-program via CDP
// Runtime.evaluate and returns the raw CDP response JSON. This powers cloud
// function calls, route inspection, and mini-program jumps.
func (b *Bridge) Eval(expression string, timeout time.Duration) (string, error) {
	response, err := b.Call("Runtime.evaluate", map[string]any{
		"expression":    expression,
		"returnByValue": true,
		"awaitPromise":  true,
		"userGesture":   true,
	}, timeout)
	return string(response), err
}

// Call sends any Chrome DevTools Protocol command to the connected mini-app
// runtime and waits for the matching response id. It is the common transport
// used by the deterministic mini-program operator (DOM/Input/Page/Runtime).
func (b *Bridge) Call(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	if method == "" {
		return nil, fmt.Errorf("CDP method required")
	}
	b.mu.Lock()
	mini := b.miniapp
	if mini == nil {
		b.mu.Unlock()
		return nil, fmt.Errorf("小程序未回连(先开始调试并关掉小程序重新打开)")
	}
	b.evalID++
	id := b.evalID
	ch := make(chan string, 1)
	b.pending[id] = ch
	b.seq++
	b.opid++
	seq, op := b.seq, b.opid
	b.mu.Unlock()

	cmd, err := json.Marshal(cdpCommand{ID: id, Method: method, Params: params})
	if err != nil {
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
		return nil, fmt.Errorf("encode CDP command: %w", err)
	}
	if err := b.sendMini(mini, wrapCDP(string(cmd), seq, op)); err != nil {
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
		return nil, err
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	select {
	case res := <-ch:
		return json.RawMessage(res), nil
	case <-time.After(timeout):
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
		return nil, fmt.Errorf("CDP %s 超时(小程序无响应)", method)
	}
}

func (b *Bridge) sendMini(conn *websocket.Conn, payload []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return websocket.Message.Send(conn, payload)
}

// Status returns a snapshot of the bridge state including the DevTools URL.
func (b *Bridge) Status() map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.statusLocked()
}

func (b *Bridge) statusLocked() map[string]any {
	url := ""
	if b.running && b.cdpPort != 0 {
		url = fmt.Sprintf("devtools://devtools/bundled/inspector.html?ws=127.0.0.1:%d", b.cdpPort)
	}
	return map[string]any{
		"running":           b.running,
		"debug_port":        DebugPort,
		"cdp_port":          b.cdpPort,
		"miniapp_connected": b.miniapp != nil,
		"devtools_clients":  len(b.devtools),
		"devtools_url":      url,
		"ws": func() string {
			if b.cdpPort != 0 {
				return fmt.Sprintf("ws://127.0.0.1:%d", b.cdpPort)
			}
			return ""
		}(),
	}
}

// Start binds the debug server (:9421) and a CDP proxy server, then serves both.
func (b *Bridge) Start() (map[string]any, error) {
	b.mu.Lock()
	if b.running {
		st := b.statusLocked()
		b.mu.Unlock()
		return st, nil
	}
	b.mu.Unlock()

	dln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", DebugPort))
	if err != nil {
		return nil, fmt.Errorf("调试端口 %d 占用(已有调试在跑?): %w", DebugPort, err)
	}
	var cln net.Listener
	var cport int
	for p := cdpPortStart; p <= cdpPortEnd; p++ {
		if l, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); e == nil {
			cln, cport = l, p
			break
		}
	}
	if cln == nil {
		dln.Close()
		return nil, fmt.Errorf("无空闲 CDP 端口 (%d-%d)", cdpPortStart, cdpPortEnd)
	}

	debugMux := http.NewServeMux()
	debugMux.Handle("/", websocket.Handler(b.handleMiniapp))
	cdpMux := http.NewServeMux()
	cdpMux.Handle("/", websocket.Handler(b.handleDevtools))

	b.mu.Lock()
	b.running, b.cdpPort = true, cport
	b.debugSrv = &http.Server{Handler: debugMux}
	b.cdpSrv = &http.Server{Handler: cdpMux}
	st := b.statusLocked()
	b.mu.Unlock()

	go b.debugSrv.Serve(dln)
	go b.cdpSrv.Serve(cln)
	b.logf(fmt.Sprintf("[cdp] 调试桥已启动 debug=:%d cdp=:%d，重开小程序回连后用浏览器打开 devtools 链接", DebugPort, cport))
	return st, nil
}

// Stop shuts both servers and drops all connections.
func (b *Bridge) Stop() error {
	b.mu.Lock()
	if !b.running {
		b.mu.Unlock()
		return nil
	}
	b.running = false
	ds, cs := b.debugSrv, b.cdpSrv
	dts := b.devtools
	b.debugSrv, b.cdpSrv, b.miniapp, b.cdpPort = nil, nil, nil, 0
	b.devtools = map[*websocket.Conn]bool{}
	b.mu.Unlock()
	b.mu.Lock()
	b.pending = map[int]chan string{}
	b.mu.Unlock()
	for c := range dts {
		c.Close()
	}
	if ds != nil {
		ds.Close()
	}
	if cs != nil {
		cs.Close()
	}
	b.logf("[cdp] 调试桥已停止")
	return nil
}

// handleMiniapp terminates the WeChat WMPF debug connection (binary protobuf),
// unwraps embedded CDP JSON, and broadcasts it to attached DevTools clients.
func (b *Bridge) handleMiniapp(ws *websocket.Conn) {
	b.mu.Lock()
	b.miniapp = ws
	b.miniappSeq++
	b.mu.Unlock()
	b.logf("[cdp] 小程序已回连")
	defer func() {
		b.mu.Lock()
		if b.miniapp == ws {
			b.miniapp = nil
		}
		b.mu.Unlock()
		b.logf("[cdp] 小程序连接断开")
	}()
	for {
		var data []byte
		if err := websocket.Message.Receive(ws, &data); err != nil {
			return
		}
		_, cdp := unwrapCDP(data)
		if cdp == "" {
			continue
		}
		// Fulfill a server-issued Eval() response (ids >= 800000) without
		// forwarding it to the DevTools frontend.
		if id, ok := cdpResponseID(cdp); ok {
			b.mu.Lock()
			ch := b.pending[id]
			if ch != nil {
				delete(b.pending, id)
			}
			b.mu.Unlock()
			if ch != nil {
				ch <- cdp
				continue
			}
		}
		b.mu.Lock()
		clients := make([]*websocket.Conn, 0, len(b.devtools))
		for c := range b.devtools {
			clients = append(clients, c)
		}
		streams := make([]chan string, 0, len(b.subs))
		for _, s := range b.subs {
			streams = append(streams, s)
		}
		b.mu.Unlock()
		for _, c := range clients {
			_ = websocket.Message.Send(c, cdp)
		}
		deliverToSubs(streams, cdp)
	}
}

// deliverToSubs fans a message out to in-process consumers. A full queue drops
// its oldest entry so a slow consumer can never stall the mini-program reader.
func deliverToSubs(subs []chan string, msg string) {
	for _, ch := range subs {
		select {
		case ch <- msg:
			continue
		default:
		}
		// Queue full: drop the oldest entry, then take the slot.
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- msg:
		default:
		}
	}
}

// handleDevtools terminates a Chrome DevTools connection (text CDP JSON), wraps
// each command into the WMPF protobuf frame, and forwards it to the mini-program.
func (b *Bridge) handleDevtools(ws *websocket.Conn) {
	b.mu.Lock()
	b.devtools[ws] = true
	b.mu.Unlock()
	b.logf("[cdp] DevTools 客户端已连接")
	defer func() {
		b.mu.Lock()
		delete(b.devtools, ws)
		b.mu.Unlock()
	}()
	for {
		var msg string
		if err := websocket.Message.Receive(ws, &msg); err != nil {
			return
		}
		b.mu.Lock()
		mini := b.miniapp
		b.seq++
		b.opid++
		seq, op := b.seq, b.opid
		b.mu.Unlock()
		if mini == nil {
			continue
		}
		_ = b.sendMini(mini, wrapCDP(msg, seq, op))
	}
}

// cdpResponseID returns the "id" of a CDP message when present (responses carry
// an id; events do not).
func cdpResponseID(s string) (int, bool) {
	var m struct {
		ID *int `json:"id"`
	}
	if json.Unmarshal([]byte(s), &m) == nil && m.ID != nil {
		return *m.ID, true
	}
	return 0, false
}
