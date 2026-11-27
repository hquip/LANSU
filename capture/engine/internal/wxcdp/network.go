package wxcdp

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// NetEvent is one captured network event from the mini-program's CDP Network
// domain, normalised into the fields an operator cares about.
type NetEvent struct {
	Seq       int64           `json:"seq"`
	Kind      string          `json:"kind"` // request | response | finished | failed | body
	Method    string          `json:"method,omitempty"`
	URL       string          `json:"url,omitempty"`
	Status    int             `json:"status,omitempty"`
	MIME      string          `json:"mime,omitempty"`
	RequestID string          `json:"request_id,omitempty"`
	Type      string          `json:"type,omitempty"`
	Headers   map[string]any  `json:"headers,omitempty"`
	PostData  string          `json:"post_data,omitempty"`
	Body      string          `json:"body,omitempty"`
	BodySize  int             `json:"body_size,omitempty"` // original byte length before truncation
	Error     string          `json:"error,omitempty"`
	At        time.Time       `json:"at"`
	Raw       json.RawMessage `json:"raw,omitempty"`
}

// NetTx is a completed plaintext HTTP transaction observed on the CDP Network
// domain, suitable for forwarding into Capx's central HTTP history store.
type NetTx struct {
	Method      string
	URL         string
	Status      int
	MIME        string
	ReqHeaders  map[string]any
	RespHeaders map[string]any
	ReqBody     string
	RespBody    string
	At          time.Time
}

// NetworkTap subscribes to the CDP stream of a Bridge, enables the Network and
// Fetch domains, and records every request/response event. It is the transport
// that makes traffic visible without touching the encryption layer: the
// mini-program's own renderer reports the plaintext it is about to send.
type NetworkTap struct {
	bridge  *Bridge
	mu      sync.Mutex
	events  []NetEvent
	maxKeep int
	seq     int64
	started bool
	domains map[string]any
	stop    func()
	watchCh chan struct{}
	ch      <-chan string
	logf    func(string)
	onTx    func(NetTx)
	// counts per URL for quick triage
	counts map[string]int
	// requests seen, keyed by CDP request id, so a response can be joined to
	// its method and URL without a second lookup table.
	requests map[string]netRequest
	bodies   map[string]bool // request ids whose body was already fetched
}

type netRequest struct {
	Method      string
	URL         string
	Type        string
	Status      int
	MIME        string
	ReqHeaders  map[string]any
	RespHeaders map[string]any
	PostData    string
	Emitted     bool
}

// NewNetworkTap returns a tap attached to b, keeping at most maxKeep events
// (newest win). maxKeep <= 0 defaults to 2000.
func NewNetworkTap(b *Bridge, maxKeep int) *NetworkTap {
	if maxKeep <= 0 {
		maxKeep = 2000
	}
	return &NetworkTap{
		bridge:   b,
		maxKeep:  maxKeep,
		counts:   map[string]int{},
		requests: map[string]netRequest{},
		bodies:   map[string]bool{},
		logf:     func(string) {},
	}
}

// SetLogger installs a status sink.
func (t *NetworkTap) SetLogger(logf func(string)) {
	if logf != nil {
		t.logf = logf
	}
}

// SetOnTx registers a callback invoked with each captured plaintext HTTP
// transaction so it can be recorded in Capx's main HTTP history table.
func (t *NetworkTap) SetOnTx(fn func(NetTx)) {
	t.mu.Lock()
	t.onTx = fn
	t.mu.Unlock()
}

// Start subscribes the tap to the CDP bridge stream and enables the Network,
// Page and Runtime domains immediately when a mini-program is attached, or
// arms an auto-reconnect watcher that enables them as soon as a mini-program
// attaches or reloads.
func (t *NetworkTap) Start() (map[string]any, error) {
	if t.bridge == nil {
		return nil, fmt.Errorf("CDP bridge required")
	}
	t.mu.Lock()
	if t.started {
		report := t.statusLocked()
		if len(t.domains) > 0 {
			cp := make(map[string]any, len(t.domains))
			for k, v := range t.domains {
				cp[k] = v
			}
			report["domains"] = cp
		}
		t.mu.Unlock()
		return report, nil
	}
	ch, unsub := t.bridge.Subscribe(1024)
	watchCh := make(chan struct{})
	t.ch, t.stop, t.watchCh, t.started = ch, unsub, watchCh, true
	t.mu.Unlock()

	go t.loop(ch)

	var lastSeq uint64
	var enabled map[string]any
	if t.bridge.Connected() {
		lastSeq = t.bridge.SessionSeq()
		enabled = t.enableDomains()
	} else {
		enabled = map[string]any{"status": "waiting_for_miniapp"}
		t.mu.Lock()
		t.domains = enabled
		t.mu.Unlock()
		t.logf("[net] 常驻明文抓包已就绪，等待小程序连接后自动启用 Network 域")
	}
	go t.autoEnableLoop(watchCh, lastSeq)

	report := t.Status()
	report["domains"] = enabled
	report["auto_follow"] = true
	if !t.bridge.Connected() {
		report["waiting_for_miniapp"] = true
	}
	return report, nil
}

func (t *NetworkTap) enableDomains() map[string]any {
	enabled := map[string]any{}
	for _, req := range []struct {
		key    string
		method string
		params any
	}{
		{"network", "Network.enable", map[string]any{"maxTotalBufferSize": 100 << 20, "maxResourceBufferSize": 20 << 20}},
		{"page", "Page.enable", nil},
		{"runtime", "Runtime.enable", nil},
	} {
		if _, err := t.bridge.Call(req.method, req.params, 5*time.Second); err != nil {
			enabled[req.key] = err.Error()
			continue
		}
		enabled[req.key] = "ok"
	}
	t.mu.Lock()
	t.domains = enabled
	t.mu.Unlock()
	t.logf(fmt.Sprintf("[net] 抓包已自动启用 domains=%v", enabled))
	return enabled
}

func (t *NetworkTap) autoEnableLoop(done <-chan struct{}, lastSeq uint64) {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if t.bridge == nil || !t.bridge.Connected() {
				continue
			}
			seq := t.bridge.SessionSeq()
			if seq != 0 && seq != lastSeq {
				lastSeq = seq
				t.enableDomains()
			}
		}
	}
}

// Stop unsubscribes and drops the recorded stream.
func (t *NetworkTap) Stop() error {
	t.mu.Lock()
	stop, watchCh, wasStarted := t.stop, t.watchCh, t.started
	t.started, t.stop, t.watchCh, t.ch = false, nil, nil, nil
	t.mu.Unlock()
	if !wasStarted {
		return nil
	}
	if watchCh != nil {
		close(watchCh)
	}
	if stop != nil {
		stop()
	}
	t.logf("[net] 抓包已停止")
	return nil
}

// Running reports whether the tap is subscribed.
func (t *NetworkTap) Running() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.started
}

// Events returns a copy of the recorded events, newest last. When kind is not
// empty only matching events are returned; when withBodies is false body
// payloads are stripped (they are the expensive part).
func (t *NetworkTap) Events(kind string, limit int, withBodies bool) []NetEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	start := 0
	if limit > 0 && len(t.events) > limit {
		start = len(t.events) - limit
	}
	out := make([]NetEvent, 0, len(t.events)-start)
	for _, e := range t.events[start:] {
		if kind != "" && e.Kind != kind {
			continue
		}
		if !withBodies {
			e.Body, e.PostData, e.Raw = "", "", nil
		}
		out = append(out, e)
	}
	return out
}

// Clear drops recorded events but keeps the subscription.
func (t *NetworkTap) Clear() int {
	t.mu.Lock()
	n := len(t.events)
	t.events = nil
	t.counts = map[string]int{}
	t.requests = map[string]netRequest{}
	t.bodies = map[string]bool{}
	t.mu.Unlock()
	return n
}

// Status summarises the tap.
func (t *NetworkTap) Status() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	report := t.statusLocked()
	top := make(map[string]int, len(t.counts))
	for url, n := range t.counts {
		top[url] = n
	}
	report["urls"] = top
	return report
}

func (t *NetworkTap) statusLocked() map[string]any {
	return map[string]any{
		"running":     t.started,
		"events":      len(t.events),
		"cap":         t.maxKeep,
		"unique_urls": len(t.counts),
		"connected":   t.bridge != nil && t.bridge.Connected(),
	}
}

func (t *NetworkTap) loop(ch <-chan string) {
	for msg := range ch {
		t.ingest(msg)
	}
}

// ingest decodes one CDP message and records network-relevant events.
func (t *NetworkTap) ingest(msg string) {
	var head struct {
		Method string `json:"method"`
		Params struct {
			RequestID string `json:"requestId"`
			Request   struct {
				URL      string         `json:"url"`
				Method   string         `json:"method"`
				Headers  map[string]any `json:"headers"`
				PostData string         `json:"postData"`
			} `json:"request"`
			Type      string         `json:"type"`
			Response  struct {
				URL     string         `json:"url"`
				Status  int            `json:"status"`
				MIME    string         `json:"mimeType"`
				Headers map[string]any `json:"headers"`
			} `json:"response"`
			ErrorText string `json:"errorText"`
			Body      string `json:"body"`
		} `json:"params"`
	}
	if json.Unmarshal([]byte(msg), &head) != nil {
		return
	}
	if head.Method == "" {
		return
	}
	p := head.Params
	now := time.Now()

	switch head.Method {
	case "Network.requestWillBeSent":
		ev := NetEvent{
			Kind: "request", Method: p.Request.Method, URL: p.Request.URL,
			RequestID: p.RequestID, Type: p.Type, Headers: p.Request.Headers,
			PostData: p.Request.PostData, At: now,
		}
		if len(ev.PostData) > 8<<10 {
			ev.BodySize = len(ev.PostData)
			ev.PostData = ev.PostData[:8<<10]
		}
		t.mu.Lock()
		t.requests[p.RequestID] = netRequest{
			Method: p.Request.Method, URL: p.Request.URL, Type: p.Type,
			ReqHeaders: p.Request.Headers, PostData: ev.PostData,
		}
		if p.Request.URL != "" {
			t.counts[p.Request.URL]++
		}
		t.mu.Unlock()
		t.record(ev)

	case "Network.responseReceived":
		ev := NetEvent{
			Kind: "response", RequestID: p.RequestID, URL: p.Response.URL,
			Status: p.Response.Status, MIME: p.Response.MIME, Type: p.Type,
			Headers: p.Response.Headers, At: now,
		}
		t.mu.Lock()
		r := t.requests[p.RequestID]
		if r.Method != "" {
			ev.Method = r.Method
		}
		if ev.URL == "" {
			ev.URL = r.URL
		}
		if ev.Type == "" {
			ev.Type = r.Type
		}
		r.URL = ev.URL
		r.Status = p.Response.Status
		r.MIME = p.Response.MIME
		r.RespHeaders = p.Response.Headers
		t.requests[p.RequestID] = r
		t.mu.Unlock()
		t.record(ev)
		// Response bodies are the payload that matters; fetch them out of band
		// so the event stream itself never blocks.
		go t.fetchBody(p.RequestID)

	case "Network.loadingFinished":
		t.mu.Lock()
		r, ok := t.requests[p.RequestID]
		onTx := t.onTx
		shouldEmit := ok && !r.Emitted && r.URL != ""
		if shouldEmit {
			r.Emitted = true
			t.requests[p.RequestID] = r
		}
		if ok {
			delete(t.requests, p.RequestID)
		}
		t.mu.Unlock()
		if shouldEmit && onTx != nil {
			onTx(NetTx{
				Method: r.Method, URL: r.URL, Status: r.Status, MIME: r.MIME,
				ReqHeaders: r.ReqHeaders, RespHeaders: r.RespHeaders,
				ReqBody: r.PostData, At: now,
			})
		}
		ev := NetEvent{Kind: "finished", RequestID: p.RequestID, At: now}
		if ok {
			ev.Method, ev.URL, ev.Type = r.Method, r.URL, r.Type
		}
		t.record(ev)

	case "Network.loadingFailed":
		t.mu.Lock()
		r, ok := t.requests[p.RequestID]
		if ok {
			delete(t.requests, p.RequestID)
		}
		t.mu.Unlock()
		ev := NetEvent{Kind: "failed", RequestID: p.RequestID, Error: p.ErrorText, At: now}
		if ok {
			ev.Method, ev.URL, ev.Type = r.Method, r.URL, r.Type
		}
		t.record(ev)
	}
}

// fetchBody pulls a response body once per request id and records it as a body
// event. Binary and oversized bodies are summarised rather than stored.
func (t *NetworkTap) fetchBody(requestID string) {
	if requestID == "" || t.bridge == nil {
		return
	}
	t.mu.Lock()
	if t.bodies[requestID] {
		t.mu.Unlock()
		return
	}
	t.bodies[requestID] = true
	t.mu.Unlock()

	raw, err := t.bridge.Call("Network.getResponseBody", map[string]any{"requestId": requestID}, 6*time.Second)
	if err != nil {
		return
	}
	var res struct {
		Body          string `json:"body"`
		Base64Encoded bool   `json:"base64Encoded"`
		Result        struct {
			Body          string `json:"body"`
			Base64Encoded bool   `json:"base64Encoded"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return
	}
	body := res.Body
	if body == "" {
		body = res.Result.Body
	}
	if body == "" {
		return
	}
	ev := NetEvent{Kind: "body", RequestID: requestID, At: time.Now()}
	t.mu.Lock()
	r, ok := t.requests[requestID]
	onTx := t.onTx
	shouldEmit := ok && !r.Emitted && r.URL != ""
	if shouldEmit {
		r.Emitted = true
		t.requests[requestID] = r
	}
	t.mu.Unlock()
	if ok {
		ev.Method, ev.URL, ev.Type = r.Method, r.URL, r.Type
	}
	if len(body) > 64<<10 {
		ev.BodySize = len(body)
		ev.Body = body[:64<<10]
	} else {
		ev.Body = body
	}
	t.record(ev)
	if shouldEmit && onTx != nil {
		onTx(NetTx{
			Method: r.Method, URL: r.URL, Status: r.Status, MIME: r.MIME,
			ReqHeaders: r.ReqHeaders, RespHeaders: r.RespHeaders,
			ReqBody: r.PostData, RespBody: ev.Body, At: ev.At,
		})
	}
}

// record appends an event, trimming the oldest beyond the cap.
func (t *NetworkTap) record(ev NetEvent) {
	t.mu.Lock()
	t.seq++
	ev.Seq = t.seq
	t.events = append(t.events, ev)
	if over := len(t.events) - t.maxKeep; over > 0 {
		t.events = append(t.events[:0], t.events[over:]...)
	}
	t.mu.Unlock()
}
