package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Progress is untrusted server information. Total==nil means no total was
// supplied; zero is a real total, never an implied completion percentage.
type Progress struct {
	Progress float64  `json:"progress"`
	Total    *float64 `json:"total,omitempty"`
	Message  string   `json:"message,omitempty"`
}

type progressRegistry struct {
	roots         []Root
	toolsRevision atomic.Uint64
	mu            sync.Mutex
	active        map[string]*progressSubscription
	redact        func(string) string
	closed        bool
}

type progressSubscription struct {
	mu        sync.Mutex
	ctx       context.Context
	callback  func(Progress)
	queue     chan Progress
	stop      chan struct{}
	complete  chan struct{}
	done      chan struct{}
	close     sync.Once
	finish    sync.Once
	accepting bool
	hasValue  bool
	last      float64
}

func newProgressRegistry(redact func(string) string) *progressRegistry {
	return &progressRegistry{active: map[string]*progressSubscription{}, redact: redact}
}

func (r *progressRegistry) subscribe(ctx context.Context, callback func(Progress)) (string, func(), error) {
	token, finish, err := r.subscribeLifecycle(ctx, callback)
	if err != nil {
		return "", nil, err
	}
	return token, func() { finish(false) }, nil
}

const progressCompletionBudget = 500 * time.Millisecond

func (r *progressRegistry) subscribeLifecycle(ctx context.Context, callback func(Progress)) (string, func(bool), error) {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nil, fmt.Errorf("mcp progress token generation failed")
	}
	token := "mcp_progress_" + hex.EncodeToString(nonce[:])
	sub := &progressSubscription{ctx: ctx, callback: callback, queue: make(chan Progress, 1), stop: make(chan struct{}), complete: make(chan struct{}), done: make(chan struct{}), accepting: true}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return "", nil, fmt.Errorf("mcp progress client is closed")
	}
	r.active["s:"+token] = sub
	r.mu.Unlock()
	go sub.run()
	finish := func(completed bool) {
		sub.finish.Do(func() {
			r.mu.Lock()
			delete(r.active, "s:"+token)
			r.mu.Unlock()
			sub.mu.Lock()
			sub.accepting = false
			sub.mu.Unlock()
			if !completed || ctx.Err() != nil {
				sub.drop()
				return // Cancellation never waits for an arbitrary observer.
			}
			// Only values accepted before the final RPC response can drain. This
			// wait is in the caller, never the JSON-RPC reader, and is bounded.
			close(sub.complete)
			timer := time.NewTimer(progressCompletionBudget)
			defer timer.Stop()
			select {
			case <-sub.done:
			case <-ctx.Done():
				sub.drop()
			case <-timer.C:
				sub.drop()
			}
		})
	}
	return token, finish, nil
}

func (s *progressSubscription) drop() {
	s.mu.Lock()
	s.accepting = false
	s.mu.Unlock()
	s.close.Do(func() { close(s.stop) })
}

func (r *progressRegistry) closeAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	subscriptions := make([]*progressSubscription, 0, len(r.active))
	for _, sub := range r.active {
		subscriptions = append(subscriptions, sub)
	}
	r.active = map[string]*progressSubscription{}
	r.mu.Unlock()
	for _, sub := range subscriptions {
		sub.drop()
	}
	// Close may run inside an observer. Already-started callbacks cannot be
	// forcibly interrupted; queued/new invocations are discarded immediately.
}

func progressTokenKey(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > 4096 {
		return "", false
	}
	if raw[0] == '"' {
		var token string
		if json.Unmarshal(raw, &token) != nil {
			return "", false
		}
		return "s:" + token, true
	}
	start := 0
	if raw[0] == '-' {
		start = 1
	}
	if start == len(raw) {
		return "", false
	}
	for _, digit := range raw[start:] {
		if digit < '0' || digit > '9' {
			return "", false
		}
	}
	return "i:" + string(raw), true
}

func (r *progressRegistry) dispatch(raw json.RawMessage, transportRedact func(string) string) {
	if r == nil || len(raw) > 64<<10 {
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return
	}
	key, valid := progressTokenKey(fields["progressToken"])
	if !valid {
		return
	}
	var update Progress
	if rawValue, ok := fields["progress"]; !ok || bytes.Equal(bytes.TrimSpace(rawValue), []byte("null")) || json.Unmarshal(rawValue, &update.Progress) != nil || math.IsNaN(update.Progress) || math.IsInf(update.Progress, 0) || update.Progress < 0 {
		return
	}
	if total, exists := fields["total"]; exists {
		if bytes.Equal(bytes.TrimSpace(total), []byte("null")) || json.Unmarshal(total, &update.Total) != nil || update.Total == nil || math.IsNaN(*update.Total) || math.IsInf(*update.Total, 0) || *update.Total < update.Progress || *update.Total < 0 {
			return
		}
	}
	if message, exists := fields["message"]; exists {
		if json.Unmarshal(message, &update.Message) != nil {
			return
		}
		if len(update.Message) > 64<<10 {
			return
		}
		// Remove known secrets before truncation, even if a secret crosses the
		// displayed boundary. Messages are never treated as instructions.
		if transportRedact != nil {
			update.Message = transportRedact(update.Message)
		}
		if r.redact != nil {
			update.Message = r.redact(update.Message)
		}
		// Do not take a prefix here. A desktop-only task secret could cross
		// that boundary; its owner must redact the complete message first.
		update.Message = strings.ToValidUTF8(update.Message, "")
	}
	r.mu.Lock()
	sub := r.active[key]
	r.mu.Unlock()
	if sub == nil || sub.ctx.Err() != nil {
		return
	}
	select {
	case <-sub.stop:
		return
	default:
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if !sub.accepting || sub.hasValue && update.Progress <= sub.last {
		return
	}
	sub.hasValue, sub.last = true, update.Progress
	// Bounded latest-value queue: a slow UI cannot stall the JSON-RPC reader.
	select {
	case sub.queue <- update:
	default:
		select {
		case <-sub.queue:
		default:
		}
		select {
		case sub.queue <- update:
		default:
		}
	}
}

func (s *progressSubscription) run() {
	defer close(s.done)
	var lastSent time.Time
	for {
		var update Progress
		// A completed call drains its last accepted value even if completion
		// and the final notification were parsed from the same read buffer.
		select {
		case <-s.stop:
			return
		case <-s.ctx.Done():
			return
		default:
		}
		select {
		case <-s.stop:
			return
		case <-s.ctx.Done():
			return
		case update = <-s.queue:
		case <-s.complete:
			select {
			case update = <-s.queue:
			default:
				return
			}
		}
		if remaining := 250*time.Millisecond - time.Since(lastSent); !lastSent.IsZero() && remaining > 0 {
			timer := time.NewTimer(remaining)
		wait:
			for {
				select {
				case <-s.stop:
					timer.Stop()
					return
				case <-s.ctx.Done():
					timer.Stop()
					return
				case next := <-s.queue:
					update = next
				case <-timer.C:
					break wait
				}
			}
		}
		select {
		case <-s.stop:
			return
		case <-s.ctx.Done():
			return
		default:
		}
		lastSent = time.Now()
		func() { defer func() { _ = recover() }(); s.callback(update) }()
	}
}

// routePeerMessage keeps peer requests separate from responses even when an
// id collides. Unsupported requests get a fixed MethodNotFound response with
// their original string/integer id; no sampling/elicitation capability exists.
func routePeerMessage(raw []byte, registry *progressRegistry, redact func(string) string) (bool, json.RawMessage) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false, nil
	}
	methodRaw, exists := fields["method"]
	if !exists {
		return false, nil
	}
	var method, version string
	if json.Unmarshal(methodRaw, &method) != nil || json.Unmarshal(fields["jsonrpc"], &version) != nil || version != "2.0" || method == "" {
		return true, nil
	}
	id, hasID := fields["id"]
	if !hasID {
		if method == "notifications/tools/list_changed" && registry != nil {
			registry.toolsRevision.Add(1)
		}
		if method == "notifications/progress" {
			registry.dispatch(fields["params"], redact)
		}
		return true, nil
	}
	if _, valid := progressTokenKey(id); !valid {
		return true, nil
	}
	if method == "roots/list" && registry != nil && len(registry.roots) > 0 {
		encoded, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"roots": registry.roots}})
		return true, encoded
	}
	if method == "ping" {
		encoded, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
		return true, encoded
	}
	reply := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   jsonrpcError    `json:"error"`
	}{JSONRPC: "2.0", ID: id, Error: jsonrpcError{Code: -32601, Message: "Method not found"}}
	encoded, _ := json.Marshal(reply)
	return true, encoded
}

// Peer request replies run away from the response reader and are bounded.
// A flooding server is disconnected rather than leaving unlimited responders.
type peerReplyLimiter struct {
	once  sync.Once
	slots chan struct{}
}

func (l *peerReplyLimiter) send(parent context.Context, reply json.RawMessage, send func(context.Context, json.RawMessage) error, disconnect func()) {
	if parent == nil {
		parent = context.Background()
	}
	l.once.Do(func() { l.slots = make(chan struct{}, 16) })
	select {
	case l.slots <- struct{}{}:
	default:
		go disconnect()
		return
	}
	go func() {
		defer func() { <-l.slots }()
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		if ctx.Err() == nil {
			_ = send(ctx, reply)
		}
	}()
}
