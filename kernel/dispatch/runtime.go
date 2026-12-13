// Package dispatch shares execution and model admission across an agent tree.
// Parents yield execution capacity while waiting for descendants, preventing
// nested fan-out from deadlocking a full pool.
package dispatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"time"
	"xbai/llm"
	"xbai/operation"
	"xbai/permission"
)

type Limits struct {
	// Continuous bounds outstanding nodes instead of lifetime admissions. Use it
	// for a server task that starts and resumes sessions for its entire lifetime.
	Continuous        bool
	Agents            int
	Models            int
	PerEndpoint       int
	RequestsPerMinute int
	MaxNodes          int
}
type Stats struct {
	ActiveAgents int `json:"active_agents"`
	PeakAgents   int `json:"peak_agents"`
	ActiveModels int `json:"active_models"`
	PeakModels   int `json:"peak_models"`
	Nodes        int `json:"nodes"`
}
type Runtime struct {
	OnCancel       func(string)
	Limits         Limits
	Registry       *Registry
	agents, models chan struct{}
	mu             sync.Mutex
	stats          Stats
	outstanding    int
	endpoints      map[string]*endpoint
	async          sync.WaitGroup
	root           string
}
type endpoint struct {
	slots chan struct{}
	mu    sync.Mutex
	next  time.Time
}
type runtimeKey struct{}
type leaseKey struct{}
type Lease struct {
	runtime   *Runtime
	ID        string
	Parent    string
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	held      bool
	suspended int
	ended     bool
	watchStop chan struct{}
	cleanup   sync.Once
}

func New(l Limits, root string) *Runtime {
	if l.Agents <= 0 {
		l.Agents = 3
	}
	if l.Models <= 0 {
		l.Models = 3
	}
	if l.PerEndpoint <= 0 {
		l.PerEndpoint = 2
	}
	if l.MaxNodes <= 0 {
		l.MaxNodes = 64
	}
	l.Agents = min(l.Agents, 64)
	l.Models = min(l.Models, 64)
	l.PerEndpoint = min(l.PerEndpoint, 32)
	l.MaxNodes = min(l.MaxNodes, 4096)
	return &Runtime{Limits: l, Registry: &Registry{Root: root, records: map[string]Record{}, cancels: map[string]context.CancelFunc{}}, agents: make(chan struct{}, l.Agents), models: make(chan struct{}, l.Models), endpoints: map[string]*endpoint{}}
}
func WithRuntime(ctx context.Context, r *Runtime) context.Context {
	if FromContext(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, runtimeKey{}, r)
}
func FromContext(ctx context.Context) *Runtime { r, _ := ctx.Value(runtimeKey{}).(*Runtime); return r }
func Current(ctx context.Context) *Lease       { l, _ := ctx.Value(leaseKey{}).(*Lease); return l }
func Snapshot(ctx context.Context) Stats {
	r := FromContext(ctx)
	if r == nil {
		return Stats{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}
func (r *Runtime) Enter(ctx context.Context, id, parent, name, role, workspace string) (context.Context, *Lease, error) {
	r.mu.Lock()
	nodes := r.stats.Nodes
	if r.Limits.Continuous {
		nodes = r.outstanding
	}
	if nodes >= r.Limits.MaxNodes {
		r.mu.Unlock()
		return ctx, nil, fmt.Errorf("agent tree node limit exhausted")
	}
	r.stats.Nodes++
	r.outstanding++
	if r.root == "" {
		r.root = id
	}
	root := r.root
	r.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	l := &Lease{runtime: r, ID: id, Parent: parent, ctx: ctx, cancel: cancel, watchStop: make(chan struct{})}
	ctx = context.WithValue(WithRuntime(ctx, r), leaseKey{}, l)
	l.ctx = ctx
	if e := r.Registry.register(Record{ID: id, ParentID: parent, RootID: root, Name: name, Role: role, Workspace: workspace, State: "queued", Phase: "waiting_slot", Created: time.Now().UTC()}, l.cancelActive); e != nil {
		r.mu.Lock()
		r.outstanding--
		r.mu.Unlock()
		cancel()
		return ctx, nil, e
	}
	if r.Registry.cancelRequested(id) {
		cancel()
	}
	go l.watch()
	if e := l.acquire(ctx); e != nil {
		l.End(e)
		return ctx, nil, e
	}
	r.Registry.Update(id, func(v *Record) { v.State = "running"; v.Phase = "starting" })
	return ctx, l, nil
}
func (l *Lease) acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case l.runtime.agents <- struct{}{}:
	}
	l.mu.Lock()
	if l.ended {
		l.mu.Unlock()
		<-l.runtime.agents
		return context.Canceled
	}
	l.held = true
	l.mu.Unlock()
	l.runtime.mu.Lock()
	l.runtime.stats.ActiveAgents++
	l.runtime.stats.PeakAgents = max(l.runtime.stats.PeakAgents, l.runtime.stats.ActiveAgents)
	l.runtime.mu.Unlock()
	return nil
}
func (l *Lease) release() {
	l.mu.Lock()
	if !l.held {
		l.mu.Unlock()
		return
	}
	l.held = false
	l.mu.Unlock()
	l.runtime.mu.Lock()
	l.runtime.stats.ActiveAgents--
	l.runtime.mu.Unlock()
	<-l.runtime.agents
}
func (l *Lease) watch() {
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-l.watchStop:
			return
		case <-l.ctx.Done():
			l.mu.Lock()
			ended := l.ended
			l.mu.Unlock()
			if !ended {
				l.cleanup.Do(func() {
					if l.runtime.OnCancel != nil {
						l.runtime.OnCancel(l.ID)
					}
				})
			}
			return
		case <-ticker.C:
			if l.runtime.Registry.cancelRequested(l.ID) {
				l.cleanup.Do(func() {
					if l.runtime.OnCancel != nil {
						l.runtime.OnCancel(l.ID)
					}
				})
				l.cancel()
				return
			}
		}
	}
}
func (l *Lease) End(err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		l.cleanup.Do(func() {
			if l.runtime.OnCancel != nil {
				l.runtime.OnCancel(l.ID)
			}
		})
	}
	l.mu.Lock()
	if l.ended {
		l.mu.Unlock()
		return
	}
	l.ended = true
	close(l.watchStop)
	l.mu.Unlock()
	l.release()
	l.runtime.mu.Lock()
	l.runtime.outstanding--
	l.runtime.mu.Unlock()
	l.cancel()
	l.runtime.Registry.Update(l.ID, func(v *Record) {
		v.Finished = time.Now().UTC()
		if err == nil {
			v.State = "finished_unverified"
			if v.Verified {
				v.State = "completed"
			}
			v.Phase = v.State
		} else if errors.Is(err, context.Canceled) {
			v.State = "cancelled"
			v.Phase = "cancelled"
			v.Error = "cancelled"
		} else {
			v.State = "failed"
			v.Phase = "failed"
			v.Error = permission.RedactText(err.Error())
			if errors.Is(err, operation.ErrUncertain) {
				v.State = "needs_review"
			}
		}
	})
	l.runtime.Registry.removeCancel(l.ID)
}
func Suspend(ctx context.Context, wait func() error) error {
	l := Current(ctx)
	if l == nil {
		return wait()
	}
	l.mu.Lock()
	l.suspended++
	first := l.suspended == 1
	l.mu.Unlock()
	if first {
		l.release()
		Phase(ctx, "waiting_children", "")
	}
	err := wait()
	l.mu.Lock()
	l.suspended--
	last := l.suspended == 0 && !l.ended
	l.mu.Unlock()
	if last {
		if e := l.acquire(ctx); e != nil {
			return e
		}
		Phase(ctx, "running", "")
	}
	return err
}
func Phase(ctx context.Context, phase, tool string) {
	if l := Current(ctx); l != nil {
		l.runtime.Registry.Update(l.ID, func(v *Record) {
			v.Phase = phase
			if tool != "" {
				v.LastTool = tool
			}
		})
	}
}
func NoteModel(ctx context.Context) {
	if l := Current(ctx); l != nil {
		l.runtime.Registry.Update(l.ID, func(v *Record) { v.ModelCalls++ })
	}
}
func Usage(ctx context.Context, u llm.TokenUsage) {
	if l := Current(ctx); l != nil {
		l.runtime.Registry.Update(l.ID, func(v *Record) { v.Usage = v.Usage.Add(u) })
	}
}
func SideEffect(ctx context.Context) {
	if l := Current(ctx); l != nil {
		l.runtime.Registry.Update(l.ID, func(v *Record) { v.SideEffects++ })
	}
}
func Model(ctx context.Context) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return ctx, nil, context.Cause(ctx)
	}
	r := FromContext(ctx)
	if r == nil {
		return ctx, func() {}, nil
	}
	Phase(ctx, "waiting_model", "")
	select {
	case <-ctx.Done():
		return ctx, nil, context.Cause(ctx)
	case r.models <- struct{}{}:
	}
	r.mu.Lock()
	r.stats.ActiveModels++
	r.stats.PeakModels = max(r.stats.PeakModels, r.stats.ActiveModels)
	r.mu.Unlock()
	Phase(ctx, "model", "")
	var once sync.Once
	release := func() { once.Do(func() { r.mu.Lock(); r.stats.ActiveModels--; r.mu.Unlock(); <-r.models }) }
	ctx = llm.WithHTTPGate(ctx, r.httpGate)
	ctx = llm.WithCostObserver(ctx, func(cost float64, estimated bool) {
		if l := Current(ctx); l != nil {
			r.Registry.Update(l.ID, func(v *Record) {
				if v.CostUSD == nil {
					v.CostUSD = new(float64)
				}
				*v.CostUSD += cost
				v.CostEstimated = v.CostEstimated || estimated
			})
		}
	})
	return ctx, release, nil
}
func (r *Runtime) httpGate(ctx context.Context, req *http.Request) (func(), error) {
	h := sha256.New()
	h.Write([]byte(req.URL.Scheme + "://" + req.URL.Host))
	for _, name := range []string{"Authorization", "x-api-key", "x-goog-api-key", "api-key"} {
		h.Write([]byte(req.Header.Get(name)))
	}
	key := hex.EncodeToString(h.Sum(nil))
	r.mu.Lock()
	p := r.endpoints[key]
	if p == nil {
		if len(r.endpoints) >= 128 {
			// Evict an idle endpoint entry instead of permanently failing
			// future model requests in long-lived runtimes.
			for k, ep := range r.endpoints {
				if len(ep.slots) == 0 {
					delete(r.endpoints, k)
					break
				}
			}
			if len(r.endpoints) >= 128 {
				r.mu.Unlock()
				return nil, fmt.Errorf("model endpoint limit exceeded")
			}
		}
		p = &endpoint{slots: make(chan struct{}, r.Limits.PerEndpoint)}
		r.endpoints[key] = p
	}
	r.mu.Unlock()
	if r.Limits.RequestsPerMinute > 0 {
		for {
			p.mu.Lock()
			delay := time.Until(p.next)
			if delay <= 0 {
				p.next = time.Now().Add(time.Minute / time.Duration(r.Limits.RequestsPerMinute))
				p.mu.Unlock()
				break
			}
			p.mu.Unlock()
			Phase(ctx, "waiting_provider", "")
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, context.Cause(ctx)
			case <-timer.C:
			}
		}
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case p.slots <- struct{}{}:
	}
	release := func() { <-p.slots }
	Phase(ctx, "model", "")

	return release, nil
}
func (r *Runtime) Async(fn func())   { r.async.Add(1); go func() { defer r.async.Done(); fn() }() }
func (r *Runtime) Drain()            { r.async.Wait() }
func (l *Lease) Cancel()             { l.cancelActive() }
func (r *Runtime) StatePath() string { return filepath.Clean(r.Registry.Root) }

func Preserve(original, ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, runtimeKey{}, FromContext(original))
	return context.WithValue(ctx, leaseKey{}, Current(original))
}
func ActiveChildren(ctx context.Context) int {
	l := Current(ctx)
	if l == nil {
		return 0
	}
	rows := l.runtime.Registry.Memory()
	n := 0
	for _, v := range rows {
		if (v.State == "queued" || v.State == "running") && l.runtime.Registry.Descendant(v.ID, l.ID) {
			n++
		}
	}
	return n
}
func (r *Runtime) CancelDescendants(id string) {
	rows := r.Registry.Memory()
	for _, v := range rows {
		if r.Registry.Descendant(v.ID, id) {
			_ = r.Registry.Cancel(v.ID)
		}
	}
}

func (r *Runtime) RootID() string { r.mu.Lock(); defer r.mu.Unlock(); return r.root }
func (r *Runtime) SetRoot(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.root == "" {
		r.root = id
	}
}

func ModifiedFile(ctx context.Context, path string) {
	if path == "" {
		return
	}
	if l := Current(ctx); l != nil {
		path = llm.ClampText(permission.RedactText(path), 512)
		l.runtime.Registry.Update(l.ID, func(v *Record) {
			for _, old := range v.ModifiedFiles {
				if old == path {
					return
				}
			}
			if len(v.ModifiedFiles) < 128 {
				v.ModifiedFiles = append(v.ModifiedFiles, path)
			}
		})
	}
}

func (l *Lease) cancelActive() {
	l.cleanup.Do(func() {
		if l.runtime.OnCancel != nil {
			l.runtime.OnCancel(l.ID)
		}
	})
	l.cancel()
}
