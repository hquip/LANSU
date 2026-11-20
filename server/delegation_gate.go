package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
)

type coordinationLimits struct {
	Global        int `json:"global_limit"`
	PerController int `json:"per_controller_limit"`
}
type delegationWaiter struct {
	owner   int64
	ctx     context.Context
	ready   chan struct{}
	granted bool
}
type delegationGate struct {
	settingsMu sync.Mutex
	mu         sync.Mutex
	limits     coordinationLimits
	active     int
	owners     map[int64]int
	queue      []*delegationWaiter
}

func (g *delegationGate) pump() {
	for i := 0; i < len(g.queue) && g.active < g.limits.Global; {
		w := g.queue[i]
		if w.ctx.Err() != nil {
			g.queue = append(g.queue[:i], g.queue[i+1:]...)
			continue
		}
		if g.owners[w.owner] >= g.limits.PerController {
			i++
			continue
		}
		g.queue = append(g.queue[:i], g.queue[i+1:]...)
		g.active++
		g.owners[w.owner]++
		w.granted = true
		close(w.ready)
	}
}
func (g *delegationGate) release(owner int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	g.owners[owner]--
	if g.owners[owner] == 0 {
		delete(g.owners, owner)
	}
	g.pump()
}
func (g *delegationGate) acquire(ctx context.Context, owner int64) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := &delegationWaiter{owner: owner, ctx: ctx, ready: make(chan struct{})}
	g.mu.Lock()
	g.queue = append(g.queue, w)
	g.pump()
	g.mu.Unlock()
	select {
	case <-w.ready:
		if err := ctx.Err(); err != nil {
			g.release(owner)
			return nil, err
		}
		var once sync.Once
		return func() { once.Do(func() { g.release(owner) }) }, nil
	case <-ctx.Done():
		g.mu.Lock()
		if w.granted {
			g.active--
			g.owners[owner]--
			if g.owners[owner] == 0 {
				delete(g.owners, owner)
			}
		} else {
			for i, item := range g.queue {
				if item == w {
					g.queue = append(g.queue[:i], g.queue[i+1:]...)
					break
				}
			}
		}
		g.pump()
		g.mu.Unlock()
		return nil, ctx.Err()
	}
}
func (c coordinationLimits) valid() bool {
	return c.Global >= 1 && c.Global <= 16 && c.PerController >= 1 && c.PerController <= 8 && c.PerController <= c.Global
}
func (s *Server) coordinationGate() *delegationGate {
	s.delegationOnce.Do(func() {
		cfg := coordinationLimits{Global: 4, PerController: 2}
		if s.m != nil && s.m.pg != nil {
			if raw, ok, err := s.m.pg.GetSetting("agent.coordination.v1"); err == nil && ok {
				var saved coordinationLimits
				if json.Unmarshal([]byte(raw), &saved) == nil && saved.valid() {
					cfg = saved
				}
			}
		}
		s.delegationGate = &delegationGate{limits: cfg, owners: map[int64]int{}}
	})
	return s.delegationGate
}
func (s *Server) acquireDelegationSlot(ctx context.Context, root int64) (func(), error) {
	// Preserve the explicit bounded queue used by isolated fixture tests.
	if s.delegationSlots != nil {
		select {
		case s.delegationSlots <- struct{}{}:
			return func() { <-s.delegationSlots }, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.coordinationGate().acquire(ctx, root)
}

func (s *Server) currentCoordinationLimits() coordinationLimits {
	if s.delegationSlots != nil {
		return coordinationLimits{Global: cap(s.delegationSlots), PerController: cap(s.delegationSlots)}
	}
	g := s.coordinationGate()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limits
}
func (s *Server) getCoordinationSettings(w http.ResponseWriter, r *http.Request) {
	g := s.coordinationGate()
	g.mu.Lock()
	value := g.limits
	active, queued := g.active, len(g.queue)
	g.mu.Unlock()
	writeJSON(w, 200, map[string]any{"global_limit": value.Global, "per_controller_limit": value.PerController, "active": active, "queued": queued})
}
func (s *Server) putCoordinationSettings(w http.ResponseWriter, r *http.Request) {
	var value coordinationLimits
	if decode(r, &value) != nil || !value.valid() {
		writeErr(w, 400, "全局并发1..16，单会话1..8且不得超过全局并发")
		return
	}
	g := s.coordinationGate()
	g.settingsMu.Lock()
	defer g.settingsMu.Unlock()
	body, _ := json.Marshal(value)
	if err := s.m.pg.SetSetting("agent.coordination.v1", string(body)); err != nil {
		writeErr(w, 500, fmt.Sprint("保存协作配置失败"))
		return
	}
	g.mu.Lock()
	g.limits = value
	g.pump()
	g.mu.Unlock()
	s.getCoordinationSettings(w, r)
}
