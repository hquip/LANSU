package dap

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Manager owns active DAP sessions with owner-based isolation.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*Session
}

// DefaultManager is the process-wide DAP session registry shared by workspace tools.
var DefaultManager = NewManager()

// NewManager constructs an empty DAP session manager.
func NewManager() *Manager {
	return &Manager{sessions: map[string]*Session{}}
}

// Start launches and registers a new DAP session under opts.Owner.
func (m *Manager) Start(ctx context.Context, opts StartOptions) (*Session, Message, error) {
	s, initResp, err := Start(ctx, opts)
	if err != nil {
		return nil, initResp, err
	}
	m.mu.Lock()
	m.sessions[s.ID] = s
	m.mu.Unlock()
	return s, initResp, nil
}

// Get retrieves a session by ID, enforcing owner matching when owner is non-empty.
func (m *Manager) Get(id, owner string) (*Session, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("dap session id is required")
	}
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown dap session %q", id)
	}
	owner = strings.TrimSpace(owner)
	if owner != "" && s.Owner != "" && s.Owner != owner {
		return nil, fmt.Errorf("dap session %q belongs to another session owner", id)
	}
	return s, nil
}

// List returns summaries of sessions visible to owner (all if owner is empty).
func (m *Manager) List(owner string) []SessionSummary {
	owner = strings.TrimSpace(owner)
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionSummary, 0, len(m.sessions))
	for _, s := range m.sessions {
		if owner != "" && s.Owner != "" && s.Owner != owner {
			continue
		}
		out = append(out, s.Summary())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// Stop disconnects, kills, and removes a single DAP session.
func (m *Manager) Stop(ctx context.Context, id, owner string, terminateDebuggee bool) error {
	s, err := m.Get(id, owner)
	if err != nil {
		return err
	}
	err = s.Close(ctx, terminateDebuggee)
	m.mu.Lock()
	delete(m.sessions, s.ID)
	m.mu.Unlock()
	return err
}

// CloseOwner tears down all DAP sessions owned by owner.
func (m *Manager) CloseOwner(owner string) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return
	}
	m.mu.Lock()
	var targets []*Session
	for id, s := range m.sessions {
		if s.Owner == owner {
			targets = append(targets, s)
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()
	for _, s := range targets {
		_ = s.Close(context.Background(), true)
	}
}
