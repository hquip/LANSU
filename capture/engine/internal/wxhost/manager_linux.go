//go:build linux

package wxhost

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Manager owns the set of standalone Linux WMPF host sessions capx has started.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*Session
	logf     func(string)
}

// InstanceStatus pairs a caller id with its live Linux host status.
type InstanceStatus struct {
	ID string `json:"id"`
	Status
}

// NewManager returns a Linux wxhost Manager.
func NewManager(logf func(string)) *Manager {
	if logf == nil {
		logf = func(string) {}
	}
	return &Manager{sessions: map[string]*Session{}, logf: logf}
}

// Launch starts a standalone Linux WMPF host under the given id.
func (m *Manager) Launch(id string, opts Options) (Status, error) {
	s, err := m.Start(id, opts)
	if err != nil {
		return Status{}, err
	}
	return s.Status(), nil
}

func (m *Manager) Start(id string, opts Options) (*Session, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = opts.AppID
	}
	if id == "" {
		id = "linux-wxhost"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.sessions[id]; ok {
		if existing.Status().Running {
			return nil, fmt.Errorf("instance %q already running (pid %d)", id, existing.PID())
		}
		delete(m.sessions, id)
	}
	s, err := Launch(opts)
	if err != nil {
		return nil, err
	}
	m.sessions[id] = s
	m.logf(fmt.Sprintf("[wxhost/linux] %s started pid=%d appid=%s cdp=%d root=%s",
		id, s.PID(), opts.AppID, opts.DebugPort, opts.RootDir))
	return s, nil
}

func (m *Manager) BrokerStopAll() {}

// List returns the status of every tracked Linux host instance, newest first.
func (m *Manager) List() []InstanceStatus {
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	out := make([]InstanceStatus, 0, len(ids))
	for _, id := range ids {
		m.mu.Lock()
		s := m.sessions[id]
		m.mu.Unlock()
		if s == nil {
			continue
		}
		out = append(out, InstanceStatus{ID: id, Status: s.Status()})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Status.StartedAt.After(out[j].Status.StartedAt) })
	return out
}

// Get returns one instance's status.
func (m *Manager) Get(id string) (InstanceStatus, bool) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return InstanceStatus{}, false
	}
	return InstanceStatus{ID: id, Status: s.Status()}, true
}

// Stop terminates one tracked instance.
func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return fmt.Errorf("instance %q not found", id)
	}
	return s.Stop()
}

// StopAll terminates every tracked instance.
func (m *Manager) StopAll() {
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		_ = s.Stop()
	}
}
