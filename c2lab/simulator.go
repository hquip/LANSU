package c2lab

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Simulator represents synthetic sessions only. Inventory is fixed fixture data,
// never read from the computer on which the simulator is running.
type Simulator struct {
	mu           sync.Mutex
	sessions     map[string]Session
	observations map[string]Observation
	keys         map[string]string
	next         int
}

func NewSimulator() *Simulator {
	return &Simulator{sessions: map[string]Session{}, observations: map[string]Observation{}, keys: map[string]string{}}
}
func (s *Simulator) Register(id, label string) error {
	if !identifier.MatchString(id) {
		return fmt.Errorf("invalid fixture session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = Session{ID: id, Kind: "webshell_fixture", Label: label, Online: true, LastSeen: time.Now().UTC()}
	return nil
}
func (s *Simulator) Heartbeat(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok {
		return false
	}
	session.LastSeen = time.Now().UTC()
	session.Online = true
	s.sessions[id] = session
	return true
}
func (s *Simulator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := Envelope{Protocol: Protocol, Simulated: true, Ready: true}
	owner := r.Header.Get("X-Lansu-Lab-Owner")
	if !identifier.MatchString(owner) {
		http.Error(w, "owner required", 400)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions":
		value.Sessions = []Session{}
		for _, session := range s.sessions {
			session.Online = session.Online && time.Since(session.LastSeen) < 2*time.Minute
			value.Sessions = append(value.Sessions, session)
		}
	case r.Method == http.MethodPost && r.URL.Path == "/v1/observations":
		var request ObserveRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || request.Operation != InventoryOperation {
			http.Error(w, "only fixture inventory supported", 400)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if !identifier.MatchString(key) {
			http.Error(w, "stable key required", 400)
			return
		}
		session, ok := s.sessions[request.SessionID]
		if !ok || time.Since(session.LastSeen) > 2*time.Minute {
			http.Error(w, "fixture session unavailable", 409)
			return
		}
		identity := owner + ":" + key
		id := s.keys[identity]
		if id != "" && s.observations[id].SessionID != request.SessionID {
			http.Error(w, "key conflict", 409)
			return
		}
		if id == "" {
			s.next++
			id = fmt.Sprintf("observation-%d", s.next)
			s.keys[identity] = id
			s.observations[id] = Observation{ID: id, Owner: owner, SessionID: request.SessionID, Operation: InventoryOperation, State: "completed", Inventory: []string{"synthetic-host:lab-node-1", "synthetic-service:demo-web", "source:predefined-fixture"}}
		}
		observation := s.observations[id]
		value.Observation = &observation
	case r.Method == http.MethodGet && len(r.URL.Path) > len("/v1/observations/") && r.URL.Path[:len("/v1/observations/")] == "/v1/observations/":
		id := r.URL.Path[len("/v1/observations/"):]
		observation, ok := s.observations[id]
		if !ok || observation.Owner != owner {
			http.Error(w, "not found", 404)
			return
		}
		value.Observation = &observation
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
