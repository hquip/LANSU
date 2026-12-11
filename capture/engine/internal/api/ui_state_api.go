package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxUIStateBytes = 16 << 20 // 16 MiB cap for saved workbench UI state

var uiStateKeyRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// SetUIStatePath configures the JSON file used to persist frontend workbench
// state (Repeater tabs, Intruder/Turbo/Decoder/Comparer drafts, crypto rules,
// and UI preferences) across restarts and random desktop port changes.
func (s *Server) SetUIStatePath(path string) {
	s.uiStateMu.Lock()
	defer s.uiStateMu.Unlock()
	s.uiStatePath = strings.TrimSpace(path)
	if s.uiState == nil {
		s.uiState = make(map[string]json.RawMessage)
	}
	if s.uiStatePath == "" {
		return
	}
	data, err := os.ReadFile(s.uiStatePath)
	if err != nil {
		return
	}
	var loaded map[string]json.RawMessage
	if err := json.Unmarshal(data, &loaded); err != nil {
		return
	}
	for k, v := range loaded {
		if uiStateKeyRE.MatchString(k) && json.Valid(v) {
			s.uiState[k] = append(json.RawMessage(nil), v...)
		}
	}
}

func (s *Server) snapshotUIStateLocked() map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(s.uiState))
	for k, v := range s.uiState {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out
}

func (s *Server) persistUIStateLocked() error {
	if s.uiStatePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.uiStatePath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.uiState, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.uiStatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.uiStatePath)
}

func (s *Server) exportUIState() map[string]json.RawMessage {
	s.uiStateMu.Lock()
	defer s.uiStateMu.Unlock()
	if len(s.uiState) == 0 {
		return nil
	}
	return s.snapshotUIStateLocked()
}

func (s *Server) importUIState(state map[string]json.RawMessage) error {
	if len(state) == 0 {
		return nil
	}
	s.uiStateMu.Lock()
	defer s.uiStateMu.Unlock()
	if s.uiState == nil {
		s.uiState = make(map[string]json.RawMessage)
	}
	for k, v := range state {
		if !uiStateKeyRE.MatchString(k) || !json.Valid(v) {
			continue
		}
		s.uiState[k] = append(json.RawMessage(nil), v...)
	}
	return s.persistUIStateLocked()
}

func (s *Server) uiStateGet(w http.ResponseWriter, r *http.Request) {
	s.uiStateMu.Lock()
	out := s.snapshotUIStateLocked()
	s.uiStateMu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) uiStatePutAll(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUIStateBytes))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read ui state: "+err.Error())
		return
	}
	var incoming map[string]json.RawMessage
	if err := json.Unmarshal(body, &incoming); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	s.uiStateMu.Lock()
	if s.uiState == nil {
		s.uiState = make(map[string]json.RawMessage)
	}
	for k, v := range incoming {
		if !uiStateKeyRE.MatchString(k) {
			s.uiStateMu.Unlock()
			writeErr(w, http.StatusBadRequest, "invalid ui state key: "+k)
			return
		}
		if len(v) == 0 || string(v) == "null" {
			delete(s.uiState, k)
			continue
		}
		if !json.Valid(v) {
			s.uiStateMu.Unlock()
			writeErr(w, http.StatusBadRequest, "invalid json for key: "+k)
			return
		}
		s.uiState[k] = append(json.RawMessage(nil), v...)
	}
	err = s.persistUIStateLocked()
	s.uiStateMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "persist ui state: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) uiStatePutKey(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.PathValue("key"))
	if !uiStateKeyRE.MatchString(key) {
		writeErr(w, http.StatusBadRequest, "invalid ui state key")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUIStateBytes))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read ui state: "+err.Error())
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	s.uiStateMu.Lock()
	if s.uiState == nil {
		s.uiState = make(map[string]json.RawMessage)
	}
	if trimmed == "null" {
		delete(s.uiState, key)
	} else {
		s.uiState[key] = json.RawMessage(trimmed)
	}
	err = s.persistUIStateLocked()
	s.uiStateMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "persist ui state: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "key": key})
}
