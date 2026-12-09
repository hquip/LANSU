package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// ControlStore persists pending steer and follow-up messages across process
// restarts so queued human interventions are never lost on crashes or redeploys.
type ControlStore interface {
	Load() (steer []string, followUp []string, err error)
	Save(steer []string, followUp []string) error
}

// FileControlStore stores queued control inputs atomically as a private JSON file.
type FileControlStore struct {
	path string
}

type persistedControlFile struct {
	Version  int      `json:"version"`
	Steer    []string `json:"steer,omitempty"`
	FollowUp []string `json:"follow_up,omitempty"`
}

// NewFileControlStore returns a file-backed ControlStore at path.
func NewFileControlStore(path string) *FileControlStore {
	return &FileControlStore{path: strings.TrimSpace(path)}
}

func (s *FileControlStore) Load() ([]string, []string, error) {
	if s == nil || s.path == "" {
		return nil, nil, nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var doc persistedControlFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	return doc.Steer, doc.FollowUp, nil
}

func (s *FileControlStore) Save(steer, followUp []string) error {
	if s == nil || s.path == "" {
		return nil
	}
	if len(steer) == 0 && len(followUp) == 0 {
		err := os.Remove(s.path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(persistedControlFile{
		Version:  1,
		Steer:    steer,
		FollowUp: followUp,
	}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
