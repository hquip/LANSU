package agentcore

import (
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ContextFragmentStore struct {
	Root string
}

type ContextFragmentRecord struct {
	ID        string    `json:"id"`
	Title     string    `json:"title,omitempty"`
	Kind      string    `json:"kind,omitempty"`
	Scope     string    `json:"scope,omitempty"`
	ThreadID  string    `json:"thread_id,omitempty"`
	Content   string    `json:"content"`
	Tags      []string  `json:"tags,omitempty"`
	Priority  int       `json:"priority,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func NewContextFragmentStore(root string) ContextFragmentStore {
	return ContextFragmentStore{Root: filepath.Clean(root)}
}

func (s ContextFragmentStore) List(query, scope, threadID string, enabledOnly bool, limit int) ([]ContextFragmentRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	recs, err := s.readAll()
	if err != nil {
		return nil, err
	}
	query = strings.ToLower(strings.TrimSpace(query))
	scope = strings.ToLower(strings.TrimSpace(scope))
	threadID = safeID(threadID)
	var out []ContextFragmentRecord
	for _, rec := range recs {
		if enabledOnly && !rec.Enabled {
			continue
		}
		if scope != "" && strings.ToLower(rec.Scope) != scope {
			continue
		}
		if threadID != "" && safeID(rec.ThreadID) != threadID {
			continue
		}
		hay := strings.ToLower(rec.ID + " " + rec.Title + " " + rec.Kind + " " + rec.Scope + " " + rec.ThreadID + " " + rec.Content + " " + strings.Join(rec.Tags, " "))
		if query != "" && !strings.Contains(hay, query) {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority == out[j].Priority {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].Priority > out[j].Priority
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s ContextFragmentStore) Upsert(rec ContextFragmentRecord) (*ContextFragmentRecord, error) {
	rec.ID = safeID(firstNonEmpty(rec.ID, rec.Title))
	if rec.ID == "" {
		rec.ID = "fragment-" + time.Now().UTC().Format("20060102-150405.000000000")
	}
	rec.Content = strings.TrimSpace(rec.Content)
	if rec.Content == "" {
		return nil, errors.New("content required")
	}
	rec.Scope = strings.ToLower(firstNonEmpty(rec.Scope, "global"))
	switch rec.Scope {
	case "global", "project", "thread", "prompt", "memory":
	default:
		rec.Scope = "global"
	}
	rec.Kind = strings.ToLower(firstNonEmpty(rec.Kind, "context"))
	rec.ThreadID = safeID(rec.ThreadID)
	now := time.Now().UTC()
	all, err := s.readAll()
	if err != nil {
		return nil, err
	}
	old := all[rec.ID]
	if !old.CreatedAt.IsZero() {
		rec.CreatedAt = old.CreatedAt
		if rec.Title == "" {
			rec.Title = old.Title
		}
	} else {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if !rec.Enabled && old.ID == "" {
		rec.Enabled = true
	}
	all[rec.ID] = rec
	if err := s.writeAll(all); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s ContextFragmentStore) Remove(id string) error {
	id = safeID(id)
	if id == "" {
		return errors.New("id required")
	}
	all, err := s.readAll()
	if err != nil {
		return err
	}
	if _, ok := all[id]; !ok {
		return errors.New("context fragment not found")
	}
	delete(all, id)
	return s.writeAll(all)
}

func (s ContextFragmentStore) ActiveForThread(threadID string, limit int) ([]ContextFragmentRecord, error) {
	threadID = safeID(threadID)
	all, err := s.List("", "", "", true, 1000)
	if err != nil {
		return nil, err
	}
	var out []ContextFragmentRecord
	for _, rec := range all {
		scope := strings.ToLower(rec.Scope)
		if scope == "thread" && safeID(rec.ThreadID) != threadID {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority == out[j].Priority {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].Priority > out[j].Priority
	})
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s ContextFragmentStore) readAll() (map[string]ContextFragmentRecord, error) {
	var all map[string]ContextFragmentRecord
	if err := readJSONFile(s.path(), &all); err != nil {
		if ignoreMissing(err) == nil {
			return map[string]ContextFragmentRecord{}, nil
		}
		return nil, err
	}
	if all == nil {
		all = map[string]ContextFragmentRecord{}
	}
	return all, nil
}

func (s ContextFragmentStore) writeAll(all map[string]ContextFragmentRecord) error {
	return writeJSONAtomic(s.path(), all)
}

func (s ContextFragmentStore) path() string {
	return filepath.Join(s.Root, "context_fragments.json")
}
