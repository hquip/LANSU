package agentcore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type PlanStore struct {
	Root string
}

type PlanRecord struct {
	ThreadID  string     `json:"thread_id"`
	Items     []PlanItem `json:"items"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type PlanItem struct {
	ID        string    `json:"id,omitempty"`
	Step      string    `json:"step"`
	Status    string    `json:"status"`
	Note      string    `json:"note,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

func NewPlanStore(root string) PlanStore {
	return PlanStore{Root: filepath.Clean(root)}
}

func (s PlanStore) Read(threadID string) (*PlanRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	var rec PlanRecord
	if err := readJSONFile(filepath.Join(s.Root, "plans", threadID+".json"), &rec); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &PlanRecord{ThreadID: threadID, Items: []PlanItem{}}, nil
		}
		return nil, err
	}
	return &rec, nil
}

func (s PlanStore) Save(threadID string, items []PlanItem) (*PlanRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	now := time.Now().UTC()
	for i := range items {
		items[i].ID = strings.TrimSpace(items[i].ID)
		if items[i].ID == "" {
			items[i].ID = "step-" + time.Now().UTC().Format("20060102150405") + "-" + string(rune('a'+(i%26)))
		}
		items[i].Step = strings.TrimSpace(items[i].Step)
		items[i].Status = normalizePlanStatus(items[i].Status)
		items[i].Note = strings.TrimSpace(items[i].Note)
		if items[i].UpdatedAt.IsZero() {
			items[i].UpdatedAt = now
		}
	}
	rec := &PlanRecord{ThreadID: threadID, Items: items, UpdatedAt: now}
	if err := s.write(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s PlanStore) Patch(threadID string, updates []PlanItem) (*PlanRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	rec, readErr := s.Read(threadID)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read existing plan: %w", readErr)
	}
	if rec == nil {
		rec = &PlanRecord{ThreadID: threadID}
	}
	index := map[string]int{}
	for i, item := range rec.Items {
		if strings.TrimSpace(item.ID) != "" {
			index[item.ID] = i
		}
	}
	now := time.Now().UTC()
	for _, up := range updates {
		up.ID = strings.TrimSpace(up.ID)
		up.Step = strings.TrimSpace(up.Step)
		up.Status = normalizePlanStatus(up.Status)
		up.Note = strings.TrimSpace(up.Note)
		up.UpdatedAt = now
		if up.ID != "" {
			if i, ok := index[up.ID]; ok {
				if up.Step != "" {
					rec.Items[i].Step = up.Step
				}
				if up.Status != "" {
					rec.Items[i].Status = up.Status
				}
				if up.Note != "" {
					rec.Items[i].Note = up.Note
				}
				rec.Items[i].UpdatedAt = now
				continue
			}
		}
		if up.ID == "" {
			up.ID = "step-" + now.Format("20060102150405.000000000")
		}
		if up.Step == "" {
			up.Step = up.ID
		}
		rec.Items = append(rec.Items, up)
		index[up.ID] = len(rec.Items) - 1
	}
	rec.UpdatedAt = now
	if err := s.write(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s PlanStore) write(rec *PlanRecord) error {
	if rec == nil {
		return errors.New("nil plan")
	}
	dir := filepath.Join(s.Root, "plans")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(dir, safeID(rec.ThreadID)+".json"), rec)
}

func normalizePlanStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending", "in_progress", "completed", "blocked", "cancelled":
		return strings.ToLower(strings.TrimSpace(s))
	case "running":
		return "in_progress"
	case "done", "complete":
		return "completed"
	case "":
		return "pending"
	default:
		return "pending"
	}
}
