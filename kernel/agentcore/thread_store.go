package agentcore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ThreadStore struct {
	Root string
}

type ThreadRecord struct {
	ID                string    `json:"id"`
	TaskID            string    `json:"task_id,omitempty"`
	Title             string    `json:"title,omitempty"`
	Goal              string    `json:"goal,omitempty"`
	ResumeSessionID   string    `json:"resume_session_id,omitempty"`
	Status            string    `json:"status"`
	ParentID          string    `json:"parent_id,omitempty"`
	BranchName        string    `json:"branch_name,omitempty"`
	ForkedFromEventID string    `json:"forked_from_event_id,omitempty"`
	HandoffExternalID string    `json:"handoff_external_id,omitempty"`
	HandoffAt         time.Time `json:"handoff_at,omitempty"`
	RequeueCount      int       `json:"requeue_count,omitempty"`
	LastFailure       string    `json:"last_failure,omitempty"`
	Pinned            bool      `json:"pinned,omitempty"`
	Archived          bool      `json:"archived,omitempty"`
	Messages          []Message `json:"messages,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func NewThreadStore(root string) ThreadStore {
	return ThreadStore{Root: filepath.Clean(root)}
}

func (s ThreadStore) EnsureThread(id, taskID, goal, resumeID string) (*ThreadRecord, error) {
	goal = redactRecordedText(goal)
	id = safeID(id)
	if id == "" {
		id = newSessionID()
	}
	rec, err := s.ReadThread(id)
	if err == nil {
		rec.TaskID = firstNonEmpty(rec.TaskID, taskID)
		rec.Goal = firstNonEmpty(rec.Goal, goal)
		rec.ResumeSessionID = firstNonEmpty(rec.ResumeSessionID, resumeID)
		rec.Status = "running"
		rec.UpdatedAt = time.Now().UTC()
		goal = strings.TrimSpace(goal)
		if goal != "" && !lastMessageEquals(rec.Messages, "user", goal) {
			rec.Messages = append(rec.Messages, Message{Role: "user", Content: goal, CreatedAt: rec.UpdatedAt})
		}
		return rec, s.writeThread(rec)
	}
	if !errors.Is(err, os.ErrNotExist) {
		// Never replace a corrupt, permission-denied, or unsafe existing thread
		// with a fresh record. Silent recreation makes a resume look successful
		// while discarding the user's durable history.
		return nil, fmt.Errorf("read existing thread %q: %w", id, err)
	}
	now := time.Now().UTC()
	rec = &ThreadRecord{
		ID:              id,
		TaskID:          taskID,
		Title:           threadTitle(goal),
		Goal:            goal,
		ResumeSessionID: resumeID,
		Status:          "running",
		CreatedAt:       now,
		UpdatedAt:       now,
		Messages:        []Message{{Role: "user", Content: goal, CreatedAt: now}},
	}
	return rec, s.writeThread(rec)
}

func lastMessageEquals(messages []Message, role, content string) bool {
	if len(messages) == 0 {
		return false
	}
	last := messages[len(messages)-1]
	return last.Role == role && strings.TrimSpace(last.Content) == strings.TrimSpace(content)
}

func (s ThreadStore) FinishThread(id, status, final string) error {
	rec, err := s.ReadThread(id)
	if err != nil {
		return err
	}
	rec.Status = firstNonEmpty(status, "finished")
	rec.UpdatedAt = time.Now().UTC()
	final = redactRecordedText(final)
	if strings.TrimSpace(final) != "" {
		rec.Messages = append(rec.Messages, Message{Role: "assistant", Content: final, CreatedAt: rec.UpdatedAt})
	}
	return s.writeThread(rec)
}

func (s ThreadStore) AppendMessage(id string, msg Message) error {
	rec, err := s.ReadThread(id)
	if err != nil {
		return err
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}
	msg.Content = redactRecordedText(msg.Content)
	rec.Messages = append(rec.Messages, msg)
	rec.UpdatedAt = msg.CreatedAt
	return s.writeThread(rec)
}

func (s ThreadStore) ReadThread(id string) (*ThreadRecord, error) {
	id = safeID(id)
	if id == "" {
		return nil, errors.New("invalid thread id")
	}
	var rec ThreadRecord
	if err := readJSONFile(filepath.Join(s.Root, "threads", id+".json"), &rec); err != nil {
		return nil, err
	}
	if safeID(rec.ID) != id {
		return nil, errors.New("thread record id does not match its file")
	}
	redactThreadRecord(&rec)
	return &rec, nil
}

func (s ThreadStore) ListThreads(limit int) ([]ThreadRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	dir := filepath.Join(s.Root, "threads")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ThreadRecord
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".json")
		if id == "" || safeID(id) != id {
			continue
		}
		rec, err := s.ReadThread(id)
		if err == nil {
			out = append(out, *rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s ThreadStore) writeThread(rec *ThreadRecord) error {
	if rec == nil {
		return errors.New("nil thread")
	}
	redactThreadRecord(rec)
	dir := filepath.Join(s.Root, "threads")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(dir, safeID(rec.ID)+".json"), rec)
}

func redactThreadRecord(rec *ThreadRecord) {
	if rec == nil {
		return
	}
	rec.Title = redactRecordedText(rec.Title)
	rec.Goal = redactRecordedText(rec.Goal)
	rec.LastFailure = redactRecordedText(rec.LastFailure)
	for i := range rec.Messages {
		rec.Messages[i].Content = redactRecordedText(rec.Messages[i].Content)
	}
}

func threadTitle(goal string) string {
	goal = strings.Join(strings.Fields(goal), " ")
	if len(goal) > 80 {
		cut := 80
		for cut > 0 && (goal[cut]&0xc0) == 0x80 {
			cut--
		}
		return goal[:cut]
	}
	if goal == "" {
		return "x-bai task"
	}
	return goal
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
