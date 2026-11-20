package agentcore

import (
	"errors"
	"path/filepath"
)

type RolloutStore struct {
	Root string
}

type RolloutRecord struct {
	ThreadID string  `json:"thread_id"`
	TaskID   string  `json:"task_id,omitempty"`
	Events   []Event `json:"events"`
}

func NewRolloutStore(root string) RolloutStore {
	return RolloutStore{Root: filepath.Clean(root)}
}

func (s RolloutStore) Save(threadID, taskID string, events []Event) error {
	threadID = safeID(threadID)
	if threadID == "" {
		return errors.New("thread id required")
	}
	dir := filepath.Join(s.Root, "rollouts")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(dir, threadID+".json"), RolloutRecord{ThreadID: threadID, TaskID: taskID, Events: events})
}

func (s RolloutStore) Read(threadID string) (*RolloutRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	var rec RolloutRecord
	if err := readJSONFile(filepath.Join(s.Root, "rollouts", threadID+".json"), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}
