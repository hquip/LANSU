package agentcore

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxEventLineBytes = 4 << 20
	maxEventLogBytes  = 64 << 20
)

var eventStoreLocks sync.Map

type EventStore struct {
	Root string
}

func NewEventStore(root string) EventStore {
	return EventStore{Root: filepath.Clean(root)}
}

func (s EventStore) Append(ev Event) (Event, error) {
	ev.Text = redactRecordedText(ev.Text)
	ev.Args = cloneDebugMap(ev.Args)
	redactDebugMap(ev.Args)
	ev.ThreadID = safeID(ev.ThreadID)
	if ev.ThreadID == "" {
		return ev, errors.New("thread id required")
	}
	if ev.ID == "" {
		ev.ID = newEventID()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	dir := filepath.Join(s.Root, "events")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return ev, err
	}
	path := filepath.Join(dir, ev.ThreadID+".jsonl")
	b, err := json.Marshal(ev)
	if err != nil {
		return ev, err
	}
	if len(b) > maxEventLineBytes {
		return ev, fmt.Errorf("event exceeds %d bytes", maxEventLineBytes)
	}
	value, _ := eventStoreLocks.LoadOrStore(path, &sync.Mutex{})
	mutex := value.(*sync.Mutex)
	mutex.Lock()
	defer mutex.Unlock()
	var before os.FileInfo
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ev, errors.New("event log must be a regular non-symlink file")
		}
		if info.Size()+int64(len(b)+1) > maxEventLogBytes {
			return ev, fmt.Errorf("event log exceeds %d bytes", maxEventLogBytes)
		}
		before = info
	} else if !os.IsNotExist(statErr) {
		return ev, statErr
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return ev, err
	}
	defer f.Close()
	after, statErr := f.Stat()
	if statErr != nil || !after.Mode().IsRegular() || before != nil && !os.SameFile(before, after) {
		return ev, errors.New("event log changed while opening")
	}
	if after.Size()+int64(len(b)+1) > maxEventLogBytes {
		return ev, fmt.Errorf("event log exceeds %d bytes", maxEventLogBytes)
	}
	current, statErr := os.Lstat(path)
	if statErr != nil || current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(after, current) {
		return ev, errors.New("event log changed while opening")
	}
	if err := validatePrivateDirectory(dir); err != nil {
		return ev, fmt.Errorf("event log directory changed while opening: %w", err)
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		return ev, err
	}
	current, statErr = os.Lstat(path)
	if statErr != nil || !os.SameFile(after, current) {
		return ev, errors.New("event log changed while writing")
	}
	if err := validatePrivateDirectory(dir); err != nil {
		return ev, fmt.Errorf("event log directory changed while writing: %w", err)
	}
	publishEvent(ev)
	return ev, nil
}

func (s EventStore) List(threadID string, limit int) ([]Event, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	dir := filepath.Join(s.Root, "events")
	exists, err := inspectPrivateDirectory(dir)
	if err != nil {
		return nil, fmt.Errorf("validate event log directory: %w", err)
	}
	if !exists {
		return nil, nil
	}
	path := filepath.Join(dir, threadID+".jsonl")
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, errors.New("event log must be a regular non-symlink file")
	}
	if before.Size() > maxEventLogBytes {
		return nil, fmt.Errorf("event log exceeds %d bytes", maxEventLogBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("event log changed while opening")
	}
	var out []Event
	sc := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, maxEventLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev Event
		if json.Unmarshal([]byte(line), &ev) == nil {
			ev.Text = redactRecordedText(ev.Text)
			redactDebugMap(ev.Args)
			out = append(out, ev)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, current) {
		return nil, errors.New("event log changed while reading")
	}
	if err := validatePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("event log directory changed while reading: %w", err)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}
