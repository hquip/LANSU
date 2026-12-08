package transcript

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"xbai/llm"
)

type sessionKey struct{}

func WithSessionID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, sessionKey{}, id)
}
func SessionIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(sessionKey{}).(string)
	return id
}
func NewConversationStore(root string) *Store { s := NewStore(root); s.PrivateHistory = true; return s }
func (s *Store) MainPath(id string) string    { return filepath.Join(s.Root, "session-"+id+".jsonl") }
func Conversation(records []Record) ([]llm.ChatMessage, llm.TokenUsage) {
	messages := llm.ExpandMessages(Messages(records))
	usage := llm.TokenUsage{}
	for _, r := range records {
		usage = usage.Add(r.Usage)
	}
	return messages, usage
}
func (s *Store) ReadConversation(path string) ([]Record, error) {
	root, err := filepath.Abs(s.Root)
	if err != nil {
		return nil, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(root, absolute)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("transcript is outside its store")
	}
	name := strings.TrimSuffix(filepath.Base(absolute), ".jsonl")
	id := strings.TrimPrefix(name, "session-")
	if !IsSafeName(id) {
		return nil, fmt.Errorf("invalid conversation id")
	}
	records, err := s.Load(id, "")
	if err == nil {
		return records, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	return s.ReadLegacy(id)
}

// ReadLegacy is an explicit, read-only decoder for pre-migration JSONL logs.
// The original file is never overwritten and its records are not executable.
func (s *Store) ReadLegacy(id string) ([]Record, error) {
	if !IsSafeName(id) {
		return nil, fmt.Errorf("invalid historical id")
	}
	path := filepath.Join(s.Root, id+".jsonl")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, err
	}
	if err != nil {
		return nil, segmentError(path, 0, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 128<<20 {
		return nil, segmentError(path, 0, errors.New("historical transcript must be a bounded regular file"))
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, segmentError(path, 0, err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 16<<20)
	records := []Record{}
	line := 0
	for scanner.Scan() {
		line++
		var old struct {
			Type    string           `json:"type"`
			Message *llm.ChatMessage `json:"message"`
			Usage   struct {
				Input  int `json:"input_tokens"`
				Output int `json:"output_tokens"`
				Read   int `json:"cache_read_tokens"`
				Write  int `json:"cache_write_tokens"`
			} `json:"usage"`
		}
		if err = json.Unmarshal(scanner.Bytes(), &old); err != nil {
			return nil, segmentError(path, line, errors.New("invalid historical transcript record"))
		}
		if old.Type == "message" && old.Message != nil {
			usage := llm.TokenUsage{Input: old.Usage.Input, Output: old.Usage.Output, CacheRead: old.Usage.Read, CacheWrite: old.Usage.Write}
			usage.Total = usage.TotalInput() + usage.Output
			records = append(records, Record{Kind: "message", SessionID: id, Message: old.Message, Usage: usage})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, segmentError(path, line+1, err)
	}
	return records, nil
}

// MigrateLegacy publishes a new native transcript only after serializing the
// full conversation. It never overwrites an existing transcript.
func (s *Store) MigrateLegacy(id string, messages []llm.ChatMessage, usage llm.TokenUsage) error {
	if !validID(id) {
		return errors.New("invalid transcript session ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.diskLease(id, "append")
	if err != nil {
		return err
	}
	defer unlock()
	paths, err := s.segmentPaths(id)
	if err != nil {
		return err
	}
	if len(paths) != 1 {
		return errors.New("native transcript already exists")
	}
	if _, err := os.Lstat(paths[0]); err == nil {
		return errors.New("native transcript already exists")
	} else if !os.IsNotExist(err) {
		return err
	}

	dir, err := os.MkdirTemp(filepath.Dir(paths[0]), ".migration-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	staged := &Store{Root: dir, PrivateHistory: s.PrivateHistory, SegmentBytes: s.SegmentBytes, totalBytesLimit: s.totalBytesLimit}
	writer := staged.Writer(id, "", "")
	if err := writer.Checkpoint(messages); err != nil {
		return err
	}
	if err := writer.Usage(usage); err != nil {
		return err
	}
	files, err := staged.segmentPaths(id)
	if err != nil {
		return err
	}
	return moveTranscriptFiles(files, filepath.Dir(paths[0]))
}

func SessionIDFrom(ctx context.Context) string { return SessionIDFromContext(ctx) }
