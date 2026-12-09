// Package transcript stores private append-only parent/child audit sessions.
package transcript

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"xbai/internal/filesystem"
	"xbai/llm"
	"xbai/permission"
)

const (
	maxTranscriptBytes      = 64 << 20
	maxTranscriptTotalBytes = 512 << 20
	transcriptEndReserve    = 64 << 10
)

type Record struct {
	References    []string         `json:"references,omitempty"`
	Trace         *ModelTrace      `json:"trace,omitempty"`
	Kind          string           `json:"kind"`
	SessionID     string           `json:"session_id"`
	ParentID      string           `json:"parent_id,omitempty"`
	EntryID       string           `json:"entry_id,omitempty"`
	ParentEntryID string           `json:"parent_entry_id,omitempty"`
	RootParent    bool             `json:"root_parent,omitempty"`
	TargetEntryID string           `json:"target_entry_id,omitempty"`
	FromEntryID   string           `json:"from_entry_id,omitempty"`
	BranchLabel   string           `json:"branch_label,omitempty"`
	Name          string           `json:"name,omitempty"`
	Text          string           `json:"text,omitempty"`
	Message       *llm.ChatMessage `json:"message,omitempty"`
	Usage         llm.TokenUsage   `json:"usage,omitempty"`
	Time          time.Time        `json:"time"`
	CommitCount   int              `json:"commit_count,omitempty"`
}

// commitKind marks the end of an atomically written AppendBatch payload. A
// trailing group of records with no following commit marker is an incomplete
// batch left by a crash mid-write and is dropped on load. Segments that
// contain no commit marker at all are legacy files and load unchanged.
const commitKind = "commit"

type ModelTrace struct {
	Purpose      string            `json:"purpose,omitempty"`
	Model        string            `json:"model"`
	Step         int               `json:"step"`
	Attempt      int               `json:"attempt"`
	Messages     []llm.ChatMessage `json:"messages"`
	Tools        []string          `json:"tools,omitempty"`
	FinishReason string            `json:"finish_reason,omitempty"`
	Error        string            `json:"error,omitempty"`
}
type Store struct {
	PrivateHistory  bool
	SegmentBytes    int64
	Root            string
	totalBytesLimit int64
	mu              sync.Mutex
	active          map[string]bool
}

func (s *Store) Acquire(id string) (func(), error) {
	if !validID(id) {
		return nil, fmt.Errorf("invalid child session ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		s.active = map[string]bool{}
	}
	if s.active[id] {
		return nil, fmt.Errorf("child session is already running")
	}
	diskRelease, err := s.diskLease(id, "session")
	if err != nil {
		return nil, err
	}
	s.active[id] = true
	var once sync.Once
	return func() { once.Do(func() { s.mu.Lock(); delete(s.active, id); diskRelease(); s.mu.Unlock() }) }, nil
}

func NewStore(root string) *Store { return &Store{Root: root} }
func NewID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(id[:])
}
func validID(id string) bool {
	if len(id) < 1 || len(id) > 128 || id == "." || strings.Contains(id, "..") {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func (s *Store) totalLimit() int64 {
	if s.totalBytesLimit > 0 && s.totalBytesLimit < maxTranscriptTotalBytes {
		return s.totalBytesLimit
	}
	return maxTranscriptTotalBytes
}

func (s *Store) appendLimit(kind string, recordBytes int64) int64 {
	limit := s.totalLimit()
	reserve := min(transcriptEndReserve, limit/32)
	if kind == "end" && recordBytes <= reserve {
		return limit
	}
	return limit - reserve
}

func checkTotalBytes(size, limit int64) error {
	if size > limit {
		return fmt.Errorf("transcript total exceeds %d bytes", limit)
	}
	return nil
}

func (s *Store) Append(id string, record Record) error {
	return s.AppendBatch(id, record)
}

// AppendBatch atomically writes one or more transcript records in a single
// locked file write + fsync so multi-record commits (such as branch summary +
// active leaf pointer) never leave a half-applied state on disk.
func (s *Store) AppendBatch(id string, records ...Record) error {
	if s == nil || len(records) == 0 {
		return nil
	}
	if !validID(id) {
		return fmt.Errorf("invalid transcript session ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	diskRelease, lockErr := s.diskLease(id, "append")
	if lockErr != nil {
		return lockErr
	}
	defer diskRelease()
	root, err := filesystem.PrivateDir(s.Root)
	if err != nil {
		return err
	}
	path := filepath.Join(root, "session-"+id+".jsonl")
	var before os.FileInfo
	if before, err = os.Lstat(path); err == nil {
		if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("transcript must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var payload bytes.Buffer
	now := time.Now().UTC()
	lastKind := ""
	for _, record := range records {
		record.SessionID = id
		record.Time = now
		record.Text = permission.RedactText(record.Text)
		if record.Trace != nil {
			trace := *record.Trace
			trace.Messages = llm.CloneMessages(trace.Messages)
			for i := range trace.Messages {
				trace.Messages[i].Content = permission.RedactText(trace.Messages[i].Content)
				trace.Messages[i].State = nil
				trace.Messages[i].Results = nil
				trace.Messages[i].Images = nil
				for j := range trace.Messages[i].ToolCalls {
					trace.Messages[i].ToolCalls[j].Arguments = permission.RedactArgs(trace.Messages[i].ToolCalls[j].Arguments)
				}
			}
			for i := range trace.Messages {
				llm.SanitizeProtocol(&trace.Messages[i], permission.RedactText)
			}
			trace.Error = permission.RedactText(trace.Error)
			record.Trace = &trace
		}
		if record.Message != nil {
			m := llm.CloneMessages([]llm.ChatMessage{*record.Message})[0]
			if !s.PrivateHistory {
				m.Content = permission.RedactText(m.Content)
				m.State = nil
			}
			if !s.PrivateHistory {
				for i := range m.ToolCalls {
					m.ToolCalls[i].Arguments = permission.RedactArgs(m.ToolCalls[i].Arguments)
				}
				m.Results = nil
				m.Images = nil
				llm.SanitizeProtocol(&m, permission.RedactText)
			}
			record.Message = &m
		}
		b, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if len(b) > 8<<20 {
			return fmt.Errorf("transcript record too large")
		}
		payload.Write(b)
		payload.WriteByte('\n')
		lastKind = record.Kind
	}
	marker := Record{Kind: commitKind, SessionID: id, ParentID: records[0].ParentID, Time: now, CommitCount: len(records)}
	mb, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	payload.Write(mb)
	payload.WriteByte('\n')
	recordBytes := int64(payload.Len())
	appendLimit := s.appendLimit(lastKind, recordBytes)
	if before != nil && before.Size() > 0 {
		tail, e := os.Open(path)
		if e != nil {
			return e
		}
		var last [1]byte
		_, e = tail.ReadAt(last[:], before.Size()-1)
		tail.Close()
		if e != nil {
			return e
		}
		if last[0] != '\n' {
			return ErrTornTail
		}
	}
	paths, err := s.segmentPaths(id)
	if err != nil {
		return err
	}
	total := recordBytes
	if before != nil {
		total += before.Size()
	}
	if err = checkTotalBytes(total, appendLimit); err != nil {
		return err
	}
	for _, archived := range paths[:len(paths)-1] {
		size, e := segmentSize(archived)
		if e != nil {
			return e
		}
		total += size
		if e = checkTotalBytes(total, appendLimit); e != nil {
			return e
		}
	}
	if before != nil && before.Size() > 0 {
		limit := s.SegmentBytes
		if limit <= 0 || limit > maxTranscriptBytes {
			limit = maxTranscriptBytes
		}
		if before.Size()+recordBytes > limit {
			if len(paths) > 128 {
				return fmt.Errorf("transcript segment limit reached")
			}
			target := filepath.Join(root, fmt.Sprintf("session-%s.part-%06d.jsonl", id, len(paths)))
			if _, e := os.Lstat(target); e == nil {
				return fmt.Errorf("transcript segment collision")
			}
			if e := os.Rename(path, target); e != nil {
				return e
			}
			before = nil
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if before != nil && !os.SameFile(before, after) {
		return fmt.Errorf("transcript changed while opening")
	}
	if after.Size()+recordBytes > maxTranscriptBytes {
		return fmt.Errorf("transcript exceeds size limit")
	}
	if _, err = f.Write(payload.Bytes()); err != nil {
		return err
	}
	return f.Sync()
}
func (s *Store) Load(id, parent string) ([]Record, error) {
	if s == nil || !validID(id) {
		return nil, fmt.Errorf("segment and line unavailable: invalid transcript store or session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, e := s.diskLease(id, "append")
	if e != nil {
		return nil, segmentError(s.MainPath(id), 0, e)
	}
	defer unlock()
	paths, e := s.segmentPaths(id)
	if e != nil {
		return nil, segmentError(s.MainPath(id), 0, e)
	}
	return s.loadSegments(paths, id, parent)
}

func usesCommitMarkers(records []Record) bool {
	for _, r := range records {
		if r.Kind == commitKind {
			return true
		}
	}
	return false
}

// commitMarkerPrefix returns only records committed by a commit marker, with
// the marker records themselves removed. After the first commit marker has been
// observed (or immediately when strictFirst is true, e.g. for a rotated segment
// following an already-marked segment), each commit marker commits strictly the
// CommitCount records immediately preceding it, so orphaned lines from an
// earlier crashed batch are never resurrected by a subsequent AppendBatch.
func commitMarkerPrefix(records []Record, strictFirst bool) []Record {
	var out []Record
	groupStart := 0
	seenMarker := strictFirst
	for i, r := range records {
		if r.Kind != commitKind {
			continue
		}
		avail := i - groupStart
		if !seenMarker {
			// The first commit marker in a transcript may follow legacy
			// pre-marker records written before commit markers existed; keep the
			// prefix up to this marker so upgraded files lose nothing.
			out = append(out, records[groupStart:i]...)
			seenMarker = true
		} else if r.CommitCount <= 0 {
			out = append(out, records[groupStart:i]...)
		} else if r.CommitCount <= avail {
			out = append(out, records[i-r.CommitCount:i]...)
		}
		groupStart = i + 1
	}
	return out
}

func (s *Store) loadSegments(paths []string, id, parent string) ([]Record, error) {
	var out []Record
	var total int64
	limit := s.totalLimit()
	sawCommitMarker := false
	for i, path := range paths {
		b, e := readPrivate(path, maxTranscriptBytes)
		if i < len(paths)-1 && errors.Is(e, os.ErrNotExist) && !strings.HasSuffix(path, ".gz") {
			// Compression publishes the equivalent gzip segment before
			// removing the raw file selected by segmentPaths.
			path += ".gz"
			b, e = readPrivate(path, maxTranscriptBytes)
		}
		if os.IsNotExist(e) && i == len(paths)-1 {
			if i > 0 {
				continue
			}
			return nil, e
		}
		if e != nil {
			return nil, segmentError(path, 0, e)
		}
		total += int64(len(b))
		if e = checkTotalBytes(total, limit); e != nil {
			return nil, segmentError(path, 0, e)
		}
		tornTail := len(b) > 0 && b[len(b)-1] != '\n'
		committed := b
		if tornTail {
			committed = b[:bytes.LastIndexByte(b, '\n')+1]
		}
		records, e := validateLines(committed, id, parent, path, 0)
		if e != nil {
			return nil, e
		}
		if tornTail {
			// An unterminated final line still needs explicit tail repair;
			// commit markers are applied to the remainder afterwards.
			return nil, segmentError(path, bytes.Count(committed, []byte{'\n'})+1, ErrTornTail)
		}
		if usesCommitMarkers(records) {
			records = commitMarkerPrefix(records, sawCommitMarker)
			sawCommitMarker = true
		} else if sawCommitMarker {
			// An earlier archived segment already used commit markers; a newer
			// rotated segment with no marker contains only an uncommitted crash
			// prefix and must not be treated as legacy data.
			records = nil
		}
		out = append(out, records...)
	}
	return out, nil
}
func (s *Store) Writer(id, parent, name string) *Writer {
	return &Writer{Store: s, ID: id, ParentID: parent, Name: name}
}

type Writer struct {
	Store              *Store
	ID, ParentID, Name string
	count              int
	leafID             string
	mu                 sync.Mutex
}

func (w *Writer) Append(kind, text string) error {
	return w.Store.Append(w.ID, Record{Kind: kind, ParentID: w.ParentID, Name: w.Name, Text: text})
}
func (w *Writer) Checkpoint(messages []llm.ChatMessage) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(messages) < w.count {
		return fmt.Errorf("full transcript history shrank")
	}
	for _, m := range messages[w.count:] {
		entryID := NewID()
		rec := Record{
			Kind:          "message",
			ParentID:      w.ParentID,
			EntryID:       entryID,
			ParentEntryID: w.leafID,
			RootParent:    w.leafID == "" && w.count == 0,
			Name:          w.Name,
			Message:       &m,
		}
		if err := w.Store.Append(w.ID, rec); err != nil {
			return err
		}
		w.leafID = entryID
		w.count++
	}
	return nil
}
func (w *Writer) LeafID() string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.leafID
}
func (w *Writer) SetLeaf(leafID string, count int) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.leafID = strings.TrimSpace(leafID)
	w.count = count
	w.mu.Unlock()
}

// SwitchBranch moves the active leaf pointer to targetEntryID ("" selects the
// empty root). When summary is non-empty, a branch_summary node is appended
// under targetEntryID linking back to the abandoned tip via FromEntryID, and
// the active leaf moves to that summary node.
func (w *Writer) SwitchBranch(targetEntryID, summary, label string) (string, []llm.ChatMessage, error) {
	if w == nil || w.Store == nil {
		return "", nil, fmt.Errorf("transcript writer unavailable")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	records, err := w.Store.Load(w.ID, w.ParentID)
	if err != nil && !os.IsNotExist(err) {
		return "", nil, err
	}
	tree := BuildTree(records)
	targetEntryID = strings.TrimSpace(targetEntryID)
	if targetEntryID != "" {
		if _, ok := tree.Node(targetEntryID); !ok {
			return "", nil, fmt.Errorf("transcript entry %q not found", targetEntryID)
		}
	}
	prevLeaf := w.leafID
	if prevLeaf == "" {
		prevLeaf = tree.LeafID()
	}
	newLeaf := targetEntryID
	summary = strings.TrimSpace(summary)
	label = strings.TrimSpace(label)
	var active []llm.ChatMessage
	if targetEntryID != "" {
		active = tree.MessagesAt(targetEntryID)
	}
	var batch []Record
	// If targetEntryID sits in the middle of an unfinished tool exchange, commit
	// synthetic interrupted tool results BEFORE any branch summary or new prompt
	// so providers never observe orphaned tool_use blocks (and never re-run tools).
	repaired := llm.RepairPendingToolTail(active)
	for _, synth := range repaired[len(active):] {
		synthCopy := llm.CloneMessages([]llm.ChatMessage{synth})[0]
		synthID := NewID()
		batch = append(batch, Record{
			Kind:          "message",
			ParentID:      w.ParentID,
			EntryID:       synthID,
			ParentEntryID: newLeaf,
			RootParent:    newLeaf == "",
			Name:          w.Name,
			Message:       &synthCopy,
		})
		newLeaf = synthID
		active = append(active, synthCopy)
	}
	if summary != "" {
		summaryID := NewID()
		msg := llm.UserText("[branch summary]\n" + summary)
		batch = append(batch, Record{
			Kind:          "branch_summary",
			ParentID:      w.ParentID,
			EntryID:       summaryID,
			ParentEntryID: newLeaf,
			RootParent:    newLeaf == "",
			FromEntryID:   prevLeaf,
			BranchLabel:   label,
			Name:          w.Name,
			Text:          summary,
			Message:       &msg,
		})
		newLeaf = summaryID
		active = append(active, msg)
	}
	batch = append(batch, Record{
		Kind:          "leaf",
		ParentID:      w.ParentID,
		TargetEntryID: newLeaf,
		FromEntryID:   prevLeaf,
		BranchLabel:   label,
		Name:          w.Name,
	})
	if err := w.Store.AppendBatch(w.ID, batch...); err != nil {
		return "", nil, err
	}
	w.leafID = newLeaf
	w.count = len(active)
	return newLeaf, active, nil
}
func (w *Writer) Usage(usage llm.TokenUsage) error {
	return w.Store.Append(w.ID, Record{Kind: "usage", ParentID: w.ParentID, Name: w.Name, Usage: usage})
}
func (w *Writer) Model(trace ModelTrace, usage llm.TokenUsage) error {
	return w.Store.Append(w.ID, Record{Kind: "model", ParentID: w.ParentID, Name: w.Name, Trace: &trace, Usage: usage})
}
func Messages(records []Record) []llm.ChatMessage {
	if hasTreeRecords(records) {
		return BuildTree(records).ActiveMessages()
	}
	var out []llm.ChatMessage
	for _, r := range records {
		if r.Message != nil {
			out = append(out, *r.Message)
		}
	}
	return out
}
func (w *Writer) ResumeCount(count int) {
	w.mu.Lock()
	w.count = count
	w.mu.Unlock()
}
func IsSafeName(name string) bool { return validID(strings.TrimSpace(name)) }
