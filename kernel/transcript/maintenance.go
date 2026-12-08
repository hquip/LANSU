package transcript

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"xbai/internal/filesystem"
)

var ErrTornTail = errors.New("transcript has an uncommitted final line; use explicit tail repair")

func (s *Store) diskLease(id, kind string) (func(), error) {
	root, e := filesystem.PrivateDir(s.Root)
	if e != nil {
		return nil, e
	}
	p := filepath.Join(root, ".lock-"+kind+"-"+id)
	if st, e := os.Lstat(p); e == nil && (!st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
		return nil, fmt.Errorf("invalid transcript lock")
	}
	f, e := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	unlock, e := lockFile(f)
	if e != nil {
		f.Close()
		return nil, fmt.Errorf("transcript is in use: %w", e)
	}
	var once sync.Once
	return func() { once.Do(func() { unlock(); f.Close() }) }, nil
}

func (s *Store) segmentPaths(id string) ([]string, error) {
	root, e := filesystem.PrivateDir(s.Root)
	if e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		return nil, e
	}
	prefix := "session-" + id + ".part-"
	archives := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		raw := strings.TrimSuffix(name, ".gz")
		if !strings.HasSuffix(raw, ".jsonl") {
			continue
		}
		if _, exists := archives[raw]; !exists || raw == name {
			archives[raw] = name
		}
	}
	if len(archives) > 128 {
		return nil, fmt.Errorf("too many transcript segments")
	}
	paths := make([]string, 0, len(archives)+1)
	for _, name := range archives {
		paths = append(paths, filepath.Join(root, name))
	}
	sort.Strings(paths)
	paths = append(paths, filepath.Join(root, "session-"+id+".jsonl"))
	return paths, nil
}
func statPrivate(path string, max int64) (os.FileInfo, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() > max {
		return nil, fmt.Errorf("invalid transcript file")
	}
	return st, nil
}
func openPrivate(path string, st os.FileInfo) (*os.File, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	opened, e := f.Stat()
	if e != nil || !os.SameFile(st, opened) {
		f.Close()
		return nil, fmt.Errorf("transcript changed while opening")
	}
	return f, nil
}
func segmentSize(path string) (int64, error) {
	st, err := statPrivate(path, maxTranscriptBytes)
	if os.IsNotExist(err) && strings.HasSuffix(path, ".jsonl") {
		path += ".gz"
		st, err = statPrivate(path, maxTranscriptBytes)
	}
	if err != nil {
		return 0, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return st.Size(), nil
	}
	const minGzipMemberBytes = 10 + 2 + 8 // Header, empty deflate stream, trailer.
	if st.Size() < minGzipMemberBytes {
		return 0, fmt.Errorf("invalid transcript file")
	}
	f, err := openPrivate(path, st)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var isize [4]byte
	if _, err := f.ReadAt(isize[:], st.Size()-int64(len(isize))); err != nil {
		return 0, err
	}
	size := int64(binary.LittleEndian.Uint32(isize[:]))
	if size > maxTranscriptBytes {
		return 0, fmt.Errorf("invalid transcript file")
	}
	return size, nil
}
func readPrivate(path string, max int64) ([]byte, error) {
	st, e := statPrivate(path, max)
	if e != nil {
		return nil, e
	}
	f, e := openPrivate(path, st)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		b, err := io.ReadAll(io.LimitReader(gz, max+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > max {
			return nil, fmt.Errorf("invalid transcript file")
		}
		return b, nil
	}
	b := make([]byte, st.Size())
	n, e := f.ReadAt(b, 0)
	if n != len(b) && e != nil {
		return nil, e
	}
	return b, nil
}
func validateLines(b []byte, id, parent string) ([]Record, error) {
	var out []Record
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte{'\n'}), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		if len(line) > 8<<20 {
			return nil, fmt.Errorf("transcript record too large")
		}
		var r Record
		if e := json.Unmarshal(line, &r); e != nil {
			return nil, fmt.Errorf("corrupt committed transcript record: %w", e)
		}
		if r.SessionID != id || r.ParentID != parent {
			return nil, fmt.Errorf("transcript belongs to another parent session")
		}
		out = append(out, r)
	}
	return out, nil
}

type RepairResult struct {
	SessionID     string `json:"session_id"`
	DroppedBytes  int    `json:"dropped_bytes"`
	AppendNewline bool   `json:"append_newline"`
	Applied       bool   `json:"applied"`
	Backup        string `json:"backup,omitempty"`
}

func (s *Store) RepairTail(id, parent string, apply bool) (RepairResult, error) {
	r := RepairResult{SessionID: id}
	if !validID(id) {
		return r, fmt.Errorf("invalid session ID")
	}
	release, e := s.Acquire(id)
	if e != nil {
		return r, e
	}
	defer release()
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, e := s.diskLease(id, "append")
	if e != nil {
		return r, e
	}
	defer unlock()
	paths, e := s.segmentPaths(id)
	if e != nil {
		return r, e
	}
	for _, path := range paths[:len(paths)-1] {
		b, e := readPrivate(path, maxTranscriptBytes)
		if e != nil {
			return r, e
		}
		if len(b) > 0 && b[len(b)-1] != '\n' {
			return r, fmt.Errorf("archived transcript segment is torn")
		}
		if _, e = validateLines(b, id, parent); e != nil {
			return r, e
		}
	}
	path := paths[len(paths)-1]
	b, e := readPrivate(path, maxTranscriptBytes)
	if e != nil {
		return r, e
	}
	if len(b) == 0 || b[len(b)-1] == '\n' {
		_, e = validateLines(b, id, parent)
		return r, e
	}
	last := bytes.LastIndexByte(b, '\n') + 1
	if _, e = validateLines(b[:last], id, parent); e != nil {
		return r, e
	}
	repaired := append([]byte(nil), b[:last]...)
	if json.Valid(b[last:]) {
		if _, e = validateLines(b[last:], id, parent); e != nil {
			return r, e
		}
		r.AppendNewline = true
		repaired = append(append([]byte(nil), b...), '\n')
	} else {
		r.DroppedBytes = len(b) - last
	}
	if !apply {
		return r, nil
	}
	r.Backup = path + ".repair-" + time.Now().UTC().Format("20060102T150405.000000000") + ".bak"
	f, e := os.OpenFile(r.Backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return r, e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return r, e
	}
	if ce != nil {
		return r, ce
	}
	tmp, e := os.CreateTemp(filepath.Dir(path), ".repair-*")
	if e != nil {
		return r, e
	}
	defer os.Remove(tmp.Name())
	_ = tmp.Chmod(0600)
	_, e = tmp.Write(repaired)
	if e == nil {
		e = tmp.Sync()
	}
	ce = tmp.Close()
	if e != nil {
		return r, e
	}
	if ce != nil {
		return r, ce
	}
	if e = os.Rename(tmp.Name(), path); e != nil {
		return r, e
	}
	r.Applied = true
	return r, nil
}

type RetentionPolicy struct {
	TTL      time.Duration
	MaxBytes int64
	KeepIDs  []string
}
type RetentionResult struct {
	SessionID string `json:"session_id"`
	Bytes     int64  `json:"bytes"`
	Applied   bool   `json:"applied"`
}

// Prune considers only completed independent sessions. Referenced/parent-owned
// child transcripts are retained, as are active sessions and explicit KeepIDs.
// Output archives, evidence, main-session JSON and repair backups are untouched.
func (s *Store) Prune(p RetentionPolicy, apply bool) ([]RetentionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, e := filesystem.PrivateDir(s.Root)
	if e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		return nil, e
	}
	keep := map[string]bool{}
	for _, id := range p.KeepIDs {
		keep[id] = true
	}
	type candidate struct {
		id                string
		paths             []string
		size              int64
		time              time.Time
		done, independent bool
	}
	var candidates []candidate
	var total int64
	for _, entry := range entries {
		base := entry.Name()
		if !strings.HasPrefix(base, "session-") || !strings.HasSuffix(base, ".jsonl") || strings.Contains(base, ".part-") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(base, "session-"), ".jsonl")
		if !validID(id) {
			continue
		}
		paths, e := s.segmentPaths(id)
		if e != nil {
			return nil, e
		}
		c := candidate{id: id, paths: paths, independent: true}
		for _, segment := range paths {
			b, e := readPrivate(segment, maxTranscriptBytes)
			if os.IsNotExist(e) && segment == paths[len(paths)-1] && len(paths) > 1 {
				continue
			}
			if e != nil {
				return nil, e
			}
			st, _ := os.Stat(segment)
			c.size += int64(len(b))
			if st.ModTime().After(c.time) {
				c.time = st.ModTime()
			}
			if len(b) > 0 && b[len(b)-1] != '\n' {
				c.independent = false
				continue
			}
			for _, line := range bytes.Split(b, []byte{'\n'}) {
				if len(line) == 0 {
					continue
				}
				var r Record
				if json.Unmarshal(line, &r) != nil || r.SessionID != id {
					c.independent = false
					continue
				}
				if r.ParentID != "" {
					c.independent = false
					keep[r.ParentID] = true
				}
				for _, ref := range r.References {
					keep[ref] = true
				}
				if r.Kind == "start" {
					c.done = false
				}
				if r.Kind == "end" {
					c.done = true
				}
			}
		}
		total += c.size
		candidates = append(candidates, c)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].time.Before(candidates[j].time) })
	var out []RetentionResult
	for _, c := range candidates {
		if keep[c.id] || s.active[c.id] || !c.done || !c.independent {
			continue
		}
		if !(p.TTL > 0 && time.Since(c.time) > p.TTL || p.MaxBytes > 0 && total > p.MaxBytes) {
			continue
		}
		sessionUnlock, e := s.diskLease(c.id, "session")
		if e != nil {
			continue
		}
		appendUnlock, e := s.diskLease(c.id, "append")
		if e != nil {
			sessionUnlock()
			continue
		}
		r := RetentionResult{SessionID: c.id, Bytes: c.size}
		if apply {
			for _, path := range c.paths {
				if e = os.Remove(path); e != nil && !os.IsNotExist(e) {
					appendUnlock()
					sessionUnlock()
					return out, e
				}
			}
			r.Applied = true
		}
		appendUnlock()
		sessionUnlock()
		total -= c.size
		out = append(out, r)
	}
	return out, nil
}
