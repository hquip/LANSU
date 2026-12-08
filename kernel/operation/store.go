// Package operation is a write-ahead journal for tool side effects. Unknown
// outcomes require explicit reconciliation; they are never blindly replayed.
package operation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"xbai/internal/filesystem"
	"xbai/llm"
	"xbai/permission"
	"xbai/transcript"
)

var ErrUncertain = errors.New("previous tool outcome is uncertain; reconcile it before continuing")
var ErrStateFileChanged = errors.New("state file changed while opening")

type Record struct {
	Session, Call, Tool, Fingerprint, State, Output, Error string
	Updated                                                time.Time
}
type Store struct{ Root string }

func key(session, call string) string {
	h := sha256.Sum256([]byte(session + "\x00" + call))
	return hex.EncodeToString(h[:])
}
func (s *Store) path(session, call string) string {
	return filepath.Join(s.Root, key(session, call)+".json")
}
func AtomicJSON(path string, v any) error {
	dir, e := filesystem.PrivateDir(filepath.Dir(path))
	if e != nil {
		return e
	}
	if st, e := os.Lstat(path); e == nil && (!st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("state path must be a regular file")
	}
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".state-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func ReadJSON(path string, v any) error {
	if _, e := filesystem.PrivateDir(filepath.Dir(path)); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() > 16<<20 {
		return fmt.Errorf("invalid state file")
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil {
		return e
	}
	if !os.SameFile(st, after) {
		return ErrStateFileChanged
	}
	return json.NewDecoder(f).Decode(v)
}
func (s *Store) lock(id string) (func(), error) {
	return transcript.NewStore(filepath.Join(s.Root, ".locks")).Acquire(id)
}
func (s *Store) Begin(session, call, name, args, scopeDigest string) (string, error, bool) {
	unlock, e := s.lock(key(session, call))
	if e != nil {
		return "", e, false
	}
	defer unlock()
	h := sha256.Sum256([]byte(name + "\x00" + args + "\x00" + scopeDigest))
	fingerprint := hex.EncodeToString(h[:])
	var r Record
	e = ReadJSON(s.path(session, call), &r)
	if e == nil {
		if r.Fingerprint != fingerprint {
			return "", fmt.Errorf("tool call ID reused with different arguments or scope"), false
		}
		switch r.State {
		case "completed":
			if r.Error != "" {
				return r.Output, errors.New(r.Error), true
			}
			return r.Output, nil, true
		case "retry_authorized":
		default:
			return "", ErrUncertain, false
		}
	} else if !os.IsNotExist(e) {
		return "", e, false
	}
	r = Record{Session: session, Call: call, Tool: name, Fingerprint: fingerprint, State: "started", Updated: time.Now().UTC()}
	if e = AtomicJSON(s.path(session, call), r); e != nil {
		return "", e, false
	}
	return "", nil, false
}
func (s *Store) Finish(session, call, out string, runErr error) error {
	unlock, e := s.lock(key(session, call))
	if e != nil {
		return e
	}
	defer unlock()
	var r Record
	if e = ReadJSON(s.path(session, call), &r); e != nil {
		return e
	}
	if r.State != "started" {
		return fmt.Errorf("tool operation was not started")
	}
	r.Output = llm.ClampText(permission.RedactText(out), 1<<20)
	r.State = "completed"
	if runErr != nil {
		r.Error = permission.RedactText(runErr.Error())
		r.State = "uncertain"
	}
	r.Updated = time.Now().UTC()
	return AtomicJSON(s.path(session, call), r)
}
func (s *Store) List() ([]Record, error) {
	if _, e := filesystem.PrivateDir(s.Root); e != nil {
		return nil, e
	}
	paths, e := filepath.Glob(filepath.Join(s.Root, "*.json"))
	if e != nil {
		return nil, e
	}
	if len(paths) > 100000 {
		return nil, fmt.Errorf("operation journal limit exceeded")
	}
	var rows []Record
	for _, p := range paths {
		var r Record
		if e = ReadJSON(p, &r); e != nil {
			return nil, e
		}
		rows = append(rows, r)
	}
	return rows, nil
}
func (s *Store) Pending() bool {
	rows, e := s.List()
	if e != nil {
		return true
	}
	for _, r := range rows {
		if r.State == "started" || r.State == "uncertain" {
			return true
		}
	}
	return false
}
func (s *Store) Uncertain() bool {
	rows, e := s.List()
	if e != nil {
		return true
	}
	for _, r := range rows {
		if r.State == "uncertain" {
			return true
		}
	}
	return false
}
func (s *Store) PendingSession(session string) bool {
	rows, e := s.List()
	if e != nil {
		return true
	}
	for _, r := range rows {
		if r.Session == session && (r.State == "started" || r.State == "uncertain") {
			return true
		}
	}
	return false
}
func ScopeDigest(scope any) string {
	b, _ := json.Marshal(scope)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (s *Store) RecoverMessages(session string, messages []llm.ChatMessage, scope any, safeRead ...func(string, string) bool) ([]llm.ChatMessage, error) {
	out := llm.CloneMessages(messages)
	pending := map[string]llm.ToolCall{}
	var order []string
	for _, m := range out {
		if m.Role == "assistant" {
			for _, c := range m.ToolCalls {
				pending[c.ID] = c
				order = append(order, c.ID)
			}
		}
		if m.Role == "tool" {
			delete(pending, m.ToolCallID)
		}
	}
	for _, id := range order {
		c, ok := pending[id]
		if !ok {
			continue
		}
		delete(pending, id)
		var r Record
		e := ReadJSON(s.path(session, id), &r)
		if os.IsNotExist(e) {
			if len(safeRead) > 0 && safeRead[0](c.Name, c.Arguments) {
				out = append(out, llm.ChatMessage{Role: "tool", ToolCallID: id, Content: "Read interrupted before its result was saved. Request the read again if needed."})
				continue
			}
			h := sha256.Sum256([]byte(c.Name + "\x00" + c.Arguments + "\x00" + ScopeDigest(scope)))
			r = Record{Session: session, Call: id, Tool: c.Name, Fingerprint: hex.EncodeToString(h[:]), State: "uncertain", Updated: time.Now().UTC()}
			if e = AtomicJSON(s.path(session, id), r); e != nil {
				return nil, e
			}
		} else if e != nil {
			return nil, e
		}
		switch r.State {
		case "completed":
			text := r.Output
			if r.Error != "" {
				text = "error: " + r.Error
			}
			out = append(out, llm.ChatMessage{Role: "tool", ToolCallID: id, Content: text})
		case "retry_authorized":
			out = append(out, llm.ChatMessage{Role: "tool", ToolCallID: id, Content: "Previous operation was explicitly reconciled as not executed. Re-evaluate whether to request it again."})
		default:
			return nil, ErrUncertain
		}
	}
	return out, nil
}
func (s *Store) Reconcile(session, call, status, result string) error {
	unlock, e := s.lock(key(session, call))
	if e != nil {
		return e
	}
	defer unlock()
	var r Record
	if e = ReadJSON(s.path(session, call), &r); e != nil {
		return e
	}
	if r.State != "started" && r.State != "uncertain" {
		return fmt.Errorf("only uncertain operations may be reconciled")
	}
	switch status {
	case "completed":
		r.State = "completed"
		r.Output = permission.RedactText(result)
		r.Error = ""
	case "not-executed":
		r.State = "retry_authorized"
		r.Output = ""
		r.Error = ""
	default:
		return fmt.Errorf("status must be completed or not-executed")
	}
	r.Updated = time.Now().UTC()
	return AtomicJSON(s.path(session, call), r)
}
