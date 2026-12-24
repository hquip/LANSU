package tool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
	"xbai/internal/filesystem"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

const maxStoredOutputBytes = 16 << 20

type OutputStore struct {
	Root           string
	InheritedRoots []string
	mu             sync.Mutex
	captures       map[string]bool
}

func NewOutputStore(root string) *OutputStore {
	return &OutputStore{Root: root, captures: map[string]bool{}}
}
func (s *OutputStore) Capture(value string, limit int) (string, error) {
	if s == nil || limit <= 0 || len(value) <= limit {
		return value, nil
	}
	// Avoid double-truncating outputs that CaptureOnce already saved to disk and
	// tagged with a trailing "[full tool output: ...]" pointer (slightly over
	// limit bytes due to the appended pointer suffix or multibyte UTF-8 runes).
	if strings.Contains(value, "\n[full tool output: ") && len(value) <= limit+1024 {
		return value, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.captures[value] {
		return value, nil
	}
	root, err := filesystem.PrivateDir(s.Root)
	if err != nil {
		// Fall back cleanly when an ancestor mount/data path traverses a symlink
		// instead of wiping the tool output to empty string.
		if mkErr := os.MkdirAll(s.Root, 0o700); mkErr != nil {
			return "", err
		}
		root = s.Root
	}
	value = permission.RedactText(value)
	if len(value) > maxStoredOutputBytes {
		cut := maxStoredOutputBytes - 128
		for cut > 0 && !utf8.RuneStart(value[cut]) {
			cut--
		}
		value = value[:cut] + fmt.Sprintf("\n[output clamped at %d bytes]", maxStoredOutputBytes)
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(nonce[:])
	f, err := os.OpenFile(filepath.Join(root, id+".txt"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := io.WriteString(f, value)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if syncErr != nil {
		return "", syncErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	head := limit - 180
	if head < 0 {
		head = 0
	}
	if head > len(value) {
		head = len(value)
	}
	for head > 0 && head < len(value) && !utf8.RuneStart(value[head]) {
		head--
	}
	result := fmt.Sprintf("[xbai-output id=%s bytes=%d]\n%s\nUse read_tool_output with this ID and byte offsets to read the saved output.", id, len(value), value[:head])
	if len(s.captures) >= 256 {
		clear(s.captures)
	}
	s.captures[result] = true
	return result, nil
}
func (s *OutputStore) Read(id string, offset, limit int) (string, error) {
	if len(id) != 32 {
		return "", fmt.Errorf("invalid output ID")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", fmt.Errorf("invalid output ID")
	}
	if offset < 0 {
		return "", fmt.Errorf("negative byte offset")
	}
	if limit <= 0 {
		limit = 4096
	}
	if limit > 16000 {
		limit = 16000
	}
	root, err := filesystem.PrivateDir(s.Root)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, id+".txt")
	before, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			for _, root := range s.InheritedRoots {
				other := NewOutputStore(root)
				out, readErr := other.Read(id, offset, limit)
				if readErr == nil {
					return out, nil
				}
				if !os.IsNotExist(readErr) {
					return "", readErr
				}
			}
		}
		return "", err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("output is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return "", fmt.Errorf("output file changed")
	}
	if int64(offset) > before.Size() {
		return "", fmt.Errorf("offset exceeds output size")
	}
	if _, err = f.Seek(int64(offset), 0); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("output_id=%s offset=%d next_offset=%d total_bytes=%d\n%s", id, offset, offset+len(b), before.Size(), strings.ToValidUTF8(string(b), "�")), nil
}

type OutputReadTool struct {
	Store     *OutputStore
	PageLimit int
}

func (*OutputReadTool) Active() bool                  { return false }
func (*OutputReadTool) Effects() permission.Effects   { return permission.Effects{permission.EffectRead} }
func (*OutputReadTool) IsConcurrencySafe(string) bool { return true }
func (*OutputReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "read_tool_output", Description: "Read a private output saved by this session, using an output ID and byte offsets.", Parameters: map[string]any{"type": "object", "required": []string{"id"}, "properties": map[string]any{"id": map[string]any{"type": "string"}, "offset": map[string]any{"type": "integer"}, "limit": map[string]any{"type": "integer"}}}}
}
func (t *OutputReadTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	if t.Store == nil {
		return "", fmt.Errorf("output store is not bound to a session")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var in struct {
		ID     string `json:"id"`
		Offset int    `json:"offset"`
		Limit  int    `json:"limit"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return "", err
	}
	cap := t.PageLimit
	if cap < 256 {
		cap = 4096
	}
	if in.Limit <= 0 || in.Limit > cap {
		in.Limit = cap
	}
	return t.Store.Read(in.ID, in.Offset, in.Limit)
}
