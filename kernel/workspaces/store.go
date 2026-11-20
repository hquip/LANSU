// Package workspaces creates private source snapshots and merges reviewed
// changes without sharing a writable working directory between child agents.
package workspaces

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
	"xbai/internal/filesystem"
	"xbai/operation"
	"xbai/review"
	"xbai/transcript"
)

type Store struct{ Root string }

func (s *Store) Acquire(id string) (func(), error) {
	if _, e := s.dir(id); e != nil {
		return nil, e
	}
	return transcript.NewStore(filepath.Join(s.Root, ".locks", "branches")).Acquire(id)
}

func (s *Store) List() ([]map[string]any, error) {
	root, e := filesystem.PrivateDir(s.Root)
	if e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		return nil, e
	}
	var out []map[string]any
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		b, e := s.Load(entry.Name())
		if e != nil {
			return nil, e
		}
		out = append(out, map[string]any{"id": b.ID, "state": b.State, "source": b.Source, "root": b.Root})
	}
	return out, nil
}

type Branch struct {
	ID, Source, Root, State string
	Base                    map[string]string
	Plan                    []Change
}
type Change struct {
	Path, Before, After, Backup string
	Deleted                     bool
	Content                     []byte
}
type Diff struct {
	ID        string
	Changes   []Change
	Conflicts []string
}

func within(root, path string) bool {
	r, e := filepath.Rel(root, path)
	return e == nil && !filepath.IsAbs(r) && r != ".." && !strings.HasPrefix(r, ".."+string(os.PathSeparator))
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (s *Store) dir(id string) (string, error) {
	if !transcript.IsSafeName(id) {
		return "", fmt.Errorf("invalid branch ID")
	}
	root, e := filesystem.PrivateDir(s.Root)
	return filepath.Join(root, id), e
}
func (s *Store) Load(id string) (Branch, error) {
	dir, e := s.dir(id)
	if e != nil {
		return Branch{}, e
	}
	var b Branch
	if _, e := os.Lstat(filepath.Join(dir, "branch.json")); e != nil {
		return b, e
	}
	e = operation.ReadJSON(filepath.Join(dir, "branch.json"), &b)
	if e == nil && (b.ID != id || b.Root != filepath.Join(dir, "workspace")) {
		e = fmt.Errorf("branch identity mismatch")
	}
	return b, e
}
func (s *Store) save(b Branch) error {
	dir, e := s.dir(b.ID)
	if e != nil {
		return e
	}
	return operation.AtomicJSON(filepath.Join(dir, "branch.json"), b)
}
func scan(ctx context.Context, root, exclude string) (map[string][]byte, error) {
	out := map[string][]byte{}
	var total int64
	e := filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if path != root && (review.IsReviewExcludedPath(rel) || d.IsDir() && (d.Name() == "node_modules" || d.Name() == "vendor" || d.Name() == ".venv" || d.Name() == "__pycache__") || exclude != "" && within(exclude, path)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("workspace snapshot refuses symlink: %s", rel)
		}
		if d.IsDir() {
			return nil
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("workspace contains special file: %s", rel)
		}
		total += st.Size()
		if st.Size() > 16<<20 || total > 128<<20 || len(out) >= 10000 {
			return fmt.Errorf("workspace snapshot exceeds limits")
		}
		canon, e := filesystem.Canonical(path)
		if e != nil || !within(root, canon) {
			return fmt.Errorf("workspace source redirects")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		out[rel] = b
		return nil
	})
	return out, e
}
func (s *Store) Create(ctx context.Context, source, id string) (Branch, error) {
	root, e := filesystem.Canonical(source)
	if e != nil {
		return Branch{}, e
	}
	dir, e := s.dir(id)
	if e != nil {
		return Branch{}, e
	}
	if _, e = os.Lstat(dir); !os.IsNotExist(e) {
		return Branch{}, fmt.Errorf("branch already exists")
	}
	files, e := scan(ctx, root, filepath.Dir(dir))
	if e != nil {
		return Branch{}, e
	}
	b := Branch{ID: id, Source: root, Root: filepath.Join(dir, "workspace"), State: "ready", Base: map[string]string{}}
	if _, e = filesystem.PrivateDir(b.Root); e != nil {
		return b, e
	}
	for path, content := range files {
		if e = writeBounded(b.Root, path, content); e != nil {
			return b, e
		}
		if e = writeBounded(filepath.Join(dir, "base"), path, content); e != nil {
			return b, e
		}
		b.Base[path] = digest(content)
		if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(path))); err == nil {
			_ = os.Chmod(filepath.Join(b.Root, filepath.FromSlash(path)), st.Mode().Perm())
		}
	}
	return b, s.save(b)
}
func readBounded(root, rel string) ([]byte, string, error) {
	p, e := safePath(root, rel)
	if e != nil {
		return nil, "", e
	}
	st, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return nil, "absent", nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() > 16<<20 {
		return nil, "", fmt.Errorf("invalid merge file %s", rel)
	}
	b, e := os.ReadFile(p)
	return b, digest(b), e
}
func safePath(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, ":") {
		return "", fmt.Errorf("invalid workspace path")
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	if !within(root, p) {
		return "", fmt.Errorf("path outside workspace")
	}
	for parent := p; within(root, parent); parent = filepath.Dir(parent) {
		if c, e := filesystem.Canonical(parent); e == nil {
			if !within(root, c) {
				return "", fmt.Errorf("workspace path redirects")
			}
			break
		}
		if parent == root {
			break
		}
	}
	return p, nil
}
func writeBounded(root, rel string, b []byte) error {
	p, e := safePath(root, rel)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	mode := os.FileMode(0600)
	if st, err := os.Stat(p); err == nil {
		mode = st.Mode().Perm()
	}
	f, e := os.CreateTemp(filepath.Dir(p), ".merge-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(mode); e != nil {
		f.Close()
		return e
	}
	_, e = f.Write(b)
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
	return os.Rename(f.Name(), p)
}
func (s *Store) Diff(ctx context.Context, id string) (Diff, error) {
	b, e := s.Load(id)
	if e != nil {
		return Diff{}, e
	}
	files, e := scan(ctx, b.Root, "")
	if e != nil {
		return Diff{}, e
	}
	d := Diff{ID: id}
	names := map[string]bool{}
	for n := range b.Base {
		names[n] = true
	}
	for n := range files {
		names[n] = true
	}
	var paths []string
	for n := range names {
		paths = append(paths, n)
	}
	sort.Strings(paths)
	for _, p := range paths {
		before := b.Base[p]
		if before == "" {
			before = "absent"
		}
		content, exists := files[p]
		after := "absent"
		if exists {
			after = digest(content)
		}
		if before != after {
			d.Changes = append(d.Changes, Change{Path: p, Before: before, After: after, Content: content, Deleted: !exists})
		}
	}
	return d, nil
}

// mergeText accepts disjoint line edits; overlapping or complex edits remain
// explicit conflicts. It never adds conflict markers to the user's source.
func mergeText(base, ours, theirs []byte) ([]byte, bool) {
	if !utf8.Valid(base) || !utf8.Valid(ours) || !utf8.Valid(theirs) || bytes.IndexByte(base, 0) >= 0 {
		return nil, false
	}
	a := strings.SplitAfter(string(base), "\n")
	o := strings.SplitAfter(string(ours), "\n")
	t := strings.SplitAfter(string(theirs), "\n")
	type edit struct {
		start, end int
		body       []string
	}
	change := func(v []string) edit {
		start := 0
		for start < len(a) && start < len(v) && a[start] == v[start] {
			start++
		}
		end, last := len(a), len(v)
		for end > start && last > start && a[end-1] == v[last-1] {
			end--
			last--
		}
		return edit{start, end, v[start:last]}
	}
	x, y := change(o), change(t)
	if x.start > y.start {
		x, y = y, x
	}
	if x.end > y.start || x.start == y.start {
		return nil, false
	}
	var out []string
	out = append(out, a[:x.start]...)
	out = append(out, x.body...)
	out = append(out, a[x.end:y.start]...)
	out = append(out, y.body...)
	out = append(out, a[y.end:]...)
	return []byte(strings.Join(out, "")), true
}
func (s *Store) Merge(ctx context.Context, id string) (Diff, error) {
	return s.MergeExpected(ctx, id, nil)
}
func (s *Store) MergeExpected(ctx context.Context, id string, expected []Change) (Diff, error) {
	branchLease, e := s.Acquire(id)
	if e != nil {
		return Diff{}, fmt.Errorf("workspace is still active: %w", e)
	}
	defer branchLease()
	b, e := s.Load(id)
	if e != nil {
		return Diff{}, e
	}
	lease, e := transcript.NewStore(filepath.Join(s.Root, ".locks")).Acquire(digest([]byte(b.Source)))
	if e != nil {
		return Diff{}, e
	}
	defer lease()
	if b.State != "ready" {
		return Diff{}, fmt.Errorf("branch is %s", b.State)
	}
	d, e := s.Diff(ctx, id)
	if e != nil {
		return d, e
	}
	if expected != nil {
		if len(expected) != len(d.Changes) {
			return d, fmt.Errorf("child diff changed after approval")
		}
		for i, c := range expected {
			if c.Path != d.Changes[i].Path || c.After != d.Changes[i].After {
				return d, fmt.Errorf("child diff changed after approval")
			}
		}
	}
	dir, _ := s.dir(id)
	for i := range d.Changes {
		c := &d.Changes[i]
		current, currentHash, e := readBounded(b.Source, c.Path)
		if e != nil {
			return d, e
		}
		if currentHash == c.After {
			c.Before = currentHash
			continue
		}
		if currentHash != c.Before {
			base, _, err := readBounded(filepath.Join(dir, "base"), c.Path)
			if err != nil {
				return d, err
			}
			merged, ok := mergeText(base, current, c.Content)
			if c.Deleted || c.Before == "absent" || currentHash == "absent" || !ok {
				d.Conflicts = append(d.Conflicts, c.Path)
				continue
			}
			c.Content = merged
			c.After = digest(merged)
		}
		c.Before = currentHash
		c.Backup = c.Path
		if currentHash != "absent" {
			if e = writeBounded(filepath.Join(dir, "backup"), c.Path, current); e != nil {
				return d, e
			}
		}
	}
	if len(d.Conflicts) > 0 {
		return d, fmt.Errorf("workspace merge conflicts; parent files were not changed")
	}
	size := 0
	for _, c := range d.Changes {
		size += len(c.Content)
	}
	if size > 8<<20 {
		return d, fmt.Errorf("merge changes exceed 8 MiB journal limit")
	}
	b.Plan = d.Changes
	b.State = "merging"
	if e = s.save(b); e != nil {
		return d, e
	}
	for _, c := range b.Plan {
		if e = ctx.Err(); e != nil {
			return d, e
		}
		_, hash, err := readBounded(b.Source, c.Path)
		if err != nil {
			return d, err
		}
		if hash == c.After {
			continue
		}
		if hash != c.Before {
			return d, fmt.Errorf("parent changed during merge; rollback or reconcile branch %s", id)
		}
		p, err := safePath(b.Source, c.Path)
		if err != nil {
			return d, err
		}
		if c.Deleted {
			err = os.Remove(p)
		} else {
			err = writeBounded(b.Source, c.Path, c.Content)
		}
		if err != nil {
			return d, err
		}
	}
	b.State = "merged"
	return d, s.save(b)
}
func (s *Store) Rollback(ctx context.Context, id string) error {
	branchLease, e := s.Acquire(id)
	if e != nil {
		return fmt.Errorf("workspace is still active: %w", e)
	}
	defer branchLease()
	b, e := s.Load(id)
	if e != nil {
		return e
	}
	lease, e := transcript.NewStore(filepath.Join(s.Root, ".locks")).Acquire(digest([]byte(b.Source)))
	if e != nil {
		return e
	}
	defer lease()
	if b.State != "merging" && b.State != "merged" {
		return fmt.Errorf("branch has no merge to roll back")
	}
	dir, _ := s.dir(id)
	for _, c := range b.Plan {
		_, hash, e := readBounded(b.Source, c.Path)
		if e != nil {
			return e
		}
		if hash != c.Before && hash != c.After {
			return fmt.Errorf("parent changed after merge: %s; rollback refused", c.Path)
		}
	}
	for _, c := range b.Plan {
		if e = ctx.Err(); e != nil {
			return e
		}
		_, hash, e := readBounded(b.Source, c.Path)
		if e != nil {
			return e
		}
		if hash == c.Before {
			continue
		}
		if hash != c.After {
			return fmt.Errorf("parent changed during rollback: %s; rollback stopped", c.Path)
		}
		if c.Before == "absent" {
			p, e := safePath(b.Source, c.Path)
			if e != nil {
				return e
			}
			if e = os.Remove(p); e != nil {
				return e
			}
		} else {
			data, _, e := readBounded(filepath.Join(dir, "backup"), c.Backup)
			if e != nil {
				return e
			}
			if e = writeBounded(b.Source, c.Path, data); e != nil {
				return e
			}
		}
	}
	b.State = "rolled_back"
	return s.save(b)
}
