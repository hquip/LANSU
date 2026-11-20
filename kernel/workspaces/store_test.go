package workspaces

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func put(t *testing.T, root, path, body string) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, path), []byte(body), 0600); e != nil {
		t.Fatal(e)
	}
}
func content(t *testing.T, root, path string) string {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(root, path))
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func TestChildCopiesDisjointMergeConflictAndRollback(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	put(t, parent, "a.txt", "one\ntwo\nthree\nfour\n")
	put(t, parent, "b.txt", "original")
	s := &Store{Root: t.TempDir()}
	one, e := s.Create(ctx, parent, "one")
	if e != nil {
		t.Fatal(e)
	}
	two, e := s.Create(ctx, parent, "two")
	if e != nil {
		t.Fatal(e)
	}
	put(t, one.Root, "a.txt", "ONE\ntwo\nthree\nfour\n")
	put(t, two.Root, "a.txt", "one\ntwo\nthree\nFOUR\n")
	if content(t, parent, "a.txt") != "one\ntwo\nthree\nfour\n" {
		t.Fatal("child modified parent directly")
	}
	if _, e = s.Merge(ctx, "one"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Merge(ctx, "two"); e != nil {
		t.Fatal(e)
	}
	if content(t, parent, "a.txt") != "ONE\ntwo\nthree\nFOUR\n" {
		t.Fatal("disjoint edits did not merge")
	}
	if e = s.Rollback(ctx, "two"); e != nil {
		t.Fatal(e)
	}
	if content(t, parent, "a.txt") != "ONE\ntwo\nthree\nfour\n" {
		t.Fatal("rollback lost another child's edit")
	}
	conflict, _ := s.Create(ctx, parent, "conflict")
	put(t, conflict.Root, "a.txt", "child conflict")
	put(t, conflict.Root, "b.txt", "would change")
	put(t, parent, "a.txt", "parent conflict")
	if _, e = s.Merge(ctx, "conflict"); e == nil {
		t.Fatal("overlap merged blindly")
	}
	if content(t, parent, "b.txt") != "original" {
		t.Fatal("conflicting merge applied a partial change")
	}
}
func TestRollbackRefusesLaterUserEdits(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	put(t, parent, "a", "base")
	s := &Store{Root: t.TempDir()}
	b, _ := s.Create(ctx, parent, "branch")
	put(t, b.Root, "a", "child")
	if _, e := s.Merge(ctx, b.ID); e != nil {
		t.Fatal(e)
	}
	put(t, parent, "a", "new user work")
	if e := s.Rollback(ctx, b.ID); e == nil {
		t.Fatal("rollback overwrote user work")
	}
	if content(t, parent, "a") != "new user work" {
		t.Fatal("user edit lost")
	}
}
