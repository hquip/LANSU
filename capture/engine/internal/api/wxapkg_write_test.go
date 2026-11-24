package api

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWxWriteFileHandlesCaseAndDuplicateCollisions(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	first, err := wxWriteFileUnique(root, "/@babel/runtime/helpers/arrayIncludes.js", []byte("one"))
	if err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	if first != "/@babel/runtime/helpers/arrayIncludes.js" {
		t.Fatalf("unexpected first path: %q", first)
	}

	// Collides on Windows case-insensitive NTFS and also on exact duplicate paths.
	second, err := wxWriteFileUnique(root, "/@babel/runtime/helpers/Arrayincludes.js", []byte("two"))
	if err != nil {
		t.Fatalf("case-colliding write should disambiguate, got error: %v", err)
	}
	exactDup, err := wxWriteFileUnique(root, "/@babel/runtime/helpers/arrayIncludes.js", []byte("three"))
	if err != nil {
		t.Fatalf("exact duplicate write should disambiguate, got error: %v", err)
	}
	if exactDup == first {
		t.Fatalf("duplicate path was not disambiguated: %q", exactDup)
	}

	// Ensure all files are readable inside dir and path traversal is still blocked.
	for _, rel := range []string{first, second, exactDup} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel[1:]))); err != nil {
			t.Fatalf("written file %q missing on disk: %v", rel, err)
		}
	}
	if _, err := wxWriteFileUnique(root, "../escape.js", []byte("bad")); err == nil {
		t.Fatalf("expected path traversal to be rejected")
	}
}
