package agentcore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestWriteJSONAtomicConcurrentWritersLeaveParseableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "record.json")
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(value int) {
			defer wg.Done()
			if err := writeJSONAtomic(path, map[string]int{"value": value}); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent write: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]int
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("final file is not valid JSON: %v\n%s", err, body)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != filepath.Base(path) {
			t.Fatalf("temporary file was not cleaned: %s", entry.Name())
		}
	}
}

func TestJSONStateRejectsSymlinkAndOversizeFiles(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target.json")
	if err := os.WriteFile(target, []byte(`{"secret":"outside"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.json")
	if err := os.Symlink(target, link); err == nil {
		var decoded map[string]any
		if err := readJSONFile(link, &decoded); err == nil || !strings.Contains(err.Error(), "non-symlink") {
			t.Fatalf("symlinked JSON state was read: %v", err)
		}
		if err := writeJSONAtomic(link, map[string]any{"changed": true}); err == nil || !strings.Contains(err.Error(), "non-symlink") {
			t.Fatalf("symlinked JSON state was replaced: %v", err)
		}
		body, _ := os.ReadFile(target)
		if !strings.Contains(string(body), "outside") {
			t.Fatalf("symlink target was modified: %s", body)
		}
	}

	oversize := filepath.Join(root, "oversize.json")
	file, err := os.Create(oversize)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxGenericJSONFileBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	var decoded map[string]any
	if err := readJSONFile(oversize, &decoded); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized JSON state was loaded: %v", err)
	}
}

func TestJSONStateRejectsSymlinkedAncestorDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsidePath := filepath.Join(outside, "record.json")
	if err := os.WriteFile(outsidePath, []byte(`{"source":"outside"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "state")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	var decoded map[string]any
	if err := readJSONFile(filepath.Join(link, "record.json"), &decoded); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("JSON state beneath a symlinked ancestor was read: %v", err)
	}
	if err := writeJSONAtomic(filepath.Join(link, "record.json"), map[string]any{"changed": true}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("JSON state beneath a symlinked ancestor was written: %v", err)
	}
	body, err := os.ReadFile(outsidePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"source":"outside"}` {
		t.Fatalf("outside state was modified: %s", body)
	}
}

func TestEnsurePrivateDirectoryPreservesExistingDirectoryMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix directory permission semantics")
	}
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("existing external directory mode changed: before=%#o after=%#o", before.Mode().Perm(), after.Mode().Perm())
	}
}

func TestEnsurePrivateDirectoryCreatesPrivateIntermediateDirectories(t *testing.T) {
	base := t.TempDir()
	first := filepath.Join(base, "one")
	leaf := filepath.Join(first, "two")
	if err := EnsurePrivateDirectory(leaf); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{first, leaf} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			t.Fatalf("private directory was not created: path=%s info=%v err=%v", dir, info, err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("new private directory has broad permissions: path=%s mode=%#o", dir, info.Mode().Perm())
		}
	}
}
