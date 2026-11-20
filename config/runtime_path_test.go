package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRelocateRuntimePath(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "new", "data")
	tail := filepath.Join("runtime", "recon", "venv", "python")
	current := filepath.Join(dataDir, tail)
	if err := os.MkdirAll(filepath.Dir(current), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(base, "old", "data", tail)
	if got := RelocateRuntimePath(dataDir, old); got != current {
		t.Fatalf("missing old runtime was not relocated: %s", got)
	}
	if err := os.MkdirAll(filepath.Dir(old), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("explicit valid path"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := RelocateRuntimePath(dataDir, old); got != old {
		t.Fatal("an existing explicit interpreter was replaced")
	}
	missing := filepath.Join(base, "old", "data", "runtime", "recon", "missing")
	if got := RelocateRuntimePath(dataDir, missing); got != missing {
		t.Fatal("nonexistent replacement was accepted")
	}
}
