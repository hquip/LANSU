package cliapp

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUIPrefsRoundTripAndDegradesGracefully(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".agent", "prefs.json")

	// A missing file is not an error: it yields the compact default.
	if loadUIPrefs(path).VerboseSteps {
		t.Fatal("missing prefs should default to compact")
	}

	// saveUIPrefs creates the parent directory and round-trips the value.
	if err := saveUIPrefs(path, uiPrefs{VerboseSteps: true}); err != nil {
		t.Fatal(err)
	}
	if !loadUIPrefs(path).VerboseSteps {
		t.Fatal("round-trip lost the stored value")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("prefs file was not written: %v", err)
	}

	// Corrupt JSON degrades to the default rather than failing the caller.
	if err := os.WriteFile(path, []byte("not json at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	if loadUIPrefs(path).VerboseSteps {
		t.Fatal("corrupt prefs should fall back to the compact default")
	}
}

func TestUIPrefsPathUsesAgentHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	path, err := uiPrefsPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".agent", "prefs.json"); path != want {
		t.Fatalf("uiPrefsPath = %q, want %q", path, want)
	}
}

func TestEnsureVerbosePrefFoldsFlagAndLoadsOnce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, ".agent", "prefs.json")
	if err := saveUIPrefs(path, uiPrefs{VerboseSteps: false}); err != nil {
		t.Fatal(err)
	}

	// A command-line --verbose wins over a stored compact default...
	app := &App{}
	app.ensureVerbosePref(&flags{verbose: true})
	if !app.verboseSteps {
		t.Fatal("--verbose should force verbose on")
	}
	// ...but is deliberately not written back as the new global default.
	if loadUIPrefs(path).VerboseSteps {
		t.Fatal("a one-off --verbose must not rewrite the stored default")
	}

	// The load is one-shot: a later call must not re-read or be overridden by a
	// different flag value.
	if err := saveUIPrefs(path, uiPrefs{VerboseSteps: true}); err != nil {
		t.Fatal(err)
	}
	other := &App{}
	other.ensureVerbosePref(&flags{})
	if !other.verboseSteps {
		t.Fatal("a stored verbose=true default should load")
	}
	other.ensureVerbosePref(&flags{verbose: false})
	if !other.verboseSteps {
		t.Fatal("ensureVerbosePref must load exactly once")
	}
}

func TestSetVerboseStepsPersistsGlobally(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, ".agent", "prefs.json")

	app := &App{}
	app.setVerboseSteps(true)
	if !app.verboseSteps || !loadUIPrefs(path).VerboseSteps {
		t.Fatal("setVerboseSteps(true) did not persist globally")
	}
	app.setVerboseSteps(false)
	if app.verboseSteps || loadUIPrefs(path).VerboseSteps {
		t.Fatal("setVerboseSteps(false) did not persist globally")
	}
}

func TestUIHistoryRoundTripAndBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".agent", "history.json")
	entries := make([]string, maxUIHistoryEntries+7)
	for i := range entries {
		entries[i] = fmt.Sprintf("prompt-%03d", i)
	}
	if err := saveUIHistory(path, entries); err != nil {
		t.Fatal(err)
	}
	got := loadUIHistory(path)
	if len(got) != maxUIHistoryEntries || got[0] != "prompt-007" || got[len(got)-1] != "prompt-206" {
		t.Fatalf("bounded history = %#v", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("history permissions = %o, expected private", info.Mode().Perm())
	}
}

func TestUIHistoryLoadRemovesTerminalControls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	if err := os.WriteFile(path, []byte(`{"entries":["safe\u001b[31m\nnext"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadUIHistory(path)
	if len(got) != 1 || got[0] != "safe[31m\nnext" {
		t.Fatalf("sanitized history = %#v", got)
	}
}

func TestUIHistoryRedactsCredentialLikePrompts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	if err := saveUIHistory(path, []string{`run with token=history-secret and password=another-secret`}); err != nil {
		t.Fatal(err)
	}
	got := loadUIHistory(path)
	if len(got) != 1 || strings.Contains(got[0], "history-secret") || strings.Contains(got[0], "another-secret") {
		t.Fatalf("history retained secrets: %#v", got)
	}
}
