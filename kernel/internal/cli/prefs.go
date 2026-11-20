package cliapp

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	policy "xbai/permission"
)

const maxUIHistoryEntries = 200
const maxUIHistoryBytes = 2 << 20

type uiHistoryFile struct {
	Entries []string `json:"entries"`
}

// uiPrefs holds interactive UI preferences persisted globally — per user, not
// per workspace. Storing them under ~/.agent/prefs.json means a preference set
// once (for example the Ctrl+O step verbosity) applies to every project.
type uiPrefs struct {
	VerboseSteps bool `json:"verbose_steps"`
}

// uiPrefsPath returns the global preferences file path. It reuses the same
// ~/.agent home convention already used for config.yaml and the skill library,
// so the preference is genuinely global rather than tied to one project's
// .agent/data directory.
func uiPrefsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".agent", "prefs.json"), nil
}

func uiHistoryPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".agent", "history.json"), nil
}

func loadUIHistory(path string) []string {
	handle, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer handle.Close()
	data, err := io.ReadAll(io.LimitReader(handle, maxUIHistoryBytes+1))
	if err != nil || len(data) > maxUIHistoryBytes {
		return nil
	}
	var history uiHistoryFile
	if json.Unmarshal(data, &history) != nil {
		return nil
	}
	entries := make([]string, 0, len(history.Entries))
	for _, entry := range history.Entries {
		entry = string(normalizeInteractivePaste(entry))
		entry = policy.RedactText(entry)
		if entry == "" {
			continue
		}
		entries = append(entries, entry)
	}
	if len(entries) > maxUIHistoryEntries {
		entries = entries[len(entries)-maxUIHistoryEntries:]
	}
	return entries
}

func saveUIHistory(path string, entries []string) error {
	if len(entries) > maxUIHistoryEntries {
		entries = entries[len(entries)-maxUIHistoryEntries:]
	}
	copyEntries := append([]string(nil), entries...)
	for i := range copyEntries {
		copyEntries[i] = policy.RedactText(string(normalizeInteractivePaste(copyEntries[i])))
	}
	data, err := json.MarshalIndent(uiHistoryFile{Entries: copyEntries}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".history-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if len(data) > maxUIHistoryBytes {
		_ = tmp.Close()
		return fmt.Errorf("history exceeds %d bytes", maxUIHistoryBytes)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return err
		}
		if retryErr := os.Rename(tmpPath, path); retryErr != nil {
			return err
		}
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// loadUIPrefs reads preferences, returning zero-value defaults whenever the file
// is missing or unreadable. A first run (no file yet) is therefore not an error:
// it simply yields the compact default.
func loadUIPrefs(path string) uiPrefs {
	var prefs uiPrefs
	data, err := os.ReadFile(path)
	if err != nil {
		return prefs
	}
	_ = json.Unmarshal(data, &prefs)
	return prefs
}

// ensureVerbosePref folds the global preference into this process once. A
// command line --verbose wins over the stored value but is deliberately not
// written back: a one-off flag should not silently rewrite the user's default.
func (a *App) ensureVerbosePref(f *flags) {
	if a == nil || a.verboseLoaded {
		return
	}
	a.verboseLoaded = true
	if path, err := uiPrefsPath(); err == nil {
		a.verboseSteps = loadUIPrefs(path).VerboseSteps
	}
	if f != nil && f.verbose {
		a.verboseSteps = true
	}
}

// setVerboseSteps applies the new verbosity immediately and persists it as the
// global default. A failed write only costs the preference, never the session,
// so it is intentionally not surfaced as an error.
func (a *App) setVerboseSteps(verbose bool) {
	if a == nil {
		return
	}
	a.verboseSteps = verbose
	a.verboseLoaded = true
	if path, err := uiPrefsPath(); err == nil {
		_ = saveUIPrefs(path, uiPrefs{VerboseSteps: verbose})
	}
}

// saveUIPrefs writes preferences, creating ~/.agent when it does not yet exist.
func saveUIPrefs(path string, prefs uiPrefs) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
