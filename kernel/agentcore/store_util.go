package agentcore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"xbai/internal/filesystem"
)

var jsonWriteMu sync.Mutex

const maxGenericJSONFileBytes = 32 << 20

func readJSONFile(path string, v any) error {
	if err := validatePrivateDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("validate JSON state directory: %w", err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return errors.New("JSON state file must be a regular non-symlink file")
	}
	if before.Size() > maxGenericJSONFileBytes {
		return fmt.Errorf("JSON state file exceeds %d bytes", maxGenericJSONFileBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return errors.New("JSON state file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(file, maxGenericJSONFileBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxGenericJSONFileBytes {
		return fmt.Errorf("JSON state file exceeds %d bytes", maxGenericJSONFileBytes)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
		_ = file.Chmod(0o600)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, current) {
		return errors.New("JSON state file changed while reading")
	}
	if err := validatePrivateDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("JSON state directory changed while reading: %w", err)
	}
	return json.Unmarshal(b, v)
}

func writeJSONAtomic(path string, v any) error {
	jsonWriteMu.Lock()
	defer jsonWriteMu.Unlock()
	dir := filepath.Dir(path)
	if err := EnsurePrivateDirectory(dir); err != nil {
		return fmt.Errorf("prepare JSON state directory: %w", err)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > maxGenericJSONFileBytes {
		return fmt.Errorf("JSON state exceeds %d bytes", maxGenericJSONFileBytes)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("JSON state target must be a regular non-symlink file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(dir, ".json-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := validatePrivateDirectory(dir); err != nil {
		return fmt.Errorf("JSON state directory changed before replace: %w", err)
	}
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("JSON state target changed to an unsafe file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		if runtime.GOOS == "windows" {
			if removeErr := os.Remove(path); removeErr == nil || os.IsNotExist(removeErr) {
				if retryErr := os.Rename(tmp, path); retryErr == nil {
					_ = os.Chmod(path, 0o600)
					return nil
				}
			}
		}
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// EnsurePrivateDirectory creates a private directory only when every existing
// component in its absolute path is a real directory. In particular, it
// rejects symlinks and Windows junction/reparse redirects instead of allowing
// state, backup, or log paths to escape through an untrusted workspace.
func EnsurePrivateDirectory(path string) error {
	exists, err := inspectPrivateDirectory(path)
	if err != nil {
		return err
	}
	if exists {
		// A configured data directory may be an existing external/shared path.
		// Validating it is required, but changing its mode is not: callers did
		// not necessarily create or exclusively own that directory.
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	for _, component := range privateDirectoryComponents(abs) {
		info, statErr := os.Lstat(component)
		created := false
		if os.IsNotExist(statErr) {
			if err := validatePrivateDirectory(filepath.Dir(component)); err != nil {
				return fmt.Errorf("validate parent before creating private directory: %w", err)
			}
			if mkdirErr := os.Mkdir(component, 0o700); mkdirErr == nil {
				created = true
			} else if !os.IsExist(mkdirErr) {
				return mkdirErr
			}
			info, statErr = os.Lstat(component)
		}
		if statErr != nil {
			return statErr
		}
		if err := validatePrivateDirectoryComponent(component, info); err != nil {
			return err
		}
		if created {
			if err := chmodCreatedPrivateDirectory(component, info); err != nil {
				return err
			}
		}
	}
	if err := validatePrivateDirectory(path); err != nil {
		return err
	}
	return nil
}

func chmodCreatedPrivateDirectory(path string, expected os.FileInfo) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	opened, err := dir.Stat()
	if err != nil || !os.SameFile(expected, opened) {
		return errors.New("new private directory changed while opening")
	}
	if err := dir.Chmod(0o700); err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(expected, current) {
		return errors.New("new private directory changed while setting permissions")
	}
	return nil
}

// ValidatePrivateDirectory verifies an existing directory and all of its
// ancestors without following link-like path components. It is exported for
// the CLI bootstrap, which must validate configured state roots before any
// store is allowed to create files beneath them.
func ValidatePrivateDirectory(path string) error {
	return validatePrivateDirectory(path)
}

func validatePrivateDirectory(path string) error {
	exists, err := inspectPrivateDirectory(path)
	if err != nil {
		return err
	}
	if !exists {
		return os.ErrNotExist
	}
	return nil
}

// inspectPrivateDirectory checks path components from the filesystem root to
// path. A false result means a component does not exist; components encountered
// before that point have still been validated.
func inspectPrivateDirectory(path string) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	abs = filepath.Clean(abs)
	components := privateDirectoryComponents(abs)
	for _, component := range components {
		info, err := os.Lstat(component)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if err := validatePrivateDirectoryComponent(component, info); err != nil {
			return false, err
		}
	}
	return true, nil
}

func privateDirectoryComponents(abs string) []string {
	abs = filepath.Clean(abs)
	var reversed []string
	for current := abs; ; {
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		reversed = append(reversed, current)
		current = parent
	}
	components := make([]string, len(reversed))
	for i := range reversed {
		components[len(reversed)-1-i] = reversed[i]
	}
	return components
}

func validatePrivateDirectoryComponent(component string, info os.FileInfo) error {
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("directory path component must be a real non-symlink directory: %s", component)
	}
	// EvalSymlinks also resolves Windows directory junctions, whose Lstat
	// representation is not consistent across supported Go/Windows builds.
	// A changed canonical location therefore identifies a reparse redirect
	// even when ModeSymlink was not populated.
	canonical, err := filesystem.Canonical(component)
	if err != nil {
		return fmt.Errorf("resolve directory path component %s: %w", component, err)
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return err
	}
	if !sameFilesystemPath(component, canonical) {
		return fmt.Errorf("directory path component resolves through a symlink or reparse point: %s", component)
	}
	return nil
}

func sameFilesystemPath(left, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func safeID(id string) string {
	id = strings.TrimSpace(id)
	id = strings.ReplaceAll(id, "\\", "-")
	id = strings.ReplaceAll(id, "/", "-")
	id = strings.ReplaceAll(id, ":", "-")
	id = strings.ReplaceAll(id, "..", "-")
	return id
}

func newEventID() string {
	var random [6]byte
	stamp := time.Now().UTC().Format("20060102-150405.000000000")
	if _, err := rand.Read(random[:]); err == nil {
		return "event-" + stamp + "-" + hex.EncodeToString(random[:])
	}
	// The timestamp remains useful for ordering; the nanosecond component is a
	// best-effort fallback when the platform random source is unavailable.
	return "event-" + stamp
}
