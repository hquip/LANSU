// Package instructions loads hierarchical AGENTS.md files for a workspace.
package instructions

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
	"xbai/internal/filesystem"
)

const DefaultMaxBytes = 256 * 1024

// Options describes the instruction hierarchy. ProjectRoot must contain CWD;
// an empty value defaults to CWD. MaxBytes is an aggregate cap across all
// loaded files and defaults to DefaultMaxBytes.
type Options struct {
	ProjectRoot               string
	CWD                       string
	HomeDir                   string
	MaxBytes                  int
	// IgnoreProjectInstructions skips project/workspace AGENTS.md files while
	// still loading the operator's user-level ~/.agent/AGENTS.md. Use this when
	// scanning or auditing untrusted target repositories to prevent prompt
	// injection via repository-controlled instruction files.
	IgnoreProjectInstructions bool
}

// File is one loaded instruction source. Scope is either "user" or "project".
type File struct {
	Path    string `json:"path"`
	Scope   string `json:"scope"`
	Content string `json:"content"`
	Bytes   int    `json:"bytes"`
}

// Bundle contains sources in effective order: user instructions first,
// followed by project instructions from the project root down to CWD.
type Bundle struct {
	Files      []File `json:"files"`
	Content    string `json:"content"`
	TotalBytes int    `json:"total_bytes"`
}

// Load reads the user-level AGENTS.md and every AGENTS.md on the directory
// path from ProjectRoot through CWD. Missing files are ignored. Duplicate
// canonical paths and duplicate contents are included only once.
func Load(opts Options) (Bundle, error) {
	cwd, err := resolveDir(opts.CWD)
	if err != nil {
		return Bundle{}, fmt.Errorf("resolve cwd: %w", err)
	}
	root := opts.ProjectRoot
	if strings.TrimSpace(root) == "" {
		root = cwd
	}
	root, err = resolveDir(root)
	if err != nil {
		return Bundle{}, fmt.Errorf("resolve project root: %w", err)
	}
	canonicalRoot, err := canonicalExistingDir(root)
	if err != nil {
		return Bundle{}, fmt.Errorf("resolve canonical project root: %w", err)
	}
	dirs, err := hierarchy(root, cwd)
	if err != nil {
		return Bundle{}, err
	}
	home, err := resolveHome(opts.HomeDir)
	if err != nil {
		return Bundle{}, err
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	type candidate struct {
		path  string
		scope string
	}
	candidates := []candidate{{path: filepath.Join(home, ".agent", "AGENTS.md"), scope: "user"}}
	if !opts.IgnoreProjectInstructions {
		for _, dir := range dirs {
			candidates = append(candidates, candidate{path: filepath.Join(dir, "AGENTS.md"), scope: "project"})
		}
	}

	var out Bundle
	seenPaths := make(map[string]struct{}, len(candidates))
	seenContent := make(map[[sha256.Size]byte]struct{}, len(candidates))
	for _, candidate := range candidates {
		canonical, exists, err := canonicalExistingFile(candidate.path)
		if err != nil {
			return Bundle{}, err
		}
		if !exists {
			continue
		}
		if candidate.scope == "project" && !pathWithin(canonicalRoot, canonical) {
			return Bundle{}, fmt.Errorf("project instructions %s resolve outside project root %s", candidate.path, root)
		}
		if candidate.scope == "project" {
			if err := validateProjectInstructionPath(root, canonicalRoot, candidate.path); err != nil {
				return Bundle{}, err
			}
		}
		key := canonicalKey(canonical)
		if _, ok := seenPaths[key]; ok {
			continue
		}
		seenPaths[key] = struct{}{}

		remaining := maxBytes - out.TotalBytes
		body, err := readLimited(canonical, remaining)
		if err != nil {
			return Bundle{}, err
		}
		body = bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})
		if !utf8.Valid(body) {
			return Bundle{}, fmt.Errorf("instructions %s are not valid UTF-8", canonical)
		}
		hash := sha256.Sum256(body)
		if _, ok := seenContent[hash]; ok {
			continue
		}
		seenContent[hash] = struct{}{}
		out.Files = append(out.Files, File{
			Path: canonical, Scope: candidate.scope, Content: string(body), Bytes: len(body),
		})
		out.TotalBytes += len(body)
	}
	out.Content = render(out.Files)
	return out, nil
}

func resolveDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", abs)
	}
	return abs, nil
}

func resolveHome(home string) (string, error) {
	if strings.TrimSpace(home) == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home: %w", err)
		}
	}
	abs, err := filepath.Abs(home)
	if err != nil {
		return "", fmt.Errorf("resolve user home %s: %w", home, err)
	}
	return filepath.Clean(abs), nil
}

func hierarchy(root, cwd string) ([]string, error) {
	rel, err := filepath.Rel(root, cwd)
	if err != nil {
		return nil, fmt.Errorf("relate cwd %s to project root %s: %w", cwd, root, err)
	}
	if rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("cwd %s is outside project root %s", cwd, root)
	}
	dirs := []string{root}
	if rel == "." {
		return dirs, nil
	}
	current := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		dirs = append(dirs, current)
	}
	return dirs, nil
}

func canonicalExistingFile(path string) (canonical string, exists bool, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("stat instructions %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("instructions path %s is not a regular file", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false, fmt.Errorf("resolve instructions %s: %w", path, err)
	}
	evaluated, err := filesystem.Canonical(abs)
	if err != nil {
		return "", false, fmt.Errorf("resolve canonical instructions %s: %w", path, err)
	}
	return filepath.Clean(evaluated), true, nil
}

func canonicalExistingDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	canonical, err := filesystem.Canonical(abs)
	if err != nil {
		return "", err
	}
	return filepath.Clean(canonical), nil
}

// validateProjectInstructionPath rejects project-controlled AGENTS.md links,
// including links or Windows reparse redirects in a directory below the
// project root. User-level instructions intentionally retain their managed
// symlink semantics and therefore do not call this helper.
func validateProjectInstructionPath(root, canonicalRoot, path string) error {
	root = filepath.Clean(root)
	canonicalRoot = filepath.Clean(canonicalRoot)
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("project instructions %s are outside project root %s", path, root)
	}
	current := root
	expected := canonicalRoot
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		expected = filepath.Join(expected, part)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("inspect project instructions path %s: %w", current, err)
		}
		leaf := i == len(parts)-1
		if info.Mode()&os.ModeSymlink != 0 || leaf && !info.Mode().IsRegular() || !leaf && !info.IsDir() {
			return fmt.Errorf("project instructions %s must not use a symlink or reparse path", path)
		}
		canonical, err := filesystem.Canonical(current)
		if err != nil {
			return fmt.Errorf("resolve project instructions path %s: %w", current, err)
		}
		canonical, err = filepath.Abs(canonical)
		if err != nil {
			return err
		}
		if !sameInstructionPath(expected, canonical) {
			return fmt.Errorf("project instructions %s must not use a symlink or reparse path", path)
		}
	}
	return nil
}

func sameInstructionPath(left, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func canonicalKey(path string) string {
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}

func readLimited(path string, remaining int) ([]byte, error) {
	if remaining < 0 {
		return nil, fmt.Errorf("instruction files exceed configured maximum")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open instructions %s: %w", path, err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(remaining)+1))
	if err != nil {
		return nil, fmt.Errorf("read instructions %s: %w", path, err)
	}
	if len(body) > remaining {
		return nil, fmt.Errorf("instruction files exceed configured maximum of %d bytes while reading %s", remaining, path)
	}
	return body, nil
}

func render(files []File) string {
	parts := make([]string, 0, len(files))
	for _, file := range files {
		content := strings.TrimSpace(file.Content)
		if content == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("[AGENTS.md: %s]\n%s", filepath.ToSlash(file.Path), content))
	}
	return strings.Join(parts, "\n\n")
}
