// Package trust implements a fail-closed, content-addressed project resource
// trust boundary. Before loading project-local configuration, executable tool
// manifests, MCP configs, hooks, skills, or prompt templates, x-bai hashes all
// active resource files under the project root and verifies the digest against
// the user's persistent trust ledger (~/.agent/trusted-projects.json). If any
// resource is added, modified, or removed after approval, trust is invalidated
// until re-approved explicitly.
package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Scope names one class of project-local resource guarded by the trust boundary.
type Scope string

const (
	ScopeAll     Scope = "all"
	ScopeConfig  Scope = "config"
	ScopeTools   Scope = "tools"
	ScopeMCP     Scope = "mcp"
	ScopePrompts Scope = "prompts"
	ScopeHooks   Scope = "hooks"
	ScopeSkills  Scope = "skills"
)

// Status describes the current trust decision for a project workspace.
type Status string

const (
	StatusUntrusted Status = "untrusted"
	StatusTrusted   Status = "trusted"
	StatusChanged   Status = "changed"
)

const (
	maxHashedFileBytes = 2 << 20
	maxHashedFiles     = 512
)

// ResourceDigest records the SHA-256 hash of one project resource file.
type ResourceDigest struct {
	Path   string `json:"path"`
	Scope  Scope  `json:"scope"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Fingerprint is the content-addressed snapshot of all trust-gated resources
// currently present in a project root.
type Fingerprint struct {
	ProjectRoot string           `json:"project_root"`
	Digest      string           `json:"digest"`
	Files       []ResourceDigest `json:"files,omitempty"`
}

// Entry is one persisted approval record in the user's trust ledger.
type Entry struct {
	ProjectRoot string            `json:"project_root"`
	Digest      string            `json:"digest"`
	Scopes      []Scope           `json:"scopes"`
	Files       map[string]string `json:"files,omitempty"` // relpath -> sha256
	TrustedAt   time.Time         `json:"trusted_at"`
}

// CheckResult reports whether a project is trusted for the requested scope and
// lists any added/modified/removed files when trust was invalidated by edits.
type CheckResult struct {
	Status       Status      `json:"status"`
	Allowed      bool        `json:"allowed"`
	ProjectRoot  string      `json:"project_root"`
	Requested    Scope       `json:"requested_scope,omitempty"`
	Fingerprint  Fingerprint `json:"fingerprint"`
	Entry        *Entry      `json:"entry,omitempty"`
	ChangedFiles []string    `json:"changed_files,omitempty"`
}

type ledgerFile struct {
	Version int              `json:"version"`
	Entries map[string]Entry `json:"entries"`
}

// Store persists approved project fingerprints in a private JSON file.
type Store struct {
	path string
}

// DefaultStorePath returns ~/.agent/trusted-projects.json.
func DefaultStorePath(homeDir string) (string, error) {
	home := strings.TrimSpace(homeDir)
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", err
		}
	}
	return filepath.Join(home, ".agent", "trusted-projects.json"), nil
}

// NewStore opens a trust ledger at path.
func NewStore(path string) *Store {
	return &Store{path: strings.TrimSpace(path)}
}

// Path returns the ledger file path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// CanonicalProjectRoot resolves symlinks and cleans the project directory path.
func CanonicalProjectRoot(projectRoot string) (string, error) {
	if strings.TrimSpace(projectRoot) == "" {
		return "", errors.New("project root is empty")
	}
	abs, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", err
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

type watchedTarget struct {
	rel   string
	scope Scope
	isDir bool
}

var watchedTargets = []watchedTarget{
	{rel: ".agent/config.yaml", scope: ScopeConfig, isDir: false},
	{rel: ".xbai/config.yaml", scope: ScopeConfig, isDir: false},
	{rel: ".agent/mcp.json", scope: ScopeMCP, isDir: false},
	{rel: ".mcp.json", scope: ScopeMCP, isDir: false},
	{rel: ".agent/tools", scope: ScopeTools, isDir: true},
	{rel: ".agent/hooks", scope: ScopeHooks, isDir: true},
	{rel: ".agent/prompts", scope: ScopePrompts, isDir: true},
	{rel: ".xbai/prompts", scope: ScopePrompts, isDir: true},
	{rel: ".agent/skills", scope: ScopeSkills, isDir: true},
}

// ComputeFingerprint walks all trust-gated project resource paths under
// projectRoot and computes a deterministic SHA-256 digest. Symlinks are refused
// (fail-closed) so an untrusted repository cannot smuggle out-of-tree targets.
func ComputeFingerprint(projectRoot string) (Fingerprint, error) {
	root, err := CanonicalProjectRoot(projectRoot)
	if err != nil {
		return Fingerprint{}, err
	}
	seen := map[string]ResourceDigest{}
	addFile := func(fullPath, relSlash string, scope Scope) error {
		if len(seen) >= maxHashedFiles {
			return fmt.Errorf("project trust resource count exceeds %d", maxHashedFiles)
		}
		linfo, err := os.Lstat(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinked project resource refused: %s", relSlash)
		}
		if linfo.IsDir() {
			return nil
		}
		if linfo.Size() > maxHashedFileBytes {
			return fmt.Errorf("project resource %s exceeds %d bytes", relSlash, maxHashedFileBytes)
		}
		f, err := os.Open(fullPath)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(f, maxHashedFileBytes+1))
		if copyErr != nil {
			return copyErr
		}
		if n > maxHashedFileBytes {
			return fmt.Errorf("project resource %s exceeds %d bytes", relSlash, maxHashedFileBytes)
		}
		seen[relSlash] = ResourceDigest{
			Path:   relSlash,
			Scope:  scope,
			SHA256: hex.EncodeToString(h.Sum(nil)),
			Size:   n,
		}
		return nil
	}

	for _, target := range watchedTargets {
		full := filepath.Join(root, filepath.FromSlash(target.rel))
		linfo, err := os.Lstat(full)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return Fingerprint{}, err
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return Fingerprint{}, fmt.Errorf("symlinked project resource refused: %s", target.rel)
		}
		if !target.isDir {
			if err := addFile(full, target.rel, target.scope); err != nil {
				return Fingerprint{}, err
			}
			continue
		}
		if !linfo.IsDir() {
			continue
		}
		err = filepath.WalkDir(full, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			relSlash := filepath.ToSlash(rel)
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlinked project resource refused: %s", relSlash)
			}
			if d.IsDir() {
				return nil
			}
			return addFile(path, relSlash, target.scope)
		})
		if err != nil {
			return Fingerprint{}, err
		}
	}

	files := make([]ResourceDigest, 0, len(seen))
	for _, fd := range seen {
		files = append(files, fd)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	combined := sha256.New()
	for _, fd := range files {
		_, _ = fmt.Fprintf(combined, "%s\x00%s\x00%s\n", fd.Scope, fd.Path, fd.SHA256)
	}
	return Fingerprint{
		ProjectRoot: root,
		Digest:      hex.EncodeToString(combined.Sum(nil)),
		Files:       files,
	}, nil
}

// Check verifies whether projectRoot is currently trusted for scope.
// Any read/parse/symlink error fails closed (Allowed=false).
func (s *Store) Check(projectRoot string, scope Scope) (CheckResult, error) {
	if scope == "" {
		scope = ScopeAll
	}
	fp, err := ComputeFingerprint(projectRoot)
	if err != nil {
		return CheckResult{Status: StatusUntrusted, Allowed: false, ProjectRoot: projectRoot, Requested: scope}, err
	}
	res := CheckResult{
		Status:      StatusUntrusted,
		Allowed:     false,
		ProjectRoot: fp.ProjectRoot,
		Requested:   scope,
		Fingerprint: fp,
	}
	ledger, err := s.load()
	if err != nil {
		return res, err
	}
	entry, ok := ledger.Entries[fp.ProjectRoot]
	if !ok {
		return res, nil
	}
	entryCopy := entry
	res.Entry = &entryCopy
	if entry.Digest != fp.Digest {
		res.Status = StatusChanged
		res.ChangedFiles = diffFiles(entry.Files, fp.Files)
		return res, nil
	}
	if !entryHasScope(entry.Scopes, scope) {
		res.Status = StatusUntrusted
		return res, nil
	}
	res.Status = StatusTrusted
	res.Allowed = true
	return res, nil
}

// Trust records approval for projectRoot's current resource fingerprint under
// the given scopes (defaults to ScopeAll when omitted).
func (s *Store) Trust(projectRoot string, scopes ...Scope) (Entry, error) {
	if s == nil || s.path == "" {
		return Entry{}, errors.New("trust store path is empty")
	}
	fp, err := ComputeFingerprint(projectRoot)
	if err != nil {
		return Entry{}, err
	}
	normalized := normalizeScopes(scopes)
	fileMap := make(map[string]string, len(fp.Files))
	for _, fd := range fp.Files {
		fileMap[fd.Path] = fd.SHA256
	}
	entry := Entry{
		ProjectRoot: fp.ProjectRoot,
		Digest:      fp.Digest,
		Scopes:      normalized,
		Files:       fileMap,
		TrustedAt:   time.Now().UTC(),
	}
	ledger, err := s.load()
	if err != nil {
		return Entry{}, err
	}
	ledger.Entries[fp.ProjectRoot] = entry
	if err := s.save(ledger); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

// Revoke removes trust for projectRoot. Returns true if an entry existed.
func (s *Store) Revoke(projectRoot string) (bool, error) {
	if s == nil || s.path == "" {
		return false, errors.New("trust store path is empty")
	}
	root, err := CanonicalProjectRoot(projectRoot)
	if err != nil {
		return false, err
	}
	ledger, err := s.load()
	if err != nil {
		return false, err
	}
	if _, ok := ledger.Entries[root]; !ok {
		return false, nil
	}
	delete(ledger.Entries, root)
	return true, s.save(ledger)
}

// List returns all persisted trust entries sorted by ProjectRoot.
func (s *Store) List() ([]Entry, error) {
	ledger, err := s.load()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(ledger.Entries))
	for _, e := range ledger.Entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProjectRoot < out[j].ProjectRoot })
	return out, nil
}

func (s *Store) load() (ledgerFile, error) {
	empty := ledgerFile{Version: 1, Entries: map[string]Entry{}}
	if s == nil || s.path == "" {
		return empty, nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return empty, nil
		}
		return empty, err
	}
	var ledger ledgerFile
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return empty, fmt.Errorf("parse trust store %s: %w", s.path, err)
	}
	if ledger.Entries == nil {
		ledger.Entries = map[string]Entry{}
	}
	if ledger.Version == 0 {
		ledger.Version = 1
	}
	return ledger, nil
}

func (s *Store) save(ledger ledgerFile) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	ledger.Version = 1
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func normalizeScopes(scopes []Scope) []Scope {
	if len(scopes) == 0 {
		return []Scope{ScopeAll}
	}
	seen := map[Scope]struct{}{}
	out := make([]Scope, 0, len(scopes))
	for _, sc := range scopes {
		sc = Scope(strings.ToLower(strings.TrimSpace(string(sc))))
		switch sc {
		case ScopeAll, ScopeConfig, ScopeTools, ScopeMCP, ScopePrompts, ScopeHooks, ScopeSkills:
			if _, dup := seen[sc]; !dup {
				seen[sc] = struct{}{}
				out = append(out, sc)
			}
		}
	}
	if len(out) == 0 {
		return []Scope{ScopeAll}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func entryHasScope(granted []Scope, requested Scope) bool {
	for _, g := range granted {
		if g == ScopeAll || g == requested {
			return true
		}
	}
	return false
}

func diffFiles(previous map[string]string, current []ResourceDigest) []string {
	curMap := make(map[string]string, len(current))
	for _, fd := range current {
		curMap[fd.Path] = fd.SHA256
	}
	var changed []string
	for path, digest := range curMap {
		if prev, ok := previous[path]; !ok {
			changed = append(changed, "+ "+path)
		} else if prev != digest {
			changed = append(changed, "~ "+path)
		}
	}
	for path := range previous {
		if _, ok := curMap[path]; !ok {
			changed = append(changed, "- "+path)
		}
	}
	sort.Strings(changed)
	return changed
}
