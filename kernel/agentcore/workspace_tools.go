package agentcore

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
	"xbai/internal/filesystem"

	agentloop "xbai/harness"
	"xbai/hashline"
	"xbai/internal/process"
	"xbai/llm"
	"xbai/review"
	models "xbai/scope"
)

const (
	defaultMaxReadBytes     = 64 << 10
	defaultMaxSearchBytes   = 2 << 20
	defaultMaxCommandBytes  = 32 << 10
	defaultCommandTimeout   = 60 * time.Second
	maxCommandArgsBytes     = 2 << 20
	maxCommandTextBytes     = 8 << 10
	maxCommandArgvItems     = 256
	maxCommandArgBytes      = 8 << 10
	maxCommandArgvBytes     = 24 << 10
	maxCommandStdinBytes    = 1 << 20
	maxCommandEnvItems      = 128
	maxCommandEnvBytes      = 256 << 10
	maxCommandEnvKeyBytes   = 256
	maxCommandEnvValueBytes = 64 << 10
)

type commandRequest struct {
	Command         string
	Argv            []string
	CommandProvided bool
	ArgvProvided    bool
	Shell           string
	Stdin           string
	Env             map[string]string
}

type commandPlan struct {
	Cmd          *exec.Cmd
	Shell        string
	Program      string
	Display      string
	InitialInput string
}

type commandExecutionResult struct {
	Shell           string `json:"shell"`
	Program         string `json:"program"`
	ExitCode        int    `json:"exit_code"`
	TimedOut        bool   `json:"timed_out"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
}

type commandProcessTree interface {
	Terminate(*exec.Cmd)
	Close()
}

type boundedCommandWriter struct {
	mu        sync.Mutex
	buf       []byte
	max       int
	truncated bool
}

// RegisterWorkspaceTools adds structured coding tools rooted at workspaceRoot.
func RegisterWorkspaceTools(reg *agentloop.Registry, workspaceRoot string, owners ...string) error {
	if reg == nil {
		return errors.New("nil registry")
	}
	root, err := cleanRoot(workspaceRoot)
	if err != nil {
		return err
	}
	owner := ""
	if len(owners) > 0 {
		owner = strings.TrimSpace(owners[0])
	}
	base := workspaceTool{Root: root, Owner: owner}
	reg.Register(&SecurityScanTool{base})
	reg.Register(&ListFilesTool{base})
	reg.Register(&ProjectInspectTool{base})
	reg.Register(&ReadFileTool{base})
	reg.Register(&SearchTextTool{base})
	RegisterCodeIntelTools(reg, root)
	reg.Register(&WriteFileTool{base})
	reg.Register(&ApplyPatchTool{base})
	reg.Register(&PatchDiagnoseTool{base})
	reg.Register(&PatchBackupTool{base})
	reg.Register(&RunCommandTool{base})
	reg.Register(&VerifyTool{workspaceTool: base})
	RegisterLSPTools(reg, root, owner)
	RegisterDAPTools(reg, root, owner)
	RegisterShellSessionTools(reg, root, owner)
	RegisterFileWatcherTools(reg, root)
	RegisterGitTools(reg, root)
	return nil
}

func cleanRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		root = "."
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if st, err := os.Stat(abs); err != nil {
		return "", err
	} else if !st.IsDir() {
		return "", fmt.Errorf("workspace root is not a directory: %s", abs)
	}
	if evaluated, err := filesystem.Canonical(abs); err == nil {
		abs = evaluated
	}
	return filepath.Clean(abs), nil
}

func (t workspaceTool) SandboxReadOnly() bool { return t.ReviewMode }

func (t workspaceTool) resolve(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		rel = "."
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("path must be relative to workspace: %s", rel)
	}
	full := filepath.Clean(filepath.Join(t.Root, rel))
	if !pathWithin(t.Root, full) {
		return "", fmt.Errorf("path escapes workspace: %s", rel)
	}
	// Check the canonical existing ancestor so a symlink or junction inside the
	// workspace cannot redirect a read/write operation outside the root. Missing
	// leaf components are retained for write tools and are checked via their
	// nearest existing parent.
	if err := t.checkCanonicalPath(full); err != nil {
		return "", err
	}
	return full, nil
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || rel == ".." || rel == "../" || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func (t workspaceTool) checkCanonicalPath(full string) error {
	root := filepath.Clean(t.Root)
	current := full
	var missing []string
	for {
		_, err := os.Lstat(current)
		if err == nil {
			canonical, evalErr := filesystem.Canonical(current)
			if evalErr != nil {
				return fmt.Errorf("resolve workspace path %s: %w", full, evalErr)
			}
			canonical, err = filepath.Abs(canonical)
			if err != nil {
				return fmt.Errorf("resolve workspace path %s: %w", full, err)
			}
			for i := len(missing) - 1; i >= 0; i-- {
				canonical = filepath.Join(canonical, missing[i])
			}
			if !pathWithin(root, canonical) {
				return fmt.Errorf("path resolves outside workspace: %s", full)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect workspace path %s: %w", full, err)
		}
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("workspace path has no existing ancestor: %s", full)
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

type workspaceTool struct {
	Root       string
	ReviewMode bool
	Owner      string
}

func (t workspaceTool) redactReviewOutput(value string) string {
	if !t.ReviewMode {
		return value
	}
	return review.RedactSensitiveDiff(value)
}

type ProjectInspectTool struct{ workspaceTool }
type ListFilesTool struct{ workspaceTool }

func (*ListFilesTool) IsConcurrencySafe(string) bool { return true }

func (t *ProjectInspectTool) Active() bool { return false }
func (t *ListFilesTool) Active() bool      { return false }

func (t *ProjectInspectTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_project_inspect",
		Description: "Inspect the workspace and suggest likely build/test/lint commands based on project files such as go.mod, package.json, pyproject.toml, Cargo.toml, and Makefile.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"path": map[string]any{"type": "string", "description": "Relative directory to inspect. Defaults to workspace root."},
		}},
	}
}

func (t *ProjectInspectTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	type hit struct {
		Kind     string   `json:"kind"`
		File     string   `json:"file"`
		Commands []string `json:"commands"`
	}
	var hits []hit
	add := func(kind, rel string, cmds ...string) {
		hits = append(hits, hit{Kind: kind, File: filepath.ToSlash(rel), Commands: cmds})
	}
	check := func(name string) (string, bool) {
		p := filepath.Join(base, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			rel, _ := filepath.Rel(t.Root, p)
			return rel, true
		}
		return "", false
	}
	if rel, ok := check("go.mod"); ok {
		add("go", rel, "go test ./...", "go test ./agent/internal/... ./pkg/...", "go build ./...")
	}
	if rel, ok := check("package.json"); ok {
		cmds := []string{"npm test", "npm run build"}
		if b, err := os.ReadFile(filepath.Join(base, "package.json")); err == nil {
			var pkg struct {
				Scripts map[string]string `json:"scripts"`
			}
			if json.Unmarshal(b, &pkg) == nil {
				cmds = nil
				for _, name := range []string{"test", "lint", "typecheck", "build", "dev"} {
					if _, ok := pkg.Scripts[name]; ok {
						cmds = append(cmds, "npm run "+name)
					}
				}
				if len(cmds) == 0 {
					cmds = []string{"npm install", "npm test", "npm run build"}
				}
			}
		}
		add("node", rel, cmds...)
	}
	if rel, ok := check("pyproject.toml"); ok {
		add("python", rel, "python -m pytest", "python -m ruff check .", "python -m mypy .")
	} else if rel, ok := check("requirements.txt"); ok {
		add("python", rel, "python -m pytest")
	}
	if rel, ok := check("Cargo.toml"); ok {
		add("rust", rel, "cargo test", "cargo clippy", "cargo build")
	}
	if rel, ok := check("Makefile"); ok {
		add("make", rel, "make test", "make build")
	}
	if rel, ok := check("Dockerfile"); ok {
		add("docker", rel, "docker build .")
	}
	out := map[string]any{"root": t.Root, "path": filepath.ToSlash(base), "projects": hits}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (t *ListFilesTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_list_files",
		Description: "List files under the local coding workspace. Use relative paths only.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":           map[string]any{"type": "string", "description": "Relative directory path. Defaults to workspace root."},
				"glob":           map[string]any{"type": "string", "description": "Optional glob matched against slash-style relative paths, e.g. **/*.go or agent/**/*.go."},
				"extensions":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional file extensions such as .go or go."},
				"max_file_bytes": map[string]any{"type": "integer", "description": "Skip files larger than this. Defaults to no size filter."},
				"include_dirs":   map[string]any{"type": "boolean", "description": "Include directory entries. Defaults to true when no file filters are set, otherwise false."},
				"max_files":      map[string]any{"type": "integer", "description": "Maximum file entries to return. Defaults to 200."},
			},
		},
	}
}

func (t *ListFilesTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path         string   `json:"path"`
		Glob         string   `json:"glob"`
		Extensions   []string `json:"extensions"`
		MaxFileBytes int64    `json:"max_file_bytes"`
		IncludeDirs  *bool    `json:"include_dirs"`
		MaxFiles     int      `json:"max_files"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	maxFiles := a.MaxFiles
	if maxFiles <= 0 || maxFiles > 1000 {
		maxFiles = 200
	}
	includeDirs := a.IncludeDirs == nil || *a.IncludeDirs
	if a.IncludeDirs == nil && (strings.TrimSpace(a.Glob) != "" || len(a.Extensions) > 0 || a.MaxFileBytes > 0) {
		includeDirs = false
	}
	var out []string
	err = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if path != base && d.IsDir() && skipDir(d.Name()) {
			return filepath.SkipDir
		}
		if path == base {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, _ := filepath.Rel(t.Root, path)
		relSlash := filepath.ToSlash(rel)
		if t.ReviewMode && review.IsReviewExcludedPath(relSlash) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if !includeDirs {
				return nil
			}
			relSlash += "/"
		} else {
			if !matchSearchFile(relSlash, a.Glob, a.Extensions) {
				return nil
			}
			if a.MaxFileBytes > 0 {
				info, err := d.Info()
				if err != nil || info.Size() > a.MaxFileBytes {
					return nil
				}
			}
		}
		out = append(out, relSlash)
		if len(out) >= maxFiles {
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return strings.Join(out, "\n"), nil
}

type ReadFileTool struct{ workspaceTool }

func (*ReadFileTool) IsConcurrencySafe(string) bool { return true }

func (t *ReadFileTool) Active() bool { return false }

func (t *ReadFileTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_read_file",
		Description: "Read a UTF-8 text file from the local coding workspace. Use relative paths only. Set hashline=true to emit LINE#HASH|content anchors for stale-proof workspace_apply_patch hashline_edits.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":       map[string]any{"type": "string", "description": "Relative file path."},
				"max_bytes":  map[string]any{"type": "integer", "description": "Maximum bytes to return. Defaults to 65536."},
				"hashline":   map[string]any{"type": "boolean", "description": "Emit LINE#HASH|content anchors per line for reliable edits."},
				"start_line": map[string]any{"type": "integer", "description": "Optional 1-based start line (inclusive)."},
				"end_line":   map[string]any{"type": "integer", "description": "Optional 1-based end line (inclusive)."},
			},
			"required": []string{"path"},
		},
	}
}

func (t *ReadFileTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path      string `json:"path"`
		MaxBytes  int64  `json:"max_bytes"`
		Hashline  bool   `json:"hashline"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	path, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	if t.ReviewMode {
		rel := relToRoot(t.Root, path)
		if review.IsReviewExcludedPath(rel) {
			return "[protected file omitted by review policy]", nil
		}
	}
	maxBytes := a.MaxBytes
	if maxBytes <= 0 || maxBytes > defaultMaxSearchBytes {
		maxBytes = defaultMaxReadBytes
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	readLimit := maxBytes + 1
	if a.Hashline || a.StartLine > 0 || a.EndLine > 0 {
		// Allow reading full file up to defaultMaxSearchBytes so line offsets and
		// file hashes stay accurate even when only a slice of lines is requested.
		readLimit = defaultMaxSearchBytes + 1
	}
	b, err := io.ReadAll(io.LimitReader(file, readLimit))
	if err != nil {
		return "", err
	}
	truncated := int64(len(b)) > readLimit-1
	if truncated {
		b = b[:readLimit-1]
	}
	if !utf8.Valid(b) {
		return "", errors.New("file is not valid UTF-8 text")
	}
	out := string(b)
	if a.Hashline {
		out = hashline.FormatRange(out, a.StartLine, a.EndLine)
	} else if a.StartLine > 0 || a.EndLine > 0 {
		lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
		start := max(1, a.StartLine)
		end := a.EndLine
		if end <= 0 || end > len(lines) {
			end = len(lines)
		}
		if start <= len(lines) && start <= end {
			out = strings.Join(lines[start-1:end], "\n")
		} else {
			out = ""
		}
	}
	if int64(len(out)) > maxBytes {
		out = out[:maxBytes]
		truncated = true
	}
	if truncated {
		out += "\n...[truncated]"
	}
	return out, nil
}

type SearchTextTool struct{ workspaceTool }

func (*SearchTextTool) IsConcurrencySafe(string) bool { return true }

func (t *SearchTextTool) Active() bool { return false }

func (t *SearchTextTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_search_text",
		Description: "Search text in workspace files. Use literal substring matching, not regex.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":          map[string]any{"type": "string", "description": "Literal text to search for."},
				"path":           map[string]any{"type": "string", "description": "Relative directory path. Defaults to workspace root."},
				"glob":           map[string]any{"type": "string", "description": "Optional glob matched against slash-style relative paths, e.g. **/*.go or agent/**/*.go."},
				"extensions":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional file extensions such as .go or go."},
				"case_sensitive": map[string]any{"type": "boolean", "description": "Whether matching is case-sensitive. Defaults to true."},
				"max_file_bytes": map[string]any{"type": "integer", "description": "Skip files larger than this. Defaults to 2 MiB."},
				"max_results":    map[string]any{"type": "integer", "description": "Maximum matching lines. Defaults to 100."},
			},
			"required": []string{"query"},
		},
	}
}

func (t *SearchTextTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Query         string   `json:"query"`
		Path          string   `json:"path"`
		Glob          string   `json:"glob"`
		Extensions    []string `json:"extensions"`
		CaseSensitive *bool    `json:"case_sensitive"`
		MaxFileBytes  int64    `json:"max_file_bytes"`
		MaxResults    int      `json:"max_results"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	query := strings.TrimSpace(a.Query)
	if query == "" {
		return "", errors.New("query empty")
	}
	caseSensitive := true
	if a.CaseSensitive != nil {
		caseSensitive = *a.CaseSensitive
	}
	matchQuery := query
	if !caseSensitive {
		matchQuery = strings.ToLower(query)
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	maxFileBytes := a.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxSearchBytes
	}
	maxResults := a.MaxResults
	if maxResults <= 0 || maxResults > 1000 {
		maxResults = 100
	}
	var matches []string
	omittedProtected := false
	err = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(t.Root, path)
		relSlash := filepath.ToSlash(rel)
		if t.ReviewMode && review.IsReviewExcludedPath(relSlash) {
			omittedProtected = true
			return nil
		}
		if !matchSearchFile(relSlash, a.Glob, a.Extensions) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxFileBytes {
			return nil
		}
		file, openErr := os.Open(path)
		if openErr != nil {
			return nil
		}
		b, readErr := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
		_ = file.Close()
		if readErr != nil || int64(len(b)) > maxFileBytes || !utf8.Valid(b) {
			return nil
		}
		for i, line := range strings.Split(string(b), "\n") {
			haystack := line
			if !caseSensitive {
				haystack = strings.ToLower(line)
			}
			if strings.Contains(haystack, matchQuery) {
				matches = append(matches, fmt.Sprintf("%s:%d:%s", relSlash, i+1, strings.TrimSpace(line)))
				if len(matches) >= maxResults {
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		if omittedProtected {
			return "no matches (protected files omitted by review policy)", nil
		}
		return "no matches", nil
	}
	return strings.Join(matches, "\n"), nil
}

func matchSearchFile(rel, glob string, extensions []string) bool {
	if strings.TrimSpace(glob) != "" {
		ok, err := pathMatch(glob, rel)
		if err != nil || !ok {
			return false
		}
	}
	if len(extensions) == 0 {
		return true
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(rel), "."))
	for _, candidate := range extensions {
		c := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(candidate), "."))
		if c != "" && c == ext {
			return true
		}
	}
	return false
}

func pathMatch(pattern, rel string) (bool, error) {
	pattern = strings.Trim(strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/"), "/")
	rel = strings.Trim(strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/"), "/")
	if pattern == "" || pattern == "**/*" || pattern == "*" {
		return true, nil
	}
	patterns := strings.Split(pattern, "/")
	segments := strings.Split(rel, "/")
	var match func(int, int) (bool, error)
	match = func(pi, si int) (bool, error) {
		if pi == len(patterns) {
			return si == len(segments), nil
		}
		if patterns[pi] == "**" {
			// ** may consume no segment or any number of segments.
			for candidate := si; candidate <= len(segments); candidate++ {
				ok, err := match(pi+1, candidate)
				if err != nil || ok {
					return ok, err
				}
			}
			return false, nil
		}
		if si >= len(segments) {
			return false, nil
		}
		ok, err := path.Match(patterns[pi], segments[si])
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		return match(pi+1, si+1)
	}
	return match(0, 0)
}

type WriteFileTool struct{ workspaceTool }

func (t *WriteFileTool) Active() bool { return false }

func (t *WriteFileTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_write_file",
		Description: "Create or replace a UTF-8 text file in the local coding workspace. Use relative paths only. Prefer small, focused edits.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":    map[string]any{"type": "string", "description": "Relative file path."},
				"content": map[string]any{"type": "string", "description": "Complete UTF-8 file content to write."},
				"watcher_policy": map[string]any{
					"type":        "string",
					"description": "Optional file watcher overwrite policy: ignore (default), warn, or block.",
				},
				"watcher_id": map[string]any{"type": "string", "description": "Optional watcher id for watcher_policy."},
			},
			"required": []string{"path", "content"},
		},
	}
}

func (t *WriteFileTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path          string `json:"path"`
		Content       string `json:"content"`
		WatcherPolicy string `json:"watcher_policy"`
		WatcherID     string `json:"watcher_id"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if !utf8.ValidString(a.Content) {
		return "", errors.New("content is not valid UTF-8")
	}
	path, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	rel, _ := filepath.Rel(t.Root, path)
	rel = filepath.ToSlash(rel)
	watcherCheck, err := watcherPolicyCheck(a.WatcherID, a.WatcherPolicy, []string{rel})
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(a.Content), 0o644); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.WatcherPolicy) != "" && strings.ToLower(strings.TrimSpace(a.WatcherPolicy)) != "ignore" {
		return marshalToolJSON(map[string]any{"wrote": rel, "watcher_check": watcherCheck}, 8000)
	}
	return "wrote " + rel, nil
}

type RunCommandTool struct{ workspaceTool }
type VerifyTool struct {
	workspaceTool
	SafeOnly bool
}

func (t *RunCommandTool) Active() bool { return false }
func (t *VerifyTool) Active() bool     { return false }

func (t *RunCommandTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_run_command",
		Description: "Run a local program directly with argv (recommended) or run command text through an explicit shell. Returns bounded structured output and exit status.",
		Parameters: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"argv":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Program and arguments for direct execution without a shell. Recommended."},
				"command":         map[string]any{"type": "string", "description": "Command text to run through shell. Mutually exclusive with argv."},
				"shell":           map[string]any{"type": "string", "enum": []string{"auto", "powershell", "cmd", "sh"}, "description": "Shell for command text. Defaults to auto."},
				"working_dir":     map[string]any{"type": "string", "description": "Working directory. Relative paths are resolved from the workspace root; absolute paths are allowed."},
				"timeout_seconds": map[string]any{"type": "integer", "description": "Timeout in seconds. Defaults to 60, max 300."},
				"stdin":           map[string]any{"type": "string", "description": "UTF-8 text supplied to process stdin."},
				"env":             map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Environment variables added to or overriding the inherited environment."},
			},
			"oneOf": []map[string]any{
				{"required": []string{"argv"}},
				{"required": []string{"command"}},
			},
		},
	}
}

func (t *RunCommandTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Command        string            `json:"command"`
		Argv           []string          `json:"argv"`
		Shell          string            `json:"shell"`
		WorkingDir     string            `json:"working_dir"`
		TimeoutSeconds int               `json:"timeout_seconds"`
		Stdin          string            `json:"stdin"`
		Env            map[string]string `json:"env"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	commandProvided, argvProvided := commandModePresence(args)
	request := commandRequest{Command: a.Command, Argv: a.Argv, CommandProvided: commandProvided, ArgvProvided: argvProvided, Shell: a.Shell, Stdin: a.Stdin, Env: a.Env}
	if err := validateCommandRequest(request, false); err != nil {
		return "", err
	}
	if err := validateWorkingDirArgument(a.WorkingDir); err != nil {
		return "", err
	}
	wd, err := t.resolveWorkingDir(a.WorkingDir)
	if err != nil {
		return "", err
	}
	if a.TimeoutSeconds < 0 || a.TimeoutSeconds > 300 {
		return "", errors.New("timeout_seconds must be between 0 and 300")
	}
	timeout := time.Duration(a.TimeoutSeconds) * time.Second
	if timeout == 0 {
		timeout = defaultCommandTimeout
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	plan, err := buildCommandPlan(nil, request, false)
	if err != nil {
		return "", err
	}
	plan.Cmd.Dir = wd
	plan.Cmd.Env = mergeCommandEnv(a.Env)
	plan.Cmd.Stdin = strings.NewReader(a.Stdin)
	plan.Cmd.WaitDelay = 2 * time.Second
	stdout := &boundedCommandWriter{max: defaultMaxCommandBytes}
	stderr := &boundedCommandWriter{max: defaultMaxCommandBytes}
	plan.Cmd.Stdout = stdout
	plan.Cmd.Stderr = stderr
	runErr := runCommandWithContext(commandCtx, plan.Cmd)
	timedOut := errors.Is(commandCtx.Err(), context.DeadlineExceeded)
	if errors.Is(commandCtx.Err(), context.Canceled) && !timedOut {
		return "", commandCtx.Err()
	}
	exitCode := 0
	if plan.Cmd.ProcessState != nil {
		exitCode = plan.Cmd.ProcessState.ExitCode()
	} else if runErr != nil && !timedOut {
		return "", fmt.Errorf("start command: %w", runErr)
	} else if runErr != nil {
		exitCode = -1
	}
	result := commandExecutionResult{
		Shell:           plan.Shell,
		Program:         plan.Program,
		ExitCode:        exitCode,
		TimedOut:        timedOut,
		Stdout:          stdout.String(),
		Stderr:          stderr.String(),
		StdoutTruncated: stdout.Truncated(),
		StderrTruncated: stderr.Truncated(),
	}
	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeStrictCommandArguments(args string, dst any) error {
	if len(args) > maxCommandArgsBytes {
		return fmt.Errorf("arguments exceed %d-byte limit", maxCommandArgsBytes)
	}
	decoder := json.NewDecoder(strings.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func commandModePresence(args string) (bool, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(args), &fields) != nil {
		return false, false
	}
	_, commandProvided := fields["command"]
	_, argvProvided := fields["argv"]
	return commandProvided, argvProvided
}

func validateCommandRequest(request commandRequest, interactive bool) error {
	hasCommand := request.CommandProvided
	hasArgv := request.ArgvProvided
	if hasCommand == hasArgv {
		return errors.New("exactly one of command or argv is required")
	}
	if hasArgv && strings.TrimSpace(request.Shell) != "" {
		return errors.New("shell cannot be used with argv direct execution")
	}
	if interactive && hasArgv {
		return errors.New("interactive mode requires command text and a shell")
	}
	if hasCommand {
		command := strings.TrimSpace(request.Command)
		if command == "" {
			return errors.New("command is empty")
		}
		if len(command) > maxCommandTextBytes {
			return fmt.Errorf("command exceeds %d-byte limit", maxCommandTextBytes)
		}
		if !utf8.ValidString(command) || hasDisallowedControl(command, true) {
			return errors.New("command contains invalid UTF-8 or control characters")
		}
		if _, err := normalizeCommandShell(request.Shell); err != nil {
			return err
		}
	} else {
		if len(request.Argv) == 0 {
			return errors.New("argv is empty")
		}
		if len(request.Argv) > maxCommandArgvItems {
			return fmt.Errorf("argv exceeds %d-item limit", maxCommandArgvItems)
		}
		total := 0
		for i, argument := range request.Argv {
			if i == 0 && strings.TrimSpace(argument) == "" {
				return errors.New("argv program is empty")
			}
			if len(argument) > maxCommandArgBytes {
				return fmt.Errorf("argv[%d] exceeds %d-byte limit", i, maxCommandArgBytes)
			}
			if !utf8.ValidString(argument) || hasDisallowedControl(argument, false) {
				return fmt.Errorf("argv[%d] contains invalid UTF-8 or control characters", i)
			}
			total += len(argument)
		}
		if total > maxCommandArgvBytes {
			return fmt.Errorf("argv exceeds %d-byte aggregate limit", maxCommandArgvBytes)
		}
	}
	if len(request.Stdin) > maxCommandStdinBytes {
		return fmt.Errorf("stdin exceeds %d-byte limit", maxCommandStdinBytes)
	}
	if !utf8.ValidString(request.Stdin) || hasDisallowedControl(request.Stdin, true) {
		return errors.New("stdin contains invalid UTF-8 or control characters")
	}
	return validateCommandEnv(request.Env)
}

func validateWorkingDirArgument(dir string) error {
	if len(dir) > 4096 {
		return errors.New("working_dir exceeds 4096-byte limit")
	}
	if !utf8.ValidString(dir) || hasDisallowedControl(dir, false) {
		return errors.New("working_dir contains invalid UTF-8 or control characters")
	}
	return nil
}

func validateCommandEnv(env map[string]string) error {
	if len(env) > maxCommandEnvItems {
		return fmt.Errorf("env exceeds %d-item limit", maxCommandEnvItems)
	}
	total := 0
	seen := make(map[string]string, len(env))
	for key, value := range env {
		if key == "" || key != strings.TrimSpace(key) || strings.Contains(key, "=") || len(key) > maxCommandEnvKeyBytes || !utf8.ValidString(key) || hasDisallowedControl(key, false) {
			return fmt.Errorf("invalid environment variable name %q", key)
		}
		if len(value) > maxCommandEnvValueBytes || !utf8.ValidString(value) || hasDisallowedControl(value, false) {
			return fmt.Errorf("invalid value for environment variable %q", key)
		}
		total += len(key) + len(value)
		normalized := key
		if runtime.GOOS == "windows" {
			normalized = strings.ToUpper(key)
		}
		if previous, ok := seen[normalized]; ok && previous != key {
			return fmt.Errorf("duplicate environment variable names %q and %q", previous, key)
		}
		seen[normalized] = key
	}
	if total > maxCommandEnvBytes {
		return fmt.Errorf("env exceeds %d-byte aggregate limit", maxCommandEnvBytes)
	}
	return nil
}

func hasDisallowedControl(value string, allowTextWhitespace bool) bool {
	for _, r := range value {
		if !unicode.IsControl(r) {
			continue
		}
		if allowTextWhitespace && (r == '\r' || r == '\n' || r == '\t') {
			continue
		}
		return true
	}
	return false
}

func normalizeCommandShell(shell string) (string, error) {
	shell = strings.ToLower(strings.TrimSpace(shell))
	if shell == "" {
		shell = "auto"
	}
	switch shell {
	case "auto", "powershell", "cmd", "sh":
		return shell, nil
	default:
		return "", fmt.Errorf("unsupported shell %q; expected auto, powershell, cmd, or sh", shell)
	}
}

func buildCommandPlan(ctx context.Context, request commandRequest, interactive bool) (commandPlan, error) {
	if err := validateCommandRequest(request, interactive); err != nil {
		return commandPlan{}, err
	}
	if len(request.Argv) > 0 {
		cmd := newExecCommand(ctx, request.Argv[0], request.Argv[1:]...)
		return commandPlan{Cmd: cmd, Shell: "direct", Program: request.Argv[0], Display: formatCommandDisplay("", request.Argv)}, nil
	}
	shell, _ := normalizeCommandShell(request.Shell)
	if shell == "auto" {
		if runtime.GOOS == "windows" {
			shell = "powershell"
		} else {
			shell = "sh"
		}
	}
	command := strings.TrimSpace(request.Command)
	switch shell {
	case "powershell":
		program, path, err := findPowerShell()
		if err != nil {
			return commandPlan{}, err
		}
		if interactive {
			cmd := newExecCommand(ctx, path, "-NoLogo", "-NoProfile", "-NoExit", "-Command", "-")
			return commandPlan{Cmd: cmd, Shell: shell, Program: program, Display: command, InitialInput: powershellUTF8Prelude() + command + "\r\n"}, nil
		}
		encoded := encodePowerShellCommand(command)
		if len(encoded) > 30000 {
			return commandPlan{}, errors.New("PowerShell encoded command exceeds Windows command-line limit")
		}
		cmd := newExecCommand(ctx, path, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
		return commandPlan{Cmd: cmd, Shell: shell, Program: program, Display: command}, nil
	case "cmd":
		if runtime.GOOS != "windows" {
			return commandPlan{}, errors.New("cmd shell is only available on Windows")
		}
		path, err := findExecutable("cmd", "cmd.exe")
		if err != nil {
			return commandPlan{}, err
		}
		if interactive {
			cmd := newExecCommand(ctx, path, "/D", "/Q")
			return commandPlan{Cmd: cmd, Shell: shell, Program: "cmd", Display: command, InitialInput: command + "\r\n"}, nil
		}
		cmd := newExecCommand(ctx, path)
		if err := setWindowsCommandLine(cmd, "/D /S /C "+command); err != nil {
			return commandPlan{}, err
		}
		return commandPlan{Cmd: cmd, Shell: shell, Program: "cmd", Display: command}, nil
	case "sh":
		path, err := findExecutable("sh")
		if err != nil {
			return commandPlan{}, err
		}
		if interactive {
			cmd := newExecCommand(ctx, path)
			return commandPlan{Cmd: cmd, Shell: shell, Program: "sh", Display: command, InitialInput: command + "\n"}, nil
		}
		cmd := newExecCommand(ctx, path, "-c", command)
		return commandPlan{Cmd: cmd, Shell: shell, Program: "sh", Display: command}, nil
	default:
		return commandPlan{}, fmt.Errorf("unsupported shell %q", shell)
	}
}

func newExecCommand(ctx context.Context, program string, args ...string) *exec.Cmd {
	if ctx == nil {
		return backgroundprocess.Command(program, args...)
	}
	return backgroundprocess.CommandContext(ctx, program, args...)
}

func setWindowsCommandLine(cmd *exec.Cmd, commandLine string) error {
	if runtime.GOOS != "windows" || cmd == nil {
		return errors.New("Windows command line requested on a non-Windows process")
	}
	attributes := cmd.SysProcAttr
	if attributes == nil {
		attributes = &syscall.SysProcAttr{}
	}
	field := reflect.ValueOf(attributes).Elem().FieldByName("CmdLine")
	if !field.IsValid() || !field.CanSet() || field.Kind() != reflect.String {
		return errors.New("Windows CmdLine process attribute is unavailable")
	}
	field.SetString(commandLine)
	cmd.SysProcAttr = attributes
	cmd.Args = nil
	return nil
}

func runCommandWithContext(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tree, err := startCommandProcessTree(cmd, backgroundprocess.MemoryLimit(ctx))
	if err != nil {
		return err
	}
	defer tree.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if m, ok := tree.(interface{ MemoryError() error }); ok {
			return errors.Join(err, m.MemoryError())
		}
		return err
	case <-ctx.Done():
		tree.Terminate(cmd)
		return <-done
	}
}

func findPowerShell() (string, string, error) {
	for _, candidate := range []string{"pwsh", "powershell"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return candidate, path, nil
		}
	}
	return "", "", errors.New("PowerShell executable not found (tried pwsh and powershell)")
}

func findExecutable(candidates ...string) (string, error) {
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("executable not found: %s", strings.Join(candidates, ", "))
}

func powershellUTF8Prelude() string {
	return "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)\n" +
		"[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" +
		"$OutputEncoding = [Console]::OutputEncoding\n"
}

func encodePowerShellCommand(command string) string {
	script := powershellUTF8Prelude() + command + "\n" +
		"$__xbai_command_ok = $?\n" +
		"$__xbai_native_exit = $LASTEXITCODE\n" +
		"if (-not $__xbai_command_ok) {\n" +
		"  if ($null -ne $__xbai_native_exit -and [int]$__xbai_native_exit -ne 0) { exit [int]$__xbai_native_exit }\n" +
		"  exit 1\n" +
		"}\n" +
		"exit 0\n"
	encodedRunes := utf16.Encode([]rune(script))
	bytes := make([]byte, len(encodedRunes)*2)
	for i, value := range encodedRunes {
		binary.LittleEndian.PutUint16(bytes[i*2:], value)
	}
	return base64.StdEncoding.EncodeToString(bytes)
}

func formatCommandDisplay(command string, argv []string) string {
	if strings.TrimSpace(command) != "" {
		return strings.TrimSpace(command)
	}
	b, _ := json.Marshal(argv)
	return string(b)
}

func (w *boundedCommandWriter) Write(p []byte) (int, error) {
	if w == nil {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	remaining := w.max - len(w.buf)
	if remaining > 0 {
		if remaining > len(p) {
			remaining = len(p)
		}
		w.buf = append(w.buf, p[:remaining]...)
	}
	if remaining < len(p) {
		w.truncated = true
	}
	return len(p), nil
}

func (w *boundedCommandWriter) String() string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	value := strings.ToValidUTF8(string(w.buf), "\uFFFD")
	if len(value) > w.max {
		cut := w.max
		for cut > 0 && !utf8.ValidString(value[:cut]) {
			cut--
		}
		value = value[:cut]
		w.truncated = true
	}
	return value
}

func (w *boundedCommandWriter) Truncated() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

func (t *RunCommandTool) resolveWorkingDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return t.Root, nil
	}
	if filepath.IsAbs(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		abs = filepath.Clean(abs)
		if !pathWithin(t.Root, abs) {
			return "", fmt.Errorf("working directory escapes workspace: %s", dir)
		}
		if err := t.checkCanonicalPath(abs); err != nil {
			return "", err
		}
		return abs, nil
	}
	return t.resolve(dir)
}

func (t *VerifyTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_verify",
		Description: "Run a focused verification loop after code changes. If commands are omitted, inspect the project and choose likely test/build commands. Returns pass/fail summary and command outputs.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"path":            map[string]any{"type": "string", "description": "Relative project directory. Defaults to workspace root."},
			"commands":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit commands to run."},
			"shell":           map[string]any{"type": "string", "enum": []string{"auto", "powershell", "cmd", "sh"}, "description": "Shell used for verification command text. Defaults to auto."},
			"max_commands":    map[string]any{"type": "integer", "description": "When commands omitted, max auto-selected commands. Default 2."},
			"timeout_seconds": map[string]any{"type": "integer", "description": "Timeout per command. Default 120, max 300."},
			"stop_on_failure": map[string]any{"type": "boolean", "description": "Stop after first failed command. Default true."},
			"include_project": map[string]any{"type": "boolean", "description": "Include workspace_project_inspect output."},
		}},
	}
}

func (t *VerifyTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path           string   `json:"path"`
		Commands       []string `json:"commands"`
		Shell          string   `json:"shell"`
		MaxCommands    int      `json:"max_commands"`
		TimeoutSeconds int      `json:"timeout_seconds"`
		StopOnFailure  *bool    `json:"stop_on_failure"`
		IncludeProject bool     `json:"include_project"`
	}
	if err := decodeStrictCommandArguments(args, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if _, err := normalizeCommandShell(a.Shell); err != nil {
		return "", err
	}
	if len(a.Commands) > 100 {
		return "", errors.New("commands exceeds 100-item limit")
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	commands := cleanVerifyCommands(a.Commands)
	projectSummary := ""
	if len(commands) == 0 || a.IncludeProject {
		projectSummary, _ = (&ProjectInspectTool{t.workspaceTool}).Call(ctx, mustJSON(map[string]any{"path": a.Path}), sc)
	}
	if len(commands) == 0 {
		commands = autoVerifyCommands(projectSummary)
	}
	if t.SafeOnly {
		for _, command := range commands {
			if !review.IsSafeVerificationCommand(command) {
				return "", fmt.Errorf("pentest verification command is not allowlisted: %q", command)
			}
		}
	}
	if len(commands) == 0 {
		return strings.TrimSpace("no verification commands detected\n" + projectSummary), nil
	}
	maxCommands := a.MaxCommands
	if maxCommands <= 0 || maxCommands > 10 {
		maxCommands = 2
	}
	if len(commands) > maxCommands {
		commands = commands[:maxCommands]
	}
	timeout := a.TimeoutSeconds
	if timeout <= 0 || timeout > 300 {
		timeout = 120
	}
	stopOnFailure := true
	if a.StopOnFailure != nil {
		stopOnFailure = *a.StopOnFailure
	}
	workingDir := relToRoot(t.Root, base)
	var b strings.Builder
	if a.IncludeProject && strings.TrimSpace(projectSummary) != "" {
		b.WriteString("project:\n")
		b.WriteString(clampString(projectSummary, 6000))
		b.WriteString("\n\n")
	}
	passed := 0
	executed := 0
	for i, command := range commands {
		executed++
		out, err := (&RunCommandTool{t.workspaceTool}).Call(ctx, mustJSON(map[string]any{
			"command":         command,
			"shell":           a.Shell,
			"working_dir":     workingDir,
			"timeout_seconds": timeout,
		}), sc)
		status := "PASS"
		succeeded := err == nil
		if err == nil {
			var result commandExecutionResult
			if decodeErr := json.Unmarshal([]byte(out), &result); decodeErr != nil {
				err = fmt.Errorf("decode command result: %w", decodeErr)
				succeeded = false
			} else {
				succeeded = result.ExitCode == 0 && !result.TimedOut
			}
		}
		if !succeeded {
			status = "FAIL"
		} else {
			passed++
		}
		if err != nil {
			out = "error: " + err.Error()
		}
		fmt.Fprintf(&b, "[%s] #%d %s\n%s\n\n", status, i+1, command, clampString(out, 10000))
		if !succeeded && stopOnFailure {
			break
		}
	}
	fmt.Fprintf(&b, "summary: %d/%d command(s) passed", passed, executed)
	return strings.TrimSpace(b.String()), nil
}

func cleanVerifyCommands(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, cmd := range in {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" || seen[cmd] {
			continue
		}
		seen[cmd] = true
		out = append(out, cmd)
	}
	return out
}

func autoVerifyCommands(projectSummary string) []string {
	var parsed struct {
		Projects []struct {
			Kind     string   `json:"kind"`
			Commands []string `json:"commands"`
		} `json:"projects"`
	}
	if json.Unmarshal([]byte(projectSummary), &parsed) != nil {
		return nil
	}
	preferred := []string{"go test ./...", "npm test", "npm run test", "npm run build", "python -m pytest", "cargo test", "make test"}
	var all []string
	for _, want := range preferred {
		for _, project := range parsed.Projects {
			for _, cmd := range project.Commands {
				if strings.EqualFold(strings.TrimSpace(cmd), want) {
					all = append(all, cmd)
				}
			}
		}
	}
	if len(all) == 0 {
		for _, project := range parsed.Projects {
			for _, cmd := range project.Commands {
				all = append(all, cmd)
				if len(all) >= 3 {
					return cleanVerifyCommands(all)
				}
			}
		}
	}
	return cleanVerifyCommands(all)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func relToRoot(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return "."
	}
	return filepath.ToSlash(rel)
}

func skipDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", "dist", "build", "target", ".cache", ".cargo-home":
		return true
	default:
		return false
	}
}

func (t workspaceTool) WorkspaceBoundary() string { return t.Root }
