// Package review implements the evidence and report layer for the optional
// self-review pass. It deliberately has no write-capable tools: the caller
// decides whether a parsed finding is worth sending back to the main agent.
package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
	"xbai/internal/filesystem"

	"xbai/internal/process"
	policy "xbai/permission"
)

const (
	DefaultMaxDiffBytes = 60000
	DefaultTimeout      = 30 * time.Second
	DefaultMaxChecks    = 2
	DefaultCheckTimeout = 5 * time.Minute
	DefaultMaxOutput    = 20000
	DefaultMaxGitOutput = 4 << 20
	MaxFindings         = 100
	MaxReportRawBytes   = 64 << 10
	MaxFindingField     = 4000
	MaxReflectionBytes  = 24 << 10
)

var ErrUnresolvedFindings = errors.New("self-review found unresolved actionable findings")

var sensitiveLiteralPattern = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|authorization|private[_-]?key)\s*[:=]\s*(?:bearer\s+)?["']?)[^\s,"']+`)

type Finding struct {
	Severity       string `json:"severity"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	Issue          string `json:"issue"`
	Recommendation string `json:"recommendation,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
}

type Report struct {
	Pass            bool      `json:"pass"`
	Summary         string    `json:"summary"`
	Findings        []Finding `json:"findings,omitempty"`
	Evidence        *Evidence `json:"evidence,omitempty"`
	ReflectionPath  string    `json:"reflection_path,omitempty"`
	Raw             string    `json:"raw,omitempty"`
	Iteration       int       `json:"iteration,omitempty"`
	SessionID       string    `json:"session_id,omitempty"`
	ParentSessionID string    `json:"parent_session_id,omitempty"`
	RunID           string    `json:"run_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

type Evidence struct {
	Root              string     `json:"root"`
	Status            string     `json:"status,omitempty"`
	Diff              string     `json:"diff,omitempty"`
	DiffCheck         string     `json:"diff_check,omitempty"`
	ChangedFiles      []string   `json:"changed_files,omitempty"`
	FileMode          string     `json:"file_mode,omitempty"`
	UntrackedFiles    []string   `json:"untracked_files,omitempty"`
	RunSummary        string     `json:"run_summary,omitempty"`
	CollectedAt       time.Time  `json:"collected_at"`
	GitAvailable      bool       `json:"git_available"`
	DiffTruncated     bool       `json:"diff_truncated,omitempty"`
	SnapshotError     string     `json:"snapshot_error,omitempty"`
	SnapshotTruncated bool       `json:"snapshot_truncated,omitempty"`
	Checks            []Check    `json:"checks,omitempty"`
	Files             []FileInfo `json:"files,omitempty"`
}

type FileInfo struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

type Snapshot map[string]FileInfo

type Check struct {
	Command    string `json:"command"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code,omitempty"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

type CollectOptions struct {
	Root                string
	MaxDiffBytes        int
	Timeout             time.Duration
	NoExternalProcesses bool
	Verify              bool
	VerifyCommands      []string
	MaxChecks           int
	CheckTimeout        time.Duration
	Baseline            Snapshot
}

// ReflectionOptions describes the bounded facts used to create a durable,
// human-readable post-review note. It intentionally excludes the full diff so
// the note remains small and does not duplicate sensitive source material.
type ReflectionOptions struct {
	Goal     string
	Final    string
	Evidence Evidence
	Report   Report
}

// DeterministicReport describes what can be concluded without a reviewer
// model. It intentionally fails closed: the missing semantic review is a
// medium finding without evidence, so it is visible to humans/strict CI but
// cannot trigger an automatic source edit.
func DeterministicReport(evidence Evidence) Report {
	return Report{
		Pass:    false,
		Summary: "仅完成确定性检查，未配置审查模型；需要人工完成语义审查",
		Findings: []Finding{{
			Severity:       "medium",
			Issue:          "未配置审查模型，无法完成独立语义审查",
			Recommendation: "配置 review.model/review.provider 后重新运行 self-review，或进行人工复核",
		}},
		Evidence:  &evidence,
		CreatedAt: time.Now().UTC(),
	}
}

const snapshotMaxFileBytes = 4 << 20
const snapshotHashWindow = 128 << 10

// CaptureSnapshot walks source files under root without following symlinks.
// Hashes are bounded for very large files using a size plus first/last fingerprint.
func CaptureSnapshot(root string) (Snapshot, error) {
	return CaptureSnapshotContext(context.Background(), root)
}

// CaptureSnapshotContext stops inventory traversal and hashing when the run is
// canceled. The caller's deadline covers preparation as well as model requests.
func CaptureSnapshotContext(ctx context.Context, root string) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, errors.New("snapshot root is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("snapshot root is not a directory: %s", abs)
	}
	out := Snapshot{}
	err = filepath.WalkDir(abs, func(path string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != abs && skipReviewDir(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		canonical, evalErr := filesystem.Canonical(path)
		if evalErr != nil {
			return nil
		}
		if !pathWithin(abs, canonical) {
			return nil
		}
		stat, statErr := entry.Info()
		if statErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(abs, path)
		if relErr != nil || IsReviewExcludedPath(rel) {
			return nil
		}
		rel = filepath.ToSlash(rel)
		hash, hashErr := hashFileContext(ctx, path)
		if errors.Is(hashErr, context.Canceled) || errors.Is(hashErr, context.DeadlineExceeded) {
			return hashErr
		}
		out[rel] = FileInfo{Path: rel, Size: stat.Size(), SHA256: hash}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func hashFileContext(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	reader := snapshotContextReader{ctx: ctx, reader: f}
	h := sha256.New()
	if info, statErr := f.Stat(); statErr == nil && info.Size() > snapshotMaxFileBytes {
		// Large/binary files are fingerprinted without exposing their contents:
		// include size plus the first and last bounded windows. This catches
		// common edits while keeping snapshot cost predictable.
		fmt.Fprintf(h, "size:%d\n", info.Size())
		window := int64(snapshotHashWindow)
		if window > info.Size() {
			window = info.Size()
		}
		if _, err := io.CopyN(h, reader, window); err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if info.Size() > window {
			if _, err := f.Seek(-window, io.SeekEnd); err != nil {
				return "", err
			}
			if _, err := io.CopyN(h, reader, window); err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
		}
	} else if _, err := io.CopyN(h, reader, snapshotMaxFileBytes); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type snapshotContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r snapshotContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func skipReviewDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".agent", "node_modules", "vendor", "dist", "build", "target", ".cache":
		return true
	default:
		return false
	}
}

func changedFromSnapshot(before, after Snapshot) []string {
	seen := map[string]bool{}
	for path, old := range before {
		current, ok := after[path]
		if !ok || current.Size != old.Size || current.SHA256 != old.SHA256 {
			seen[path] = true
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			seen[path] = true
		}
	}
	out := make([]string, 0, len(seen))
	for path := range seen {
		out = append(out, filepath.ToSlash(path))
	}
	sort.Strings(out)
	return out
}

func snapshotList(snapshot Snapshot, limit int) []FileInfo {
	rows := make([]FileInfo, 0, len(snapshot))
	for _, info := range snapshot {
		rows = append(rows, info)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func mergePaths(groups ...any) []string {
	limit := 0
	seen := map[string]bool{}
	for _, group := range groups {
		switch value := group.(type) {
		case []string:
			for _, path := range value {
				path = filepath.ToSlash(strings.TrimSpace(path))
				if path != "" && !isHiddenReviewPath(path) {
					seen[path] = true
				}
			}
		case int:
			limit = value
		}
	}
	out := make([]string, 0, len(seen))
	for path := range seen {
		out = append(out, path)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func pathWithin(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// Collect gathers bounded, read-only evidence. A missing Git executable or a
// non-Git directory is represented in Evidence instead of failing the review.
func Collect(ctx context.Context, opts CollectOptions) (Evidence, error) {
	root := strings.TrimSpace(opts.Root)
	if root == "" {
		return Evidence{}, errors.New("review root is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return Evidence{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return Evidence{}, err
	}
	if !info.IsDir() {
		return Evidence{}, fmt.Errorf("review root is not a directory: %s", abs)
	}
	maxDiff := opts.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = DefaultMaxDiffBytes
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	baseCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ev := Evidence{Root: abs, CollectedAt: time.Now().UTC()}
	currentSnapshot, snapshotErr := CaptureSnapshotContext(baseCtx, abs)
	if snapshotErr != nil {
		ev.SnapshotError = compact(snapshotErr.Error(), 1000)
		if errors.Is(snapshotErr, context.Canceled) || errors.Is(snapshotErr, context.DeadlineExceeded) {
			return ev, snapshotErr
		}
	}
	ev.Files = snapshotList(currentSnapshot, 500)
	if len(currentSnapshot) > len(ev.Files) {
		ev.SnapshotTruncated = true
	}
	snapshotChanged := changedFromSnapshot(opts.Baseline, currentSnapshot)
	if opts.NoExternalProcesses {
		ev.Status = "external process collection disabled for untrusted target"
		if len(opts.Baseline) > 0 {
			ev.FileMode = "changed"
			ev.ChangedFiles = snapshotChanged
		} else {
			ev.FileMode = "inventory"
			ev.ChangedFiles = listFiles(abs, 200)
		}
		return ev, nil
	}
	if _, err := exec.LookPath("git"); err != nil {
		ev.Status = "git unavailable"
		if len(opts.Baseline) > 0 {
			ev.FileMode = "changed"
			ev.ChangedFiles = snapshotChanged
		} else {
			ev.FileMode = "inventory"
			ev.ChangedFiles = listFiles(abs, 200)
		}
		if opts.Verify {
			ev.Checks = Verify(baseCtx, abs, opts.VerifyCommands, opts.MaxChecks, opts.CheckTimeout)
		}
		return ev, nil
	}
	status, statusErr := runGit(baseCtx, abs, "status", "--short", "--branch")
	if statusErr != nil {
		detail := strings.TrimSpace(status)
		if detail == "" {
			detail = statusErr.Error()
		}
		ev.Status = "not a git worktree: " + compact(detail, 240)
		if len(opts.Baseline) > 0 {
			ev.FileMode = "changed"
			ev.ChangedFiles = snapshotChanged
		} else {
			ev.FileMode = "inventory"
			ev.ChangedFiles = listFiles(abs, 200)
		}
		if opts.Verify {
			ev.Checks = Verify(baseCtx, abs, opts.VerifyCommands, opts.MaxChecks, opts.CheckTimeout)
		}
		return ev, nil
	}
	ev.GitAvailable = true
	ev.FileMode = "changed"
	ev.Status = status
	ev.ChangedFiles = parseChangedFiles(status)
	if len(opts.Baseline) > 0 {
		ev.ChangedFiles = mergePaths(ev.ChangedFiles, snapshotChanged, 500)
	}
	diff, diffErr := collectDiff(baseCtx, abs)
	if diffErr != nil && strings.TrimSpace(diff) == "" {
		// Keep the status evidence even when a repository has no usable HEAD or
		// Git cannot produce a diff (for example an unborn branch).
		diff = "diff unavailable: " + compact(diffErr.Error(), 1000)
	}
	diff = redactSensitiveDiff(diff)
	untracked := untrackedFiles(baseCtx, abs)
	ev.UntrackedFiles = untracked
	diff, untrackedTruncated := appendUntrackedContent(abs, diff, untracked, maxDiff)
	diff = redactSensitiveLiterals(diff)
	if untrackedTruncated {
		ev.DiffTruncated = true
	}
	if len(diff) > maxDiff {
		diff = truncateUTF8(diff, maxDiff) + "\n...[diff truncated]"
		ev.DiffTruncated = true
	}
	ev.Diff = diff
	check, checkErr := collectDiffCheck(baseCtx, abs)
	if checkErr != nil {
		ev.DiffCheck = compact(check, 12000)
		if ev.DiffCheck == "" {
			ev.DiffCheck = compact(checkErr.Error(), 12000)
		}
	} else if strings.TrimSpace(check) == "" {
		ev.DiffCheck = "clean"
	} else {
		ev.DiffCheck = compact(check, 12000)
	}
	if opts.Verify {
		ev.Checks = Verify(baseCtx, abs, opts.VerifyCommands, opts.MaxChecks, opts.CheckTimeout)
	}
	return ev, nil
}

// Verify executes only project checks from the shared allowlist. It invokes
// executables directly instead of passing commands through a shell.
func Verify(ctx context.Context, root string, commands []string, maxChecks int, checkTimeout time.Duration) []Check {
	if maxChecks <= 0 || maxChecks > 10 {
		maxChecks = DefaultMaxChecks
	}
	if checkTimeout <= 0 || checkTimeout > 10*time.Minute {
		checkTimeout = DefaultCheckTimeout
	}
	commands = normalizeCommands(root, commands)
	if len(commands) > maxChecks {
		commands = commands[:maxChecks]
	}
	checks := make([]Check, 0, len(commands))
	for _, command := range commands {
		check := Check{Command: command}
		started := time.Now()
		if !IsSafeVerificationCommand(command) {
			check.Status = "blocked"
			check.Error = "command is not in the verification allowlist"
			check.DurationMS = time.Since(started).Milliseconds()
			checks = append(checks, check)
			continue
		}
		parts, err := splitSafeCommand(command)
		if err != nil {
			check.Status = "blocked"
			check.Error = err.Error()
			check.DurationMS = time.Since(started).Milliseconds()
			checks = append(checks, check)
			continue
		}
		executable, lookErr := exec.LookPath(parts[0])
		if lookErr != nil {
			check.Status = "blocked"
			check.Error = "verification executable not found: " + lookErr.Error()
			check.DurationMS = time.Since(started).Milliseconds()
			checks = append(checks, check)
			continue
		}
		if absExecutable, absErr := filepath.Abs(executable); absErr == nil && pathWithin(root, absExecutable) {
			check.Status = "blocked"
			check.Error = "verification executable resolves inside workspace"
			check.DurationMS = time.Since(started).Milliseconds()
			checks = append(checks, check)
			continue
		}
		checkCtx, cancel := context.WithTimeout(ctx, checkTimeout)
		cmd := backgroundprocess.CommandContext(checkCtx, executable, parts[1:]...)
		cmd.Dir = root
		cmd.Env = sanitizedEnvironment()
		var output limitedOutput
		output.Max = DefaultMaxOutput
		cmd.Stdout = &output
		cmd.Stderr = &output
		runErr := cmd.Run()
		timedOut := checkCtx.Err() == context.DeadlineExceeded
		cancel()
		check.DurationMS = time.Since(started).Milliseconds()
		check.Output = redactSensitiveLiterals(output.String())
		if output.Truncated {
			check.Output += "\n...[verification output truncated]"
		}
		if runErr == nil {
			check.Status = "pass"
		} else {
			check.Status = "fail"
			check.Error = compact(redactSensitiveLiterals(runErr.Error()), 1000)
			if exitErr, ok := runErr.(*exec.ExitError); ok {
				check.ExitCode = exitErr.ExitCode()
			}
			if timedOut {
				check.Error = "verification timeout"
			}
		}
		checks = append(checks, check)
		if ctx.Err() != nil {
			break
		}
	}
	return checks
}

func sanitizedEnvironment() []string {
	values := os.Environ()
	out := make([]string, 0, len(values))
	for _, value := range values {
		key, _, ok := strings.Cut(value, "=")
		if ok && sensitiveEnvironmentKey(key) {
			continue
		}
		out = append(out, value)
	}
	return out
}

func sensitiveEnvironmentKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	for _, marker := range []string{"API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "PRIVATE_KEY"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func normalizeCommands(root string, commands []string) []string {
	if len(commands) == 0 {
		commands = detectCommands(root)
	}
	var out []string
	seen := map[string]bool{}
	for _, command := range commands {
		command = strings.TrimSpace(command)
		if command == "" || seen[command] {
			continue
		}
		seen[command] = true
		out = append(out, command)
	}
	return out
}

func detectCommands(root string) []string {
	switch {
	case fileExists(filepath.Join(root, "go.mod")):
		return []string{"go test ./...", "go vet ./..."}
	case fileExists(filepath.Join(root, "Cargo.toml")):
		return []string{"cargo test", "cargo check"}
	case fileExists(filepath.Join(root, "pyproject.toml")), fileExists(filepath.Join(root, "pytest.ini")), fileExists(filepath.Join(root, "requirements.txt")):
		return []string{"python -m pytest"}
	case fileExists(filepath.Join(root, "package.json")):
		return packageCheckCommands(root)
	default:
		return nil
	}
}

func packageCheckCommands(root string) []string {
	body, err := os.ReadFile(filepath.Join(root, "package.json"))
	if err != nil {
		return nil
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(body, &pkg) != nil {
		return nil
	}
	var out []string
	for _, name := range []string{"test", "lint", "typecheck"} {
		if _, ok := pkg.Scripts[name]; ok {
			out = append(out, "npm run "+name)
		}
		if len(out) >= DefaultMaxChecks {
			break
		}
	}
	return out
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// IsSafeVerificationCommand is shared by the automatic verifier and the CLI
// approval gate. It is intentionally an allowlist, not a blacklist.
func IsSafeVerificationCommand(command string) bool {
	command = strings.TrimSpace(command)
	if command == "" || strings.ContainsAny(command, ";|&<>`$\n\r") {
		return false
	}
	parts, err := splitSafeCommand(command)
	if err != nil || len(parts) == 0 {
		return false
	}
	first := strings.ToLower(parts[0])
	for _, part := range parts {
		lower := strings.ToLower(part)
		if lower == "install" || lower == "rm" || lower == "rm.exe" || lower == "del" || lower == "erase" || lower == "remove-item" || lower == "curl" || lower == "wget" || lower == "invoke-webrequest" || strings.HasPrefix(lower, "-exec") || strings.HasPrefix(lower, "--exec") || strings.HasPrefix(lower, "-o") || strings.HasPrefix(lower, "--output") {
			return false
		}
		if pathEscapesRoot(part) || lower == "-c" || lower == "--prefix" || lower == "--cwd" || strings.HasPrefix(lower, "-c=") || strings.HasPrefix(lower, "--prefix=") || strings.HasPrefix(lower, "--cwd=") {
			return false
		}
	}
	switch first {
	case "go":
		return len(parts) >= 2 && oneOf(parts[1], "test", "vet")
	case "cargo":
		return len(parts) >= 2 && oneOf(parts[1], "test", "check", "clippy")
	case "python":
		return len(parts) >= 3 && parts[1] == "-m" && oneOf(parts[2], "pytest", "unittest")
	case "pytest":
		return true
	case "npm", "pnpm", "yarn":
		return len(parts) >= 2 && (parts[1] == "test" || (parts[1] == "run" && len(parts) >= 3 && oneOf(strings.ToLower(parts[2]), "test", "lint", "typecheck")))
	case "dotnet", "mvn", "gradle":
		return len(parts) >= 2 && parts[1] == "test"
	case "git":
		return len(parts) >= 3 && parts[1] == "diff" && parts[2] == "--check"
	default:
		return false
	}
}

func pathEscapesRoot(part string) bool {
	if filepath.IsAbs(part) {
		return true
	}
	clean := filepath.Clean(part)
	return clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, `..\`)
}

func splitSafeCommand(command string) ([]string, error) {
	var parts []string
	var current strings.Builder
	var quote rune
	for _, r := range strings.TrimSpace(command) {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' {
			if current.Len() > 0 {
				parts = append(parts, current.String())
				current.Reset()
			}
			continue
		}
		current.WriteRune(r)
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote in verification command")
	}
	if current.Len() > 0 {
		parts = append(parts, current.String())
	}
	if len(parts) == 0 {
		return nil, errors.New("empty verification command")
	}
	return parts, nil
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

type limitedOutput struct {
	bytes.Buffer
	Max       int
	Truncated bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if w.Max <= 0 {
		w.Max = DefaultMaxOutput
	}
	if w.Len() >= w.Max {
		w.Truncated = true
		return len(p), nil
	}
	remaining := w.Max - w.Len()
	if len(p) > remaining {
		_, _ = w.Buffer.Write(p[:remaining])
		w.Truncated = true
		return len(p), nil
	}
	return w.Buffer.Write(p)
}

func collectDiff(ctx context.Context, root string) (string, error) {
	// `git diff HEAD` includes both staged and unstaged changes. For an unborn
	// branch it fails, so fall back to the two individual diffs.
	diff, err := runGit(ctx, root, "diff", "HEAD", "--no-ext-diff", "--unified=60", "--", ".")
	if err == nil {
		return diff, nil
	}
	unstaged, unstagedErr := runGit(ctx, root, "diff", "--no-ext-diff", "--unified=60", "--", ".")
	staged, stagedErr := runGit(ctx, root, "diff", "--cached", "--no-ext-diff", "--unified=60", "--", ".")
	parts := make([]string, 0, 2)
	if strings.TrimSpace(staged) != "" {
		parts = append(parts, "[staged]\n"+staged)
	}
	if strings.TrimSpace(unstaged) != "" {
		parts = append(parts, "[unstaged]\n"+unstaged)
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n\n"), nil
	}
	if unstagedErr != nil {
		return "", unstagedErr
	}
	return "", stagedErr
}

func collectDiffCheck(ctx context.Context, root string) (string, error) {
	check, err := runGit(ctx, root, "diff", "HEAD", "--check", "--", ".")
	if err == nil {
		return check, nil
	}
	unstaged, unstagedErr := runGit(ctx, root, "diff", "--check", "--", ".")
	staged, stagedErr := runGit(ctx, root, "diff", "--cached", "--check", "--", ".")
	parts := make([]string, 0, 2)
	if strings.TrimSpace(staged) != "" {
		parts = append(parts, "[staged]\n"+staged)
	}
	if strings.TrimSpace(unstaged) != "" {
		parts = append(parts, "[unstaged]\n"+unstaged)
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n\n"), errors.New("git diff check reported issues")
	}
	// An unborn repository has no HEAD, but a plain diff/check can still be a
	// successful empty check. Do not turn that normal state into a finding.
	if unstagedErr == nil || stagedErr == nil {
		return "", nil
	}
	if unstagedErr != nil {
		return "", unstagedErr
	}
	return "", stagedErr
}

func untrackedFiles(ctx context.Context, root string) []string {
	raw, err := runGit(ctx, root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, path := range strings.Split(raw, "\x00") {
		path = filepath.ToSlash(strings.TrimSpace(path))
		if path == "" || isHiddenReviewPath(path) || seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	sort.Strings(out)
	return out
}

func appendUntrackedContent(root, diff string, paths []string, max int) (string, bool) {
	truncated := false
	for _, rel := range paths {
		if pathEscapesRoot(rel) || isHiddenReviewPath(rel) {
			continue
		}
		if isSensitiveReviewPath(rel) {
			marker := "\n\n[sensitive untracked file omitted: " + rel + "]"
			if len(diff)+len(marker) > max {
				return diff, true
			}
			diff += marker
			continue
		}
		if max > 0 && len(diff) >= max {
			return diff, true
		}
		full := filepath.Join(root, filepath.FromSlash(rel))
		body, err := os.ReadFile(full)
		if err != nil || !utf8.Valid(body) {
			continue
		}
		remaining := max - len(diff)
		if remaining <= 0 {
			return diff, true
		}
		block := "\n\n[untracked file: " + rel + "]\n" + string(body)
		if len(block) > remaining {
			diff += truncateUTF8(block, remaining)
			return diff, true
		}
		diff += block
	}
	return diff, truncated
}

func isSensitiveReviewPath(path string) bool {
	normalized := filepath.ToSlash(strings.TrimSpace(path))
	base := strings.ToLower(filepath.Base(normalized))
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".npmrc" || base == ".pypirc" || base == ".netrc" || base == "dockerconfig.json" || base == "kubeconfig" || base == "id_rsa" || base == "id_dsa" || base == "id_ecdsa" || base == "id_ed25519" || base == "id_ed25519_sk" || base == "credentials" || base == "credentials.json" || base == "secrets.json" {
		return true
	}
	for _, segment := range strings.Split(strings.ToLower(normalized), "/") {
		if segment == ".ssh" || segment == "secrets" || segment == "private" {
			return true
		}
	}
	for _, suffix := range []string{".pem", ".key", ".crt", ".csr", ".der", ".p12", ".pfx", ".jks", ".keystore", ".ovpn", ".tfstate", ".tfstate.backup"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

// IsSensitivePath reports whether a workspace-relative path commonly contains
// credentials or private key material. It is exported so read-only consumers
// such as the review tool profile can apply the same deny policy as evidence
// collection.
func IsSensitivePath(path string) bool {
	return isSensitiveReviewPath(path)
}

// IsReviewExcludedPath reports whether a path must be omitted from reviewer
// input. Internal state directories are excluded in addition to sensitive
// credential files because they can contain prompts, tool output, or tokens.
func IsReviewExcludedPath(path string) bool {
	return isHiddenReviewPath(path) || isSensitiveReviewPath(path)
}

// redactSensitiveDiff removes patch bodies for sensitive paths while retaining
// a marker so the reviewer knows the evidence is intentionally incomplete.
func redactSensitiveDiff(diff string) string {
	if strings.TrimSpace(diff) == "" {
		return diff
	}
	lines := strings.Split(diff, "\n")
	var out []string
	redacting := false
	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			redacting = false
			fields := strings.Fields(line)
			sensitive := false
			for _, field := range fields[2:] {
				field = strings.TrimPrefix(field, "a/")
				field = strings.TrimPrefix(field, "b/")
				if IsReviewExcludedPath(field) {
					sensitive = true
				}
			}
			if sensitive {
				path := "sensitive file"
				if len(fields) >= 4 {
					path = strings.TrimPrefix(fields[3], "b/")
				}
				out = append(out, "[sensitive diff omitted: "+path+"]")
				redacting = true
				continue
			}
		}
		if !redacting {
			out = append(out, line)
		}
	}
	return redactSensitiveLiterals(strings.Join(out, "\n"))
}

// RedactSensitiveDiff removes patch bodies for credential-bearing paths while
// retaining a bounded marker for callers that need to explain incomplete
// evidence to a reviewer.
func RedactSensitiveDiff(diff string) string {
	return redactSensitiveDiff(diff)
}

func redactSensitiveLiterals(value string) string {
	if value == "" {
		return value
	}
	return policy.RedactText(sensitiveLiteralPattern.ReplaceAllString(value, "$1[REDACTED]"))
}

// RedactSensitiveText applies conservative credential-literal masking to
// reviewer-bound summaries and tool output. It does not mutate the source
// workspace or the execution transcript.
func RedactSensitiveText(value string) string {
	return redactSensitiveLiterals(value)
}

func runGit(ctx context.Context, root string, args ...string) (string, error) {
	cmd := backgroundprocess.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...)
	var stdout, stderr limitedOutput
	stdout.Max = DefaultMaxGitOutput
	stderr.Max = DefaultMaxOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	outputSuffix := func(value string, truncated bool) string {
		if truncated {
			return value + "\n...[git output truncated]"
		}
		return value
	}
	if err != nil && stderr.Len() > 0 {
		return strings.TrimSpace(outputSuffix(stderr.String(), stderr.Truncated)), err
	}
	return strings.TrimSpace(outputSuffix(stdout.String(), stdout.Truncated)), err
}

func parseChangedFiles(status string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(status, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "##") {
			continue
		}
		if len(line) < 4 {
			continue
		}
		line = strings.TrimSpace(line[3:])
		if arrow := strings.Index(line, " -> "); arrow >= 0 {
			line = strings.TrimSpace(line[arrow+4:])
		}
		line = strings.Trim(line, "\"")
		if line != "" && !IsReviewExcludedPath(line) && !seen[line] {
			seen[line] = true
			out = append(out, filepath.ToSlash(line))
		}
	}
	sort.Strings(out)
	return out
}

func isHiddenReviewPath(path string) bool {
	path = filepath.ToSlash(strings.TrimSpace(path))
	if path == "" {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == ".agent" || segment == ".git" {
			return true
		}
	}
	return false
}

func listFiles(root string, limit int) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			switch strings.ToLower(entry.Name()) {
			case ".git", ".agent", "node_modules", "vendor", "dist", "build", "target":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr == nil && !IsReviewExcludedPath(rel) {
			out = append(out, filepath.ToSlash(rel))
		}
		if limit > 0 && len(out) >= limit {
			return filepath.SkipAll
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// Prompt returns a strict review instruction suitable for a no-write model
// turn. The model may use read-only tools and the caller's allowlisted verifier.
func Prompt(goal, final string, evidence Evidence) string {
	goal = redactSensitiveLiterals(goal)
	final = redactSensitiveLiterals(final)
	evidence.Diff = redactSensitiveLiterals(evidence.Diff)
	evidence.RunSummary = redactSensitiveLiterals(evidence.RunSummary)
	return fmt.Sprintf(`你是主 Agent 的只读代码审查员。请审查当前任务是否真正完成，不要修改文件、不要执行非验证命令、不要编造测试结果。必要时只能调用 workspace_verify 运行项目已有的安全测试/构建命令。

任务:
%s

主 Agent 最终说明:
%s

已采集证据:
工作区: %s
Git 状态:
%s
Diff 检查: %s
快照错误: %s
文件证据模式: %s
快照清单截断: %v
变更文件:
%s
当前文件清单（路径/大小/哈希）:
%s
主运行摘要:
%s
Diff:
%s
验证检查:
%s

检查重点：任务目标是否完成、修改是否正确且最小、是否遗漏错误处理/边界条件/测试、是否引入安全或兼容性回归。只根据证据判断；不确定的事项列为 finding 而不是断言通过。
只输出 JSON，不要 markdown 围栏：
{"pass":true,"summary":"...","findings":[{"severity":"low|medium|high|critical","file":"相对路径","line":0,"issue":"问题","recommendation":"修复建议","evidence":"证据"}]}
当存在 medium/high/critical finding 时，pass 必须为 false。`,
		goal, final, filepath.ToSlash(evidence.Root), evidence.Status, evidence.DiffCheck, evidence.SnapshotError, evidence.FileMode, evidence.SnapshotTruncated,
		strings.Join(evidence.ChangedFiles, ", "), formatFiles(evidence.Files), evidence.RunSummary, evidence.Diff, formatChecks(evidence.Checks))
}

func formatFiles(files []FileInfo) string {
	if len(files) == 0 {
		return "未采集文件快照"
	}
	var b strings.Builder
	for _, file := range files {
		fmt.Fprintf(&b, "- %s (%d bytes", file.Path, file.Size)
		if file.SHA256 != "" {
			fmt.Fprintf(&b, ", sha256=%s", file.SHA256)
		}
		b.WriteString(")\n")
	}
	return compact(b.String(), 12000)
}

func formatChecks(checks []Check) string {
	if len(checks) == 0 {
		return "未执行自动验证"
	}
	var b strings.Builder
	for _, check := range checks {
		fmt.Fprintf(&b, "- [%s] %s", check.Status, check.Command)
		if check.ExitCode != 0 {
			fmt.Fprintf(&b, " exit=%d", check.ExitCode)
		}
		if check.Error != "" {
			fmt.Fprintf(&b, ": %s", compact(redactSensitiveLiterals(check.Error), 500))
		}
		if check.Output != "" {
			fmt.Fprintf(&b, " output=%s", compact(redactSensitiveLiterals(check.Output), 800))
		}
		b.WriteByte('\n')
	}
	return compact(b.String(), 10000)
}

// Parse accepts a JSON object surrounded by prose or a markdown code fence,
// while rejecting malformed output rather than silently treating it as pass.
func Parse(raw string) (Report, error) {
	original := raw
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Report{Pass: false, Summary: "审查模型返回为空", Raw: ""}, errors.New("review output is empty")
	}
	parsedJSON := raw
	var parsed Report
	if err := json.Unmarshal([]byte(parsedJSON), &parsed); err != nil {
		parsedJSON = extractObject(raw)
		if parsedJSON == "" || json.Unmarshal([]byte(parsedJSON), &parsed) != nil {
			return Report{Pass: false, Summary: "审查模型输出不是有效 JSON", Raw: boundedReviewRaw(original)}, fmt.Errorf("parse review JSON")
		}
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal([]byte(parsedJSON), &shape); err != nil {
		return Report{Pass: false, Summary: "审查模型输出不是 JSON 对象", Raw: boundedReviewRaw(original)}, fmt.Errorf("parse review JSON object")
	}
	passRaw, ok := shape["pass"]
	if !ok {
		return Report{Pass: false, Summary: "审查报告缺少 pass 字段", Raw: boundedReviewRaw(original)}, errors.New("review output missing pass")
	}
	if value := strings.TrimSpace(string(passRaw)); value != "true" && value != "false" {
		return Report{Pass: false, Summary: "审查报告 pass 字段不是布尔值", Raw: boundedReviewRaw(original)}, errors.New("review pass must be boolean")
	}
	var pass bool
	if err := json.Unmarshal(passRaw, &pass); err != nil {
		return Report{Pass: false, Summary: "审查报告 pass 字段不是布尔值", Raw: boundedReviewRaw(original)}, errors.New("review pass must be boolean")
	}
	parsed.Raw = boundedReviewRaw(original)
	parsed.Summary = compact(redactSensitiveLiterals(parsed.Summary), MaxFindingField)
	if parsed.Summary == "" {
		if parsed.Pass {
			parsed.Summary = "未发现需要修复的问题"
		} else {
			parsed.Summary = "审查发现问题"
		}
	}
	if len(parsed.Findings) > MaxFindings {
		parsed.Findings = parsed.Findings[:MaxFindings]
		parsed.Pass = false
	}
	for i := range parsed.Findings {
		parsed.Findings[i].Severity = normalizeSeverity(parsed.Findings[i].Severity)
		parsed.Findings[i].File = normalizeFindingPath(parsed.Findings[i].File)
		parsed.Findings[i].Issue = compact(redactSensitiveLiterals(parsed.Findings[i].Issue), MaxFindingField)
		parsed.Findings[i].Recommendation = compact(redactSensitiveLiterals(parsed.Findings[i].Recommendation), MaxFindingField)
		parsed.Findings[i].Evidence = compact(redactSensitiveLiterals(parsed.Findings[i].Evidence), MaxFindingField)
		if parsed.Findings[i].Line < 0 {
			parsed.Findings[i].Line = 0
		}
	}
	// The model's pass/fail status describes the review result, so a concrete
	// medium-or-higher finding is a failed review even when its evidence is too
	// weak to authorize an automatic repair. HasActionable deliberately keeps
	// the stricter evidence requirement for repair and strict-gate decisions.
	if hasBlockingFinding(parsed) {
		parsed.Pass = false
	}
	if parsed.CreatedAt.IsZero() {
		parsed.CreatedAt = time.Now().UTC()
	}
	return parsed, nil
}

func normalizeFindingPath(path string) string {
	path = filepath.ToSlash(strings.TrimSpace(path))
	if path == "" || filepath.IsAbs(path) || strings.Contains(path, ":") || strings.Contains(path, "\\") || path == "." || path == ".." || strings.HasPrefix(path, "../") || strings.Contains(path, "/../") {
		return ""
	}
	return path
}

func extractObject(raw string) string {
	for start := strings.Index(raw, "{"); start >= 0; {
		candidate := raw[start:]
		dec := json.NewDecoder(strings.NewReader(candidate))
		var value map[string]any
		if err := dec.Decode(&value); err == nil {
			if _, ok := value["pass"]; ok {
				end := int(dec.InputOffset())
				if end > 0 && end <= len(candidate) {
					return candidate[:end]
				}
			}
		}
		next := strings.Index(raw[start+1:], "{")
		if next < 0 {
			break
		}
		start += next + 1
	}
	return ""
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "blocker":
		return "critical"
	case "high", "major":
		return "high"
	case "medium", "moderate", "warning":
		return "medium"
	case "low", "minor":
		return "low"
	case "info", "informational":
		return "info"
	default:
		return "medium"
	}
}

func HasActionable(report Report) bool {
	for _, finding := range report.Findings {
		if IsActionableFinding(finding) {
			return true
		}
	}
	return false
}

// IsActionableFinding is the repair gate shared by the review loop and callers
// that need to construct a focused repair prompt. Evidence is mandatory so an
// uncertain model observation cannot directly authorize a source edit.
func IsActionableFinding(finding Finding) bool {
	switch normalizeSeverity(finding.Severity) {
	case "medium", "high", "critical":
		return strings.TrimSpace(finding.Issue) != "" && strings.TrimSpace(finding.Evidence) != ""
	default:
		return false
	}
}

func hasBlockingFinding(report Report) bool {
	for _, finding := range report.Findings {
		switch normalizeSeverity(finding.Severity) {
		case "medium", "high", "critical":
			if strings.TrimSpace(finding.Issue) != "" {
				return true
			}
		}
	}
	return false
}

func Save(path string, report Report) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("review report path is empty")
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// BuildReflection creates a bounded Markdown note from the review facts. The
// output is deliberately a summary rather than a second copy of the source
// diff, so it remains useful for humans and safe to retain in the workspace.
func BuildReflection(opts ReflectionOptions) string {
	report := opts.Report
	status := "PASS"
	if !report.Pass {
		status = "FINDINGS"
	}
	createdAt := report.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Self-review reflection\n\n- Status: `%s`\n- Created: `%s`\n\n", status, createdAt.UTC().Format(time.RFC3339))
	b.WriteString("## Goal\n\n")
	b.WriteString(reflectionText(opts.Goal, 3000))
	b.WriteString("\n\n## Result\n\n")
	b.WriteString(reflectionText(opts.Final, 4000))
	b.WriteString("\n\n## Review\n\n")
	fmt.Fprintf(&b, "- Summary: %s\n- Workspace: `%s`\n- Git status: %s\n- Diff check: %s\n", reflectionText(report.Summary, 1200), filepath.ToSlash(opts.Evidence.Root), reflectionText(opts.Evidence.Status, 500), reflectionText(opts.Evidence.DiffCheck, 800))
	if opts.Evidence.SnapshotError != "" {
		fmt.Fprintf(&b, "- Snapshot error: %s\n", reflectionText(opts.Evidence.SnapshotError, 800))
	}
	if opts.Evidence.SnapshotTruncated {
		b.WriteString("- Snapshot inventory: truncated at the configured file limit\n")
	}
	if len(opts.Evidence.ChangedFiles) > 0 {
		label := "Changed files"
		if opts.Evidence.FileMode == "inventory" {
			label = "Reviewed file inventory"
		}
		fmt.Fprintf(&b, "- %s:\n", label)
		for i, path := range opts.Evidence.ChangedFiles {
			if i >= 100 {
				fmt.Fprintf(&b, "  - ...and %d more\n", len(opts.Evidence.ChangedFiles)-i)
				break
			}
			fmt.Fprintf(&b, "  - `%s`\n", filepath.ToSlash(path))
		}
	}
	if len(opts.Evidence.Checks) > 0 {
		b.WriteString("\n## Verification\n\n")
		for _, check := range opts.Evidence.Checks {
			fmt.Fprintf(&b, "- `%s` -> **%s**", reflectionText(check.Command, 500), reflectionText(check.Status, 80))
			if check.Error != "" {
				fmt.Fprintf(&b, ": %s", reflectionText(check.Error, 800))
			}
			b.WriteByte('\n')
		}
	}
	if len(report.Findings) > 0 {
		b.WriteString("\n## Findings\n\n")
		for i, finding := range report.Findings {
			if i >= MaxFindings {
				break
			}
			if strings.TrimSpace(finding.Issue) == "" {
				continue
			}
			location := finding.File
			if finding.Line > 0 {
				location = fmt.Sprintf("%s:%d", location, finding.Line)
			}
			fmt.Fprintf(&b, "- **%s** `%s`: %s\n", reflectionText(finding.Severity, 80), filepath.ToSlash(location), reflectionText(finding.Issue, 1200))
			if finding.Recommendation != "" {
				fmt.Fprintf(&b, "  - Recommendation: %s\n", reflectionText(finding.Recommendation, 1000))
			}
			if finding.Evidence != "" {
				fmt.Fprintf(&b, "  - Evidence: %s\n", reflectionText(finding.Evidence, 1000))
			}
		}
	}
	b.WriteString("\n## Next step\n\n")
	if report.Pass {
		b.WriteString("Keep the current verification coverage and re-run this review after the next meaningful change.\n")
	} else if HasActionable(report) {
		b.WriteString("Repair only evidence-backed findings, run the relevant checks, and perform another independent review.\n")
	} else {
		b.WriteString("The report needs human confirmation before any automatic repair because the available evidence is incomplete.\n")
	}
	return compact(b.String(), 24000)
}

func reflectionText(value string, max int) string {
	value = strings.TrimSpace(redactSensitiveLiterals(value))
	if value == "" {
		return "(none)"
	}
	return compact(value, max)
}

// SaveReflection atomically writes a private reflection note.
func SaveReflection(path, content string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("reflection path is empty")
	}
	if len(content) > MaxReflectionBytes {
		return fmt.Errorf("reflection exceeds %d bytes", MaxReflectionBytes)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".reflection-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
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

func truncateUTF8(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func boundedReviewRaw(value string) string {
	return truncateUTF8(redactSensitiveLiterals(value), MaxReportRawBytes)
}

func compact(value string, max int) string {
	value = strings.TrimSpace(value)
	if max > 0 && len(value) > max {
		const suffix = "..."
		if max <= len(suffix) {
			return truncateUTF8(value, max)
		}
		return truncateUTF8(value, max-len(suffix)) + suffix
	}
	return value
}
