// Package orchestrate provides on-demand execution-environment abstractions
// (local or future remote/container/SSH targets) and an allowlisted,
// declarative multi-step tool pipeline runner ("codemode") that executes
// composed tool sequences with bounded steps, timeouts, and full audit trace.
package orchestrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultEnvMaxOutputBytes = 1 << 20 // 1 MiB
	defaultEnvReadBytes      = 4 << 20 // 4 MiB
)

// ExecRequest configures one command invocation inside an Environment.
type ExecRequest struct {
	Argv           []string      `json:"argv"`
	Dir            string        `json:"dir,omitempty"` // relative to Environment.WorkDir or absolute within it
	Env            []string      `json:"env,omitempty"`
	Stdin          string        `json:"stdin,omitempty"`
	Timeout        time.Duration `json:"timeout,omitempty"`
	MaxOutputBytes int           `json:"max_output_bytes,omitempty"`
}

// ExecResult captures command output and exit metadata.
type ExecResult struct {
	ExitCode  int           `json:"exit_code"`
	Stdout    string        `json:"stdout,omitempty"`
	Stderr    string        `json:"stderr,omitempty"`
	Truncated bool          `json:"truncated,omitempty"`
	Duration  time.Duration `json:"duration"`
}

// FileStat describes one file or directory inside an Environment.
type FileStat struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	IsDir   bool      `json:"is_dir"`
	ModTime time.Time `json:"mod_time"`
}

// DirEntry describes one entry returned by Environment.ListDir.
type DirEntry struct {
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size,omitempty"`
}

// Environment abstracts filesystem and process execution across local
// workspaces and remote targets (containers, SSH hosts, sandboxes).
type Environment interface {
	Kind() string
	WorkDir() string
	Exec(ctx context.Context, req ExecRequest) (ExecResult, error)
	ReadFile(ctx context.Context, path string) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte, perm os.FileMode) error
	Stat(ctx context.Context, path string) (FileStat, error)
	ListDir(ctx context.Context, path string) ([]DirEntry, error)
	Close() error
}

// LocalEnv implements Environment confined strictly inside a single workspace
// root directory (path traversal and out-of-root symlinks are rejected).
type LocalEnv struct {
	root           string
	maxOutputBytes int
	maxReadBytes   int64
}

// NewLocalEnv constructs a root-confined LocalEnv.
func NewLocalEnv(workDir string) (*LocalEnv, error) {
	if strings.TrimSpace(workDir) == "" {
		return nil, errors.New("workdir is empty")
	}
	abs, err := filepath.Abs(workDir)
	if err != nil {
		return nil, err
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		abs = resolved
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workdir %q is not a directory", abs)
	}
	return &LocalEnv{
		root:           filepath.Clean(abs),
		maxOutputBytes: defaultEnvMaxOutputBytes,
		maxReadBytes:   defaultEnvReadBytes,
	}, nil
}

func (e *LocalEnv) Kind() string    { return "local" }
func (e *LocalEnv) WorkDir() string { return e.root }
func (e *LocalEnv) Close() error    { return nil }

func (e *LocalEnv) resolvePath(relOrAbs string) (string, error) {
	if e == nil || e.root == "" {
		return "", errors.New("local environment is not initialized")
	}
	p := strings.TrimSpace(relOrAbs)
	if p == "" || p == "." {
		return e.root, nil
	}
	var candidate string
	if filepath.IsAbs(p) {
		candidate = filepath.Clean(p)
	} else {
		candidate = filepath.Clean(filepath.Join(e.root, p))
	}
	if !isWithinRoot(e.root, candidate) {
		return "", fmt.Errorf("path %q escapes workspace root", relOrAbs)
	}
	// If existing (or nearest existing ancestor), verify symlinks stay inside root.
	check := candidate
	for {
		if resolved, err := filepath.EvalSymlinks(check); err == nil {
			if !isWithinRoot(e.root, resolved) {
				return "", fmt.Errorf("symlink path %q escapes workspace root", relOrAbs)
			}
			break
		}
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		check = parent
	}
	return candidate, nil
}

func isWithinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (e *LocalEnv) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return ExecResult{}, errors.New("exec argv is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	dir := e.root
	if strings.TrimSpace(req.Dir) != "" {
		resolved, err := e.resolvePath(req.Dir)
		if err != nil {
			return ExecResult{}, err
		}
		dir = resolved
	}
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = e.maxOutputBytes
	}
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	cmd.Dir = dir
	if len(req.Env) > 0 {
		cmd.Env = append(os.Environ(), req.Env...)
	}
	if req.Stdin != "" {
		cmd.Stdin = strings.NewReader(req.Stdin)
	}
	stdout := &cappedBuffer{limit: maxOut}
	stderr := &cappedBuffer{limit: maxOut}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now()
	err := cmd.Run()
	dur := time.Since(start)
	res := ExecResult{
		Stdout:    stdout.buf.String(),
		Stderr:    stderr.buf.String(),
		Truncated: stdout.truncated || stderr.truncated,
		Duration:  dur,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			return res, nil
		}
		res.ExitCode = -1
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, err
	}
	return res, nil
}

func (e *LocalEnv) ReadFile(ctx context.Context, path string) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	target, err := e.resolvePath(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, e.maxReadBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > e.maxReadBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte read limit", path, e.maxReadBytes)
	}
	return data, nil
}

func (e *LocalEnv) WriteFile(ctx context.Context, path string, data []byte, perm os.FileMode) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	target, err := e.resolvePath(path)
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o644
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, data, perm)
}

func (e *LocalEnv) Stat(ctx context.Context, path string) (FileStat, error) {
	if ctx != nil && ctx.Err() != nil {
		return FileStat{}, ctx.Err()
	}
	target, err := e.resolvePath(path)
	if err != nil {
		return FileStat{}, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return FileStat{}, err
	}
	rel, _ := filepath.Rel(e.root, target)
	return FileStat{
		Path:    filepath.ToSlash(rel),
		Size:    info.Size(),
		IsDir:   info.IsDir(),
		ModTime: info.ModTime(),
	}, nil
}

func (e *LocalEnv) ListDir(ctx context.Context, path string) ([]DirEntry, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	target, err := e.resolvePath(path)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return nil, err
	}
	out := make([]DirEntry, 0, len(entries))
	for _, de := range entries {
		var size int64
		if info, infoErr := de.Info(); infoErr == nil {
			size = info.Size()
		}
		out = append(out, DirEntry{Name: de.Name(), IsDir: de.IsDir(), Size: size})
	}
	return out, nil
}

type cappedBuffer struct {
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return b.buf.Write(p)
	}
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		b.truncated = true
		_, _ = b.buf.Write(p[:rem])
		return len(p), nil
	}
	return b.buf.Write(p)
}
