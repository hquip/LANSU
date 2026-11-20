package apitest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"lansu/config"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed sources
var sources embed.FS

type Config struct {
	Node    string
	Python  string
	Enabled bool
}

func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "apitest", "config.json")
}
func LoadConfig(dataDir string) (Config, error) {
	var value Config
	body, err := os.ReadFile(ConfigPath(dataDir))
	if err != nil {
		return value, err
	}
	if len(body) > 65536 {
		return value, errors.New("oversized APITest configuration")
	}
	err = json.Unmarshal(body, &value)
	if err == nil {
		value.Node = config.RelocateRuntimePath(dataDir, value.Node)
		value.Python = config.RelocateRuntimePath(dataDir, value.Python)
	}
	return value, err
}
func Extract(dataDir string) (string, error) {
	hash := sha256.New()
	err := fs.WalkDir(sources, "sources", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		body, err := sources.ReadFile(path)
		if err != nil {
			return err
		}
		hash.Write([]byte(path))
		hash.Write(body)
		return nil
	})
	if err != nil {
		return "", err
	}
	root := filepath.Join(dataDir, "runtime", "apitest", "code", hex.EncodeToString(hash.Sum(nil))[:20])
	err = fs.WalkDir(sources, "sources", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel("sources", path)
		if err != nil || !filepath.IsLocal(relative) {
			return errors.New("invalid embedded path")
		}
		target := filepath.Join(root, relative)
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		body, err := sources.ReadFile(path)
		if err != nil {
			return err
		}
		if old, err := os.ReadFile(target); err == nil && bytes.Equal(old, body) {
			return nil
		}
		file, err := os.CreateTemp(filepath.Dir(target), ".apitest-*")
		if err != nil {
			return err
		}
		defer os.Remove(file.Name())
		if _, err = file.Write(body); err != nil {
			file.Close()
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		for attempt := 0; attempt < 30; attempt++ {
			if err = os.Rename(file.Name(), target); err == nil {
				return nil
			}
			if old, e := os.ReadFile(target); e == nil && bytes.Equal(old, body) {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return err
	})
	return root, err
}
func Run(ctx context.Context, dataDir string, stdin io.Reader, stdout, stderr io.Writer) error {
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	cfg, err := LoadConfig(dataDir)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return errors.New("APITest is disabled")
	}
	for _, path := range []string{cfg.Node, cfg.Python} {
		if !filepath.IsAbs(path) {
			return errors.New("APITest runtime paths must be absolute")
		}
		if _, err = os.Stat(path); err != nil {
			return errors.New("APITest runtime is unavailable")
		}
	}
	root, err := Extract(dataDir)
	if err != nil {
		return err
	}
	ownerTask, ownerSession := "", ""
	scope := os.Getenv("LANSU_APITEST_TASK_ROOT")
	inspection := scope == ""
	if inspection {
		scope = filepath.Join(dataDir, "runtime", "apitest", "inspection", strconv.Itoa(os.Getpid()))
	} else {
		scope, err = filepath.Abs(scope)
		if err != nil {
			return err
		}
		relative, e := filepath.Rel(dataDir, scope)
		parts := strings.Split(filepath.ToSlash(relative), "/")
		if e != nil || !filepath.IsLocal(relative) || len(parts) != 2 || (parts[0] != "tasks" && parts[0] != "sessions") {
			return errors.New("APITest scope must be an owned task or session")
		}
		if parts[0] == "sessions" {
			ownerSession = parts[1]
		}
		if parts[0] == "tasks" {
			ownerTask = parts[1]
			id, e := strconv.ParseInt(parts[1], 10, 64)
			if e != nil || id <= 0 || os.Getenv("LANSU_APITEST_TASK_ID") != parts[1] {
				return errors.New("APITest task scope mismatch")
			}
		}
	}
	if err = os.MkdirAll(scope, 0700); err != nil {
		return err
	}
	if inspection {
		defer os.Remove(scope)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	configurationPath, _ := filepath.Abs(config.Path())
	env := append(os.Environ(), "LANSU_CONFIG="+configurationPath, "LANSU_APITEST_TASK_ID="+ownerTask, "LANSU_APITEST_SESSION_ID="+ownerSession, "LANSU_APITEST_EMBEDDED=1", "LANSU_APITEST_DATA_DIR="+dataDir, "LANSU_APITEST_TASK_ROOT="+scope, "LANSU_APITEST_HOST="+executable, "LANSU_APITEST_PYTHON="+cfg.Python, "APITEST_SESSION_DIR="+filepath.Join(scope, ".apitest"), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1")
	command := exec.CommandContext(ctx, cfg.Node, filepath.Join(root, "server.js"))
	hideWindow(command)
	command.Dir = scope
	command.Env = env
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	if err = command.Run(); err != nil {
		return fmt.Errorf("APITest runtime exited: %w", err)
	}
	return nil
}
func SamePath(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
