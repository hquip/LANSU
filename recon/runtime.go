// Package recon embeds the user-selected asset-intelligence MCP sources.
package recon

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
	"time"
)

//go:embed sources
var sourceFiles embed.FS

type ServiceConfig struct {
	Python  string
	EnvFile string
	Enabled bool
}
type Config struct {
	AssetX ServiceConfig
	Cehui  ServiceConfig
}

func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "recon", "config.json")
}
func LoadConfig(dataDir string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(ConfigPath(dataDir))
	if err != nil {
		return cfg, err
	}
	if len(data) > 65536 {
		return cfg, errors.New("recon configuration oversized")
	}
	err = json.Unmarshal(data, &cfg)
	if err == nil {
		cfg.AssetX.Python = config.RelocateRuntimePath(dataDir, cfg.AssetX.Python)
		cfg.AssetX.EnvFile = config.RelocateRuntimePath(dataDir, cfg.AssetX.EnvFile)
		cfg.Cehui.Python = config.RelocateRuntimePath(dataDir, cfg.Cehui.Python)
		cfg.Cehui.EnvFile = config.RelocateRuntimePath(dataDir, cfg.Cehui.EnvFile)
	}
	return cfg, err
}
func SaveConfig(dataDir string, cfg Config) error {
	for _, entry := range []ServiceConfig{cfg.AssetX, cfg.Cehui} {
		if !entry.Enabled {
			continue
		}
		if !filepath.IsAbs(entry.Python) || !filepath.IsAbs(entry.EnvFile) {
			return errors.New("recon Python and environment file must be absolute paths")
		}
		for _, path := range []string{entry.Python, entry.EnvFile} {
			info, err := os.Stat(path)
			if err != nil || info.IsDir() {
				return errors.New("recon Python/environment file is unavailable")
			}
		}
	}
	path := ConfigPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}
func Extract(dataDir string) (string, error) {
	hash := sha256.New()
	if err := fs.WalkDir(sourceFiles, "sources", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := sourceFiles.ReadFile(path)
		if err != nil {
			return err
		}
		hash.Write([]byte(path))
		hash.Write(data)
		return nil
	}); err != nil {
		return "", err
	}
	root := filepath.Join(dataDir, "runtime", "recon", "code", hex.EncodeToString(hash.Sum(nil))[:20])
	err := fs.WalkDir(sourceFiles, "sources", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel("sources", path)
		if err != nil || !filepath.IsLocal(relative) {
			return errors.New("invalid embedded recon path")
		}
		target := filepath.Join(root, relative)
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		data, err := sourceFiles.ReadFile(path)
		if err != nil {
			return err
		}
		if old, err := os.ReadFile(target); err == nil && string(old) == string(data) {
			return nil
		}
		return writeAtomic(target, data)
	})
	return root, err
}
func Run(ctx context.Context, dataDir, service string, stdin io.Reader, stdout, stderr io.Writer) error {
	cfg, err := LoadConfig(dataDir)
	if err != nil {
		return fmt.Errorf("recon configuration: %w", err)
	}
	var selected ServiceConfig
	switch service {
	case "assetx":
		selected = cfg.AssetX
	case "cehui":
		selected = cfg.Cehui
	default:
		return errors.New("choose assetx or cehui")
	}
	if !selected.Enabled {
		return errors.New("selected recon source is disabled")
	}
	if selected.Python == "" || selected.EnvFile == "" {
		return errors.New("recon source is not configured")
	}
	root, err := Extract(dataDir)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, selected.Python, "-X", "utf8", "-u", filepath.Join(root, "launch.py"), service)
	hideWindow(command)
	command.Dir = root
	envFile := os.Getenv("LANSU_MCP_ENV_FILE")
	if envFile == "" {
		envFile = selected.EnvFile
	}
	command.Env = append(os.Environ(), "LANSU_MCP_ENV_FILE="+envFile, "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	command.WaitDelay = 0
	return command.Run()
}

func writeAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".recon-source-*")
	if err != nil {
		return err
	}
	defer file.Close()
	defer os.Remove(file.Name())
	if err = file.Chmod(0600); err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	var last error
	for attempt := 0; attempt < 20; attempt++ {
		if err := replaceFile(file.Name(), path); err == nil {
			return nil
		} else {
			last = err
		}
		if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return last
}
