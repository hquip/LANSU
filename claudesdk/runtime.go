// Package claudesdk hosts the official Anthropic Agent SDK through a versioned
// Node sidecar. Credentials stay in the host's model relay, never in this config.
package claudesdk

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"lansu/config"
)

//go:embed sources/runner.mjs sources/package.json sources/package-lock.json
var sources embed.FS

type Config struct {
	Node     string `json:"node"`
	SDKEntry string `json:"sdk_entry"`
}

func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "claude-sdk", "config.json")
}
func LoadConfig(dataDir string) (Config, error) {
	var cfg Config
	raw, err := os.ReadFile(ConfigPath(dataDir))
	if err != nil {
		return cfg, fmt.Errorf("Claude Agent SDK runtime is not installed; run scripts/install-claude-agent-sdk.ps1")
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &cfg) != nil {
		return cfg, fmt.Errorf("invalid Claude Agent SDK runtime configuration")
	}
	cfg.Node = config.RelocateRuntimePath(dataDir, cfg.Node)
	cfg.SDKEntry = config.RelocateRuntimePath(dataDir, cfg.SDKEntry)
	for _, name := range []string{cfg.Node, cfg.SDKEntry} {
		if !filepath.IsAbs(name) {
			return cfg, fmt.Errorf("Claude SDK runtime paths must be absolute")
		}
		info, e := os.Stat(name)
		if e != nil || !info.Mode().IsRegular() {
			return cfg, fmt.Errorf("Claude SDK runtime dependency is unavailable")
		}
	}
	return cfg, nil
}

func Extract(dataDir string) (string, error) {
	body, err := sources.ReadFile("sources/runner.mjs")
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(body)
	dir := filepath.Join(dataDir, "runtime", "claude-sdk", "code", hex.EncodeToString(hash[:])[:20])
	if err = os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "runner.mjs")
	if existing, e := os.ReadFile(path); e == nil && sha256.Sum256(existing) == hash {
		return path, nil
	}
	tmp, err := os.CreateTemp(dir, ".runner-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(body); err != nil {
		tmp.Close()
		return "", err
	}
	if err = tmp.Close(); err != nil {
		return "", err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return path, nil
}
