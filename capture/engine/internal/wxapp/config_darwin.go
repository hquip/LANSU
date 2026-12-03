package wxapp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"lansu/captureengine/internal/wxhostmac"
)

type darwinConfig struct {
	Root string `json:"root_dir"`
	Mode string `json:"display_mode"`
}

func (m *Manager) SetConfigPath(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configPath = path
	var cfg darwinConfig
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &cfg) == nil {
		if mode, err := NormalizeDisplayMode(cfg.Mode); err == nil {
			cfg.Mode = mode
			m.config = cfg
		}
	}
}

func (m *Manager) saveConfig(cfg darwinConfig) error {
	if m.configPath != "" {
		b, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		dir := filepath.Dir(m.configPath)
		f, err := os.CreateTemp(dir, ".wxdesk-config-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, writeErr := f.Write(b)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
		if err := os.Rename(f.Name(), m.configPath); err != nil {
			return err
		}
	}
	m.config = cfg
	return nil
}

func (m *Manager) DataRoot() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config.Root != "" {
		return m.config.Root
	}
	root, _ := wxhostmac.HostDataRoot()
	return root
}

func (m *Manager) SetDataRoot(root string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if root != "" {
		if err := validateDarwinDataRoot(root); err != nil {
			return err
		}
	}
	return m.saveConfig(darwinConfig{Root: root, Mode: m.config.Mode})
}

func validateDarwinDataRoot(root string) error {
	base, err := wxhostmac.SandboxDataRoot()
	if err != nil {
		return err
	}
	if !filepath.IsAbs(root) {
		return errors.New("小程序数据目录必须为绝对路径")
	}
	rel, err := filepath.Rel(base, root)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("macOS 宿主的运行目录必须位于其沙箱 Documents 内：" + base)
	}
	return nil
}

func (m *Manager) DisplayMode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config.Mode
}
