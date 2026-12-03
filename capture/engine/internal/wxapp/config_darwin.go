package wxapp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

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
	if root != "" && !filepath.IsAbs(root) {
		return errors.New("小程序数据目录必须为绝对路径")
	}
	return m.saveConfig(darwinConfig{Root: root, Mode: m.config.Mode})
}

func (m *Manager) DisplayMode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config.Mode
}
