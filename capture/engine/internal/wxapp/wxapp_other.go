//go:build !windows && !linux && !darwin

package wxapp

import (
	"context"

	"lansu/captureengine/internal/wxhost"
)

// Manager is the platform stub: every operation reports ErrUnsupported.
type Manager struct {
	runtime wxhost.Runtime
}

// NewManager returns a stub manager; hosts and cdp are accepted for call-site
// symmetry with the Windows implementation.
func NewManager(hosts any, cdp any, runtime wxhost.Runtime, logf func(string)) *Manager {
	return &Manager{runtime: runtime}
}

// SetRuntime records the runtime the surface would launch on Windows.
func (m *Manager) SetRuntime(rt wxhost.Runtime) { m.runtime = rt }

// SetDevTools is a no-op off Windows.
func (m *Manager) SetDevTools(any) {}

// SetAuth is a no-op off Windows.
func (m *Manager) SetAuth(any) {}

// SetDataRoot is a no-op off Windows.
func (m *Manager) SetDataRoot(string) error { return ErrUnsupported }

// DataRoot returns empty off Windows.
func (m *Manager) DataRoot() string { return "" }

// DisplayMode always reports DisplayEmbedded off Windows.
func (m *Manager) DisplayMode() string { return DisplayEmbedded }

// SetDisplayMode is unsupported off Windows.
func (m *Manager) SetDisplayMode(mode, windowID string) (int, error) { return 0, ErrUnsupported }

// Show is unsupported off Windows.
func (m *Manager) Show(id string) (map[string]any, error) { return nil, ErrUnsupported }

// SetConfigPath is a no-op off Windows.
func (m *Manager) SetConfigPath(string) {}

// Available always reports false off Windows.
func (m *Manager) Available() bool { return false }

// Environment reports the unsupported platform.
func (m *Manager) Environment() Environment {
	return Environment{Mode: Mode, Note: ErrUnsupported.Error()}
}

// Windows is never satisfiable off Windows.
func (m *Manager) Windows() ([]Window, error) { return nil, ErrUnsupported }

// Launch is unavailable off Windows.
func (m *Manager) Launch(id string) (wxhost.Status, error) { return wxhost.Status{}, ErrUnsupported }

// OpenApplet is unavailable off Windows.
func (m *Manager) OpenApplet(ctx context.Context, opts OpenOptions) (map[string]any, error) {
	return nil, ErrUnsupported
}

// Stop is unavailable off Windows.
func (m *Manager) Stop(id string) error { return ErrUnsupported }

// Screenshot is unavailable off Windows.
func (m *Manager) Screenshot(id string) ([]byte, error) { return nil, ErrUnsupported }

// Tap is unavailable off Windows.
func (m *Manager) Tap(id string, x, y, width, height int) error { return ErrUnsupported }

// Input is unavailable off Windows.
func (m *Manager) Input(id, text string) error { return ErrUnsupported }

// Key is unavailable off Windows.
func (m *Manager) Key(id, key string) error { return ErrUnsupported }

// Scroll is unavailable off Windows.
func (m *Manager) Scroll(id string, delta int) error { return ErrUnsupported }

// DevtoolsPort has no port to report off Windows.
func (m *Manager) DevtoolsPort() uint16 { return 0 }
