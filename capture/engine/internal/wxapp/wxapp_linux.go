package wxapp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"lansu/captureengine/internal/wxauth"
	"lansu/captureengine/internal/wxhost"
)

var linuxAppID = regexp.MustCompile(`^wx[0-9a-fA-F]{16}$`)

type linuxAuth interface {
	EnsureLoginBuffer(context.Context, bool) (string, wxauth.Credentials, error)
	MintLaunchConfig(context.Context, string, string) (wxauth.EnvelopeResult, error)
}

type linuxInstance struct {
	profile string
	options OpenOptions
	mode    string
	session *wxhost.Session
	done    chan struct{}
}

type linuxConfig struct {
	Root string `json:"root_dir"`
	Mode string `json:"display_mode"`
}

type Manager struct {
	mu         sync.Mutex
	hosts      *wxhost.Manager
	runtime    wxhost.Runtime
	auth       linuxAuth
	proxyFn    func() (string, string)
	config     linuxConfig
	configPath string
	instances  map[string]linuxInstance
}

func NewManager(hosts *wxhost.Manager, _ any, rt wxhost.Runtime, _ func(string)) *Manager {
	return &Manager{hosts: hosts, runtime: rt, config: linuxConfig{Mode: DisplayEmbedded}, instances: make(map[string]linuxInstance)}
}

// SetProxyProvider supplies the active MITM recording proxy URL and CA path so
// Linux WMPF mini-program instances route traffic into LANSU capture.
func (m *Manager) SetProxyProvider(fn func() (string, string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyFn = fn
}

func (m *Manager) SetRuntime(rt wxhost.Runtime) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runtime = rt
}

func (m *Manager) SetAuth(auth linuxAuth) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auth = auth
}

func (m *Manager) SetDevTools(any) {}

func (m *Manager) SetConfigPath(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configPath = path
	var cfg linuxConfig
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &cfg) == nil {
		if mode, err := NormalizeDisplayMode(cfg.Mode); err == nil {
			cfg.Mode = mode
			m.config = cfg
		}
	}
}

func (m *Manager) saveConfig(cfg linuxConfig) error {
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
	root, _ := linuxProfileRoot()
	return root
}

func linuxProfileRoot() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cache, "lansu", "wmpf-linux"), nil
}

func (m *Manager) SetDataRoot(root string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if root != "" && !filepath.IsAbs(root) {
		return errors.New("小程序数据目录必须为绝对路径")
	}
	return m.saveConfig(linuxConfig{Root: root, Mode: m.config.Mode})
}

func (m *Manager) DisplayMode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config.Mode
}

func (m *Manager) SetDisplayMode(mode, windowID string) (int, error) {
	mode, err := NormalizeDisplayMode(mode)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if windowID == "" {
		return 0, m.saveConfig(linuxConfig{Root: m.config.Root, Mode: mode})
	}
	instance, ok := m.instances[windowID]
	if !ok || !instance.session.Status().Running {
		return 0, errors.New("没有正在运行的指定小程序实例")
	}
	if instance.mode == mode {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	launch, cleanup, err := m.prepare(ctx, instance.options, mode, instance.profile)
	if err != nil {
		return 0, err
	}
	if err := m.stopLocked(windowID); err != nil {
		cleanup()
		return 0, err
	}
	if _, err := m.start(instance.options, mode, launch, cleanup); err != nil {
		return 0, fmt.Errorf("旧实例已停止，无法切换到 %s: %w", mode, err)
	}
	return 1, nil
}

func (m *Manager) available() bool {
	return runtime.GOARCH == "amd64" && m.hosts != nil && m.runtime.Root != "" && wxhost.FindLinuxHostBinary() != ""
}

func (m *Manager) Available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.available()
}

func (m *Manager) Environment() Environment {
	m.mu.Lock()
	defer m.mu.Unlock()
	env := Environment{Mode: Mode, DisplayMode: m.config.Mode, PreviewOnly: true, Available: m.available(), Root: m.runtime.Root,
		RuntimeDir: m.runtime.RuntimeDir, DataRoot: m.config.Root, Product: m.runtime.Product,
		Note: "Linux x86_64 需要 RadiumWMPF 和 wmpf-linux-host；内置使用 Xvfb，外部使用本机 DISPLAY。切换会重启实例。"}
	env.AppletReady = env.Available
	for _, window := range m.windows() {
		if window.Running {
			env.Instances++
		}
		env.CDPReady = env.CDPReady || window.Connected
	}
	return env
}

func (m *Manager) windows() []Window {
	out := make([]Window, 0, len(m.instances))
	for id, instance := range m.instances {
		st := instance.session.Status()
		out = append(out, Window{ID: id, PID: st.PID, Title: st.AppID, Process: "wmpf-linux-host",
			Kind: Mode, DisplayMode: instance.mode, Running: st.Running,
			Connected: st.Running && instance.mode == DisplayEmbedded && ownsCDP(st.PID, st.DebugPort)})
	}
	return out
}

func (m *Manager) Windows() ([]Window, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.windows(), nil
}

func (m *Manager) Launch(string) (wxhost.Status, error) {
	return wxhost.Status{}, errors.New("Linux 需要 app_id；请使用打开小程序")
}

func (m *Manager) OpenApplet(ctx context.Context, opts OpenOptions) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.available() || m.auth == nil {
		return nil, errors.New("Linux 小程序宿主或认证不可用")
	}
	if !linuxAppID.MatchString(opts.AppID) {
		return nil, errors.New("无效的小程序 AppID")
	}
	if opts.WindowID == "" {
		opts.WindowID = opts.AppID
	}
	if old, ok := m.instances[opts.WindowID]; ok && old.session.Status().Running {
		return nil, errors.New("指定实例已运行；请先停止")
	}
	if opts.RootDir == "" {
		opts.RootDir = m.config.Root
	}
	mode := m.config.Mode
	if opts.DisplayMode != "" {
		var err error
		mode, err = NormalizeDisplayMode(opts.DisplayMode)
		if err != nil {
			return nil, err
		}
	}
	launch, cleanup, err := m.prepare(ctx, opts, mode, "")
	if err != nil {
		return nil, err
	}
	st, err := m.start(opts, mode, launch, cleanup)
	if err != nil {
		return nil, err
	}
	return map[string]any{"window_id": opts.WindowID, "pid": st.PID, "display_mode": mode}, nil
}

func (m *Manager) prepare(ctx context.Context, opts OpenOptions, mode, existingProfile string) (wxhost.Options, func(), error) {
	launch := wxhost.Options{AppID: opts.AppID, RuntimeDir: m.runtime.Root, DisableCDP: mode == DisplayExternal, ForceLogin: true}
	if m.proxyFn != nil {
		if proxyURL, caPath := m.proxyFn(); proxyURL != "" {
			launch.ProxyServer = proxyURL
			launch.CACertPath = caPath
		}
	}
	dir, err := os.MkdirTemp("", "lansu-wmpf-")
	if err != nil {
		return launch, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	fail := func(err error) (wxhost.Options, func(), error) {
		cleanup()
		return launch, nil, err
	}
	if mode == DisplayEmbedded {
		display, err := startVirtualDisplay(dir)
		if err != nil {
			return fail(err)
		}
		cleanup = func() { display.stop(); _ = os.RemoveAll(dir) }
		launch.Display, launch.XAuthority = display.name, display.authority
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return fail(err)
		}
		launch.DebugPort = l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		launch.ExtraArgs = []string{"--cdp-allow-origin", fmt.Sprintf("http://127.0.0.1:%d", launch.DebugPort)}
	} else {
		launch.Display = os.Getenv("CAPX_WMPF_DISPLAY")
		if launch.Display == "" {
			launch.Display = os.Getenv("DISPLAY")
		}
		if strings.TrimSpace(launch.Display) == "" {
			return fail(errors.New("外部窗口需要 DISPLAY 或 CAPX_WMPF_DISPLAY"))
		}
	}
	launch.LoginBufRaw, _, err = m.auth.EnsureLoginBuffer(ctx, true)
	if err != nil {
		return fail(err)
	}
	envelope, err := m.auth.MintLaunchConfig(ctx, opts.AppID, opts.EntryPath)
	if err != nil {
		return fail(err)
	}
	launch.LaunchCfg = filepath.Join(dir, "launch.bin")
	if err := os.WriteFile(launch.LaunchCfg, envelope.Config, 0600); err != nil {
		return fail(err)
	}
	base, err := linuxProfileRoot()
	if existingProfile != "" {
		launch.RootDir = existingProfile
	} else if opts.RootDir == "" || (err == nil && m.config.Root == "" && filepath.Clean(opts.RootDir) == base) {
		if err != nil {
			return fail(err)
		}
		instance := sha256.Sum256([]byte(opts.AppID + "\x00" + opts.WindowID))
		launch.RootDir = filepath.Join(base, fmt.Sprintf("%x", instance))
		if err := os.MkdirAll(launch.RootDir, 0700); err != nil {
			return fail(err)
		}
	} else {
		launch.RootDir = opts.RootDir
	}
	if !filepath.IsAbs(launch.RootDir) {
		return fail(errors.New("小程序数据目录必须为绝对路径"))
	}
	return launch, cleanup, nil
}

func (m *Manager) start(opts OpenOptions, mode string, launch wxhost.Options, cleanup func()) (wxhost.Status, error) {
	s, err := m.hosts.Start(opts.WindowID, launch)
	if err != nil {
		cleanup()
		return wxhost.Status{}, err
	}
	done := make(chan struct{})
	m.instances[opts.WindowID] = linuxInstance{options: opts, profile: launch.RootDir, mode: mode, session: s, done: done}
	go func() {
		<-s.Done()
		cleanup()
		close(done)
	}()
	return s.Status(), nil
}

func (m *Manager) stopLocked(id string) error {
	instance, ok := m.instances[id]
	if !ok {
		return errors.New("未知小程序实例")
	}
	if err := instance.session.Stop(); err != nil {
		return err
	}
	<-instance.done
	delete(m.instances, id)
	return nil
}

func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopLocked(id)
}

// StopAll terminates every running Linux mini-program instance and waits for
// Xvfb and temp profile dirs to finish cleanup before shutdown returns.
func (m *Manager) StopAll() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.instances))
	for id := range m.instances {
		ids = append(ids, id)
	}
	for _, id := range ids {
		_ = m.stopLocked(id)
	}
	m.mu.Unlock()
}

func (m *Manager) Screenshot(id string) ([]byte, error) {
	m.mu.Lock()
	instance, ok := m.instances[id]
	m.mu.Unlock()
	if !ok || instance.mode != DisplayEmbedded {
		return nil, errors.New("没有指定的内置小程序实例")
	}
	st := instance.session.Status()
	if !st.Running {
		return nil, errors.New("指定的小程序实例未运行")
	}
	return linuxScreenshot(st.PID, st.DebugPort)
}

func (m *Manager) Tap(string, int, int, int, int) error { return ErrUnsupported }
func (m *Manager) Input(string, string) error           { return ErrUnsupported }
func (m *Manager) Key(string, string) error             { return ErrUnsupported }
func (m *Manager) Scroll(string, int) error             { return ErrUnsupported }
func (m *Manager) DevtoolsPort() uint16                 { return 0 }
