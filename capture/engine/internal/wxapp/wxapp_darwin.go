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
	"sync"
	"time"

	"lansu/captureengine/internal/wxauth"
	"lansu/captureengine/internal/wxhost"
	"lansu/captureengine/internal/wxhostmac"
)

var darwinAppID = regexp.MustCompile(`^wx[0-9a-fA-F]{16}$`)

type darwinAuth interface {
	EnsureLoginBuffer(context.Context, bool) (string, wxauth.Credentials, error)
	MintLaunchConfig(context.Context, string, string) (wxauth.EnvelopeResult, error)
}

type darwinInstance struct {
	session             wxhostmac.Session
	appID, mode, binary string
	port                int
	hidden              bool
	cdpReady            bool
}

func (s *darwinInstance) running() bool {
	select {
	case <-s.session.Done:
		return false
	default:
		return true
	}
}

type Manager struct {
	mu         sync.Mutex
	runtime    wxhostmac.Runtime
	shim       string
	auth       darwinAuth
	config     darwinConfig
	configPath string
	instances  map[string]*darwinInstance
}

func NewManager(_ any, _ any, _ wxhost.Runtime, _ func(string)) *Manager {
	m := &Manager{config: darwinConfig{Mode: DisplayEmbedded}, instances: make(map[string]*darwinInstance)}
	if !nativeWindowsAvailable {
		return m
	}
	m.shim = os.Getenv("CAPX_WMPF_MAC_SHIM")
	if m.shim != "" {
		m.shim, _ = filepath.Abs(m.shim)
		if cfg, ok := wxhostmac.Resolve(filepath.Dir(filepath.Dir(filepath.Dir(m.shim)))); ok {
			m.runtime = cfg
		}
	}
	if m.runtime.AppPath == "" {
		if found := wxhostmac.Discover(); len(found) > 0 {
			m.runtime = found[0]
		}
	}
	return m
}

func (m *Manager) SetRuntime(wxhost.Runtime) {}
func (m *Manager) SetDevTools(any)           {}

func (m *Manager) SetAuth(auth darwinAuth) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auth = auth
}

func (m *Manager) Available() bool {
	if !nativeWindowsAvailable || m.runtime.AppPath == "" || m.shim == "" {
		return false
	}
	info, err := os.Stat(m.shim)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func (m *Manager) Environment() Environment {
	m.mu.Lock()
	defer m.mu.Unlock()
	env := Environment{Mode: Mode, DisplayMode: m.config.Mode, PreviewOnly: true, Available: m.Available(),
		Root: m.runtime.AppPath, RuntimeDir: m.runtime.AppPath, Product: m.runtime.Version, DataRoot: m.config.Root,
		Note: "macOS 需要 Apple Silicon、CGO 和签名宿主；请在图形用户会话中配置 CAPX_WMPF_MAC_SHIM。"}
	for _, s := range m.instances {
		if s.running() {
			env.Instances++
			env.CDPReady = env.CDPReady || s.cdpReady
		}
	}
	env.AppletReady = env.Available
	return env
}

func (m *Manager) Windows() ([]Window, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Window, 0, len(m.instances))
	for id, s := range m.instances {
		out = append(out, Window{ID: id, Title: s.appID, PID: uint32(s.session.PID), Process: "capx-wxshim",
			Kind: Mode, Running: s.running(), Connected: s.running() && s.cdpReady, DisplayMode: s.mode})
	}
	return out, nil
}

func (m *Manager) Launch(string) (wxhost.Status, error) {
	return wxhost.Status{}, errors.New("macOS 需要 app_id；请使用打开小程序")
}

func (m *Manager) OpenApplet(ctx context.Context, opts OpenOptions) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	auth := m.auth
	if !m.Available() || auth == nil {
		return nil, errors.New("macOS 小程序宿主或认证不可用")
	}
	if !darwinAppID.MatchString(opts.AppID) {
		return nil, errors.New("无效的小程序 AppID")
	}
	if opts.WindowID == "" {
		opts.WindowID = opts.AppID
	}
	if s := m.instances[opts.WindowID]; s != nil && s.running() {
		return nil, errors.New("指定实例已运行；请先停止")
	}
	mode := m.config.Mode
	if opts.DisplayMode != "" {
		var err error
		mode, err = NormalizeDisplayMode(opts.DisplayMode)
		if err != nil {
			return nil, err
		}
	}
	config := make(map[string]any)
	root := opts.RootDir
	if root == "" {
		root = m.config.Root
	}
	if root == "" {
		var err error
		root, err = wxhostmac.HostDataRoot()
		if err != nil {
			return nil, err
		}
	}
	if err := validateDarwinDataRoot(root); err != nil {
		return nil, err
	}
	instance := sha256.Sum256([]byte(opts.AppID + "\x00" + opts.WindowID))
	dataDir := filepath.Join(root, "instances", fmt.Sprintf("%x", instance))
	if opts.ProductID != 0 {
		config["product-id"] = opts.ProductID
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	binary := filepath.Join(filepath.Dir(m.shim), "WeChatAppEx.app", "Contents", "MacOS", "WeChatAppEx")
	if resolved, err := filepath.EvalSymlinks(binary); err == nil {
		binary = resolved
	}
	login, _, err := auth.EnsureLoginBuffer(ctx, true)
	if err != nil {
		return nil, err
	}
	mint := func(ctx context.Context) ([]byte, error) {
		cfg, err := auth.MintLaunchConfig(ctx, opts.AppID, opts.EntryPath)
		if err != nil {
			return nil, err
		}
		return cfg.Config, nil
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	session, err := wxhostmac.StartManagedHost(ctx, m.shim, m.runtime, string(raw), opts.AppID, dataDir, []byte(login), mint, port)
	if err != nil {
		return nil, err
	}
	s := &darwinInstance{session: session, appID: opts.AppID, mode: mode, binary: binary, port: port}
	m.instances[opts.WindowID] = s
	go m.watchVisibility(s)
	return map[string]any{"window_id": opts.WindowID, "pid": session.PID, "display_mode": mode}, nil
}

func (m *Manager) watchVisibility(s *darwinInstance) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	ticks := 0
	for {
		select {
		case <-s.session.Done:
			return
		case <-tick.C:
			m.mu.Lock()
			if s.mode == DisplayEmbedded && s.running() {
				pids := appExPIDs(s.session.PID, s.binary)
				s.hidden = len(pids) != 0
				for _, pid := range pids {
					s.hidden = setHidden(pid, true) && s.hidden
				}
				if !s.hidden {
					s.cdpReady = false
				} else if ticks%4 == 0 {
					s.cdpReady = darwinOwnsCDP(pids, s.port)
				}
				ticks++
			}
			m.mu.Unlock()
		}
	}
}

func (m *Manager) SetDisplayMode(mode, id string) (int, error) {
	mode, err := NormalizeDisplayMode(mode)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !nativeWindowsAvailable {
		return 0, ErrUnsupported
	}
	if id == "" {
		return 0, m.saveConfig(darwinConfig{Root: m.config.Root, Mode: mode})
	}
	s := m.instances[id]
	if s == nil || !s.running() {
		return 0, errors.New("没有正在运行的指定小程序实例")
	}
	if s.mode == mode {
		return 0, nil
	}
	pids := appExPIDs(s.session.PID, s.binary)
	if len(pids) == 0 {
		return 0, errors.New("尚未发现归属该实例的原生窗口")
	}
	for _, pid := range pids {
		if !setHidden(pid, mode == DisplayEmbedded) {
			for _, rollback := range pids {
				_ = setHidden(rollback, s.mode == DisplayEmbedded)
			}
			return 0, fmt.Errorf("无法切换实例 %s 的原生窗口", id)
		}
	}
	s.mode, s.hidden = mode, mode == DisplayEmbedded
	s.cdpReady = false
	return 1, nil
}

func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.instances[id]
	if s == nil {
		return errors.New("未知小程序实例")
	}
	s.session.Stop()
	delete(m.instances, id)
	return nil
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.instances {
		s.session.Stop()
		delete(m.instances, id)
	}
}

func (m *Manager) Screenshot(id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.instances[id]
	if s == nil || !s.running() || s.mode != DisplayEmbedded || !s.hidden {
		return nil, errors.New("该实例没有已隐藏的内置窗口")
	}
	return captureCDP(s.port, func() bool {
		return s.running() && darwinOwnsCDP(appExPIDs(s.session.PID, s.binary), s.port)
	})
}

func (m *Manager) Tap(string, int, int, int, int) error { return ErrUnsupported }
func (m *Manager) Input(string, string) error           { return ErrUnsupported }
func (m *Manager) Key(string, string) error             { return ErrUnsupported }
func (m *Manager) Scroll(string, int) error             { return ErrUnsupported }
func (m *Manager) DevtoolsPort() uint16                 { return 0 }
