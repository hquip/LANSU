//go:build windows

package wxapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lansu/captureengine/internal/wxauth"
	"lansu/captureengine/internal/wxauto"
	"lansu/captureengine/internal/wxhost"
)

// hostEngine is the subset of wxhost.Manager this package needs.
type hostEngine interface {
	Launch(id string, opts wxhost.Options) (wxhost.Status, error)
	List() []wxhost.InstanceStatus
	Get(id string) (wxhost.InstanceStatus, bool)
	Stop(id string) error
	StopAll()
}

// brokerEngine is implemented by *wxhost.Manager to drive persistent zero-patch
// WMPF broker hosts (capx-wxshim -mode broker-serve).
type brokerEngine interface {
	BrokerStart(id string, opts wxhost.BrokerOptions) (wxhost.BrokerStatus, error)
	BrokerList() []wxhost.BrokerStatus
	BrokerGet(id string) (wxhost.BrokerStatus, bool)
	BrokerLaunchApplet(id, appID, entryPath, configB64 string) (map[string]any, error)
	BrokerLogin(id string, req wxhost.BrokerLoginReq) (map[string]any, error)
	BrokerStop(id string) error
	BrokerStopAll()
}

// cdpClient is the subset of wxhook.Manager's CDP bridge this package needs.
type cdpClient interface {
	Connected() bool
	Start() (map[string]any, error)
	Call(method string, params any, timeout time.Duration) (json.RawMessage, error)
}

// devtoolsEnabler is satisfied by *wxhook.Manager to auto-attach Frida F12/CDP
// hooks onto the broker's WeChatAppEx browser process.
type devtoolsEnabler interface {
	Enable(pid uint32) (map[string]any, error)
	Status() map[string]any
}

// authProvider is satisfied by *wxauth.Manager for standalone PCSDK QR login
// and field-27 LaunchConfig minting.
type authProvider interface {
	Status() wxauth.Status
	EnsureLoginBuffer(ctx context.Context, forceRefresh bool) (string, wxauth.Credentials, error)
	MintLaunchConfig(ctx context.Context, appID, entryPath string) (wxauth.EnvelopeResult, error)
}

// Manager owns the self-hosted mini-program surface.
type Manager struct {
	mu           sync.Mutex
	hosts        hostEngine
	cdp          cdpClient
	devtools     devtoolsEnabler
	auth         authProvider
	runtime      wxhost.Runtime
	dataRoot     string
	displayMode  string
	windowModes  map[uint32]string
	windowModeMu sync.Mutex
	configPath   string
	logf         func(string)
	winCtrl      windowController
	syncCancel   map[string]context.CancelFunc
	syncGen      map[string]uint64
	// layout caches the last observed renderer viewport per window id so tap
	// coordinates can be validated against the screenshot the client saw.
	layout map[string]viewport
	// brokerLoggedIn tracks broker ids that already received ThirdAppLogin.
	brokerLoggedIn map[string]bool
	// brokerProduct tracks the product_id each broker was started with.
	brokerProduct map[string]int
	// hookedPIDs tracks browser PIDs already attached with wxhook DevTools.
	hookedPIDs map[uint32]bool
}

type viewport struct {
	Width  int
	Height int
}

// NewManager wires the surface to the WMPF host launcher and CDP bridge.
// Either dependency may be nil; the surface then reports itself unavailable
// instead of panicking.
func NewManager(hosts hostEngine, cdp cdpClient, runtime wxhost.Runtime, logf func(string)) *Manager {
	if logf == nil {
		logf = func(string) {}
	}
	return &Manager{
		hosts:          hosts,
		cdp:            cdp,
		runtime:        runtime,
		displayMode:    DisplayEmbedded,
		windowModes:    map[uint32]string{},
		logf:           logf,
		winCtrl:        newWin32WindowController(),
		syncCancel:     map[string]context.CancelFunc{},
		syncGen:        map[string]uint64{},
		layout:         map[string]viewport{},
		brokerLoggedIn: map[string]bool{},
		brokerProduct:  map[string]int{},
		hookedPIDs:     map[uint32]bool{},
	}
}

// SetRuntime records the WMPF runtime this surface will launch.
func (m *Manager) SetRuntime(rt wxhost.Runtime) {
	m.mu.Lock()
	m.runtime = rt
	m.mu.Unlock()
}

// SetDevTools attaches the wxhook manager used to enable F12/CDP on broker browser PIDs.
func (m *Manager) SetDevTools(d devtoolsEnabler) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.devtools = d
	m.mu.Unlock()
}

// SetAuth attaches the standalone PCSDK QR auth manager.
func (m *Manager) SetAuth(a authProvider) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.auth = a
	m.mu.Unlock()
}

// SetConfigPath binds a JSON config file for persisting the chosen data root
// and display mode.
func (m *Manager) SetConfigPath(path string) {
	if m == nil {
		return
	}
	path = strings.TrimSpace(path)
	m.mu.Lock()
	m.configPath = path
	hasRoot := m.dataRoot != ""
	m.mu.Unlock()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var cfg struct {
		RootDir     string `json:"root_dir"`
		DisplayMode string `json:"display_mode"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return
	}
	if !hasRoot && strings.TrimSpace(cfg.RootDir) != "" {
		cleaned := filepath.Clean(strings.TrimSpace(cfg.RootDir))
		if isOfficialWeChatDataDir(cleaned) {
			m.logf("wxapp: ignoring persisted official WeChat cache dir as root_dir: " + cleaned)
		} else {
			m.mu.Lock()
			m.dataRoot = cleaned
			m.mu.Unlock()
		}
	}
	if strings.TrimSpace(cfg.DisplayMode) != "" {
		if normalized, nerr := NormalizeDisplayMode(cfg.DisplayMode); nerr == nil {
			m.mu.Lock()
			m.displayMode = normalized
			m.mu.Unlock()
		}
	}
}

func (m *Manager) persistConfig() {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfgPath := m.configPath
	root := m.dataRoot
	mode := m.displayMode
	if cfgPath == "" {
		return
	}
	if mode == "" {
		mode = DisplayEmbedded
	}
	_ = os.MkdirAll(filepath.Dir(cfgPath), 0o700)
	raw, _ := json.MarshalIndent(map[string]string{
		"root_dir":     root,
		"display_mode": mode,
	}, "", "  ")
	_ = os.WriteFile(cfgPath, raw, 0o600)
}

func defaultDataRoot() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "capx", "wmpf-root")
	}
	return filepath.Join(os.TempDir(), "capx-wmpf-brokers", "default")
}

// isOfficialWeChatDataDir reports whether dir points inside the official PC
// WeChat client's active radium/Applet cache or a nested applet/packages
// directory. Mounting a self-hosted WMPF broker against these paths causes
// LevelDB/profile lock contention with running official WeChatAppEx processes
// and broker exits (e.g. 0xc000013a).
func isOfficialWeChatDataDir(dir string) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(strings.TrimSpace(dir))))
	if norm == "" || norm == "." {
		return false
	}
	if strings.Contains(norm, "/tencent/xwechat/radium") || strings.HasSuffix(norm, "/tencent/xwechat/radium") {
		return true
	}
	if strings.Contains(norm, "/tencent/wechat/wechat files/applet") {
		return true
	}
	if strings.HasSuffix(norm, "/applet/packages") || strings.Contains(norm, "/applet/packages/") {
		return true
	}
	return false
}

// DataRoot returns the configured WMPF data root (wmpf_root_dir), or the
// default per-user directory if none was explicitly set.
func (m *Manager) DataRoot() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	root := m.dataRoot
	m.mu.Unlock()
	if root != "" && !isOfficialWeChatDataDir(root) {
		return root
	}
	return defaultDataRoot()
}

// SetDataRoot sets and persists the WMPF data directory where mini-program
// packages, cache, and user data are loaded and stored.
func (m *Manager) SetDataRoot(dir string) error {
	if m == nil {
		return fmt.Errorf("自研小程序宿主未启用")
	}
	dir = strings.TrimSpace(dir)
	if dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return fmt.Errorf("无效目录路径: %w", err)
		}
		if isOfficialWeChatDataDir(abs) {
			return fmt.Errorf("不能将官方微信缓存或 applet\\packages 目录（%s）设为自研宿主运行目录，否则会与官方微信争锁退出；如需查看官方 .wxapkg 请使用「本地小程序文件 → 扫描本地」", abs)
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return fmt.Errorf("无法创建目录 %s: %w", abs, err)
		}
		dir = abs
	}
	m.mu.Lock()
	m.dataRoot = dir
	m.mu.Unlock()
	m.persistConfig()
	return nil
}

// DisplayMode reports the active mini-program window display mode
// ("embedded" inside Capx or "external" standalone desktop window).
func (m *Manager) DisplayMode() string { return m.windowMode("") }

func (m *Manager) windowMode(id string) string {
	if m == nil {
		return DisplayEmbedded
	}
	pid := m.windowModePID(id)
	m.mu.Lock()
	mode := m.displayMode
	if override := m.windowModes[pid]; override != "" {
		mode = override
	}
	m.mu.Unlock()
	if mode == "" {
		return DisplayEmbedded
	}
	return mode
}

func (m *Manager) windowModePID(id string) uint32 {
	if id != "" {
		if pids := m.targetPIDs(id); len(pids) > 0 {
			return pids[0]
		}
	}
	return 0
}

// SetDisplayMode persists the default for future instances and applies it to
// the selected running instance, or to all instances when windowID is empty.
func (m *Manager) SetDisplayMode(mode, windowID string) (int, error) {
	if m == nil {
		return 0, fmt.Errorf("自研小程序宿主未启用")
	}
	normalized, err := NormalizeDisplayMode(mode)
	if err != nil {
		return 0, err
	}
	windowID = strings.TrimSpace(windowID)
	m.windowModeMu.Lock()
	defer m.windowModeMu.Unlock()
	pids := m.targetPIDs(windowID)
	if windowID != "" && len(pids) == 0 {
		return 0, fmt.Errorf("未找到运行中的自研小程序窗口 %q", windowID)
	}
	ids := m.runningWindowIDs()
	identities := make([]uint32, 0, len(ids))
	for _, id := range ids {
		if pid := m.windowModePID(id); pid != 0 {
			identities = append(identities, pid)
		}
	}
	m.mu.Lock()
	if windowID == "" {
		clear(m.windowModes)
	} else {
		for _, pid := range identities {
			if m.windowModes[pid] == "" {
				m.windowModes[pid] = m.displayMode
			}
		}
		m.windowModes[pids[0]] = normalized
	}
	m.displayMode = normalized
	ctrl := m.winCtrl
	m.mu.Unlock()
	m.persistConfig()
	if ctrl == nil {
		return 0, nil
	}
	ctrl.Prune()
	applied := ctrl.ApplyMode(pids, normalized)
	if windowID != "" {
		m.scheduleWindowModeSync(windowID)
	} else {
		for _, id := range ids {
			m.scheduleWindowModeSync(id)
		}
	}
	return applied, nil
}

func (m *Manager) runningWindowIDs() []string {
	ids := []string{}
	if be := m.brokers(); be != nil {
		for _, instance := range be.BrokerList() {
			if instance.Running {
				ids = append(ids, instance.ID)
			}
		}
	}
	if m.hosts != nil {
		for _, instance := range m.hosts.List() {
			if instance.Running {
				ids = append(ids, instance.ID)
			}
		}
	}
	return ids
}

// Show brings the native external window to the foreground in external mode,
// or refreshes the embedded preview metrics in embedded mode.
func (m *Manager) Show(id string) (map[string]any, error) {
	if m == nil || m.hosts == nil {
		return nil, fmt.Errorf("自研小程序宿主未启用")
	}
	id = strings.TrimSpace(id)
	m.windowModeMu.Lock()
	pids := m.targetPIDs(id)
	if id == "" || len(pids) == 0 {
		m.windowModeMu.Unlock()
		return nil, fmt.Errorf("请选择运行中的自研小程序窗口")
	}
	mode := m.windowMode(id)
	m.mu.Lock()
	ctrl := m.winCtrl
	m.mu.Unlock()
	if mode == DisplayExternal {
		focused := 0
		if ctrl != nil {
			ctrl.Prune()
			focused = ctrl.Focus(pids)
		}
		m.windowModeMu.Unlock()
		if focused > 0 {
			return map[string]any{
				"ok":             true,
				"window_id":      id,
				"action":         "show",
				"display_mode":   mode,
				"native_windows": focused,
				"focused":        true,
			}, nil
		}
		return nil, fmt.Errorf("未能置前外部小程序窗口，请确认小程序已打开，或从桌面任务栏切换")
	}
	if ctrl != nil {
		ctrl.ApplyMode(pids, DisplayEmbedded)
	}
	m.windowModeMu.Unlock()
	if _, err := m.Screenshot(id); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":           true,
		"window_id":    id,
		"action":       "show",
		"display_mode": mode,
	}, nil
}

func (m *Manager) targetPIDs(windowID string) []uint32 {
	if m == nil || m.hosts == nil {
		return nil
	}
	seen := map[uint32]bool{}
	var out []uint32
	add := func(pid uint32) {
		if pid != 0 && !seen[pid] {
			seen[pid] = true
			out = append(out, pid)
		}
	}
	if be := m.brokers(); be != nil {
		for _, b := range be.BrokerList() {
			if windowID != "" && b.ID != windowID {
				continue
			}
			if b.Running {
				if b.PID > 0 {
					add(uint32(b.PID))
				}
				add(b.BrowserPID)
			}
			if windowID != "" {
				return out
			}
		}
	}
	for _, inst := range m.hosts.List() {
		if !inst.Running {
			continue
		}
		if windowID != "" && inst.ID != windowID {
			continue
		}
		add(inst.PID)
	}
	return out
}

func (m *Manager) countNativeWindows(pids []uint32) int {
	m.mu.Lock()
	ctrl := m.winCtrl
	m.mu.Unlock()
	if ctrl == nil || len(pids) == 0 {
		return 0
	}
	return ctrl.Count(pids)
}

func (m *Manager) cancelWindowSync(id string) {
	m.mu.Lock()
	if cancel, ok := m.syncCancel[id]; ok {
		cancel()
		delete(m.syncCancel, id)
	}
	m.syncGen[id]++
	m.mu.Unlock()
}

// scheduleWindowModeSync watches briefly for asynchronous WeChatAppEx top-level
// windows created after LaunchApplet so embedded/external placement takes effect
// automatically without manual intervention.
func (m *Manager) scheduleWindowModeSync(id string) {
	if m == nil || id == "" {
		return
	}
	m.mu.Lock()
	ctrl := m.winCtrl
	if ctrl == nil {
		m.mu.Unlock()
		return
	}
	if prev, ok := m.syncCancel[id]; ok {
		prev()
	}
	m.syncGen[id]++
	gen := m.syncGen[id]
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	m.syncCancel[id] = cancel
	m.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			m.mu.Lock()
			if m.syncGen[id] == gen {
				delete(m.syncCancel, id)
			}
			m.mu.Unlock()
		}()
		ticker := time.NewTicker(300 * time.Millisecond)
		defer ticker.Stop()
		seenAt := time.Time{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.windowModeMu.Lock()
				if ctx.Err() != nil {
					m.windowModeMu.Unlock()
					return
				}
				pids := m.targetPIDs(id)
				if len(pids) == 0 {
					m.windowModeMu.Unlock()
					return
				}
				n := ctrl.ApplyMode(pids, m.windowMode(id))
				m.windowModeMu.Unlock()
				if n > 0 {
					if seenAt.IsZero() {
						seenAt = time.Now()
					} else if time.Since(seenAt) >= 2*time.Second {
						return
					}
				}
			}
		}
	}()
}

func (m *Manager) brokers() brokerEngine {
	if m == nil || m.hosts == nil {
		return nil
	}
	be, _ := m.hosts.(brokerEngine)
	return be
}

// Available reports whether the runtime and the host launcher are usable.
func (m *Manager) Available() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hosts != nil && m.runtime.RuntimeDir != ""
}

// Environment summarises the runtime, instance count, login state and CDP state.
func (m *Manager) Environment() Environment {
	env := Environment{Mode: Mode, DisplayMode: DisplayEmbedded, Note: "自研 WMPF 宿主：不启动微信客户端，不使用 Windows 沙箱。"}
	if m == nil {
		env.Note = "自研小程序宿主未启用。"
		return env
	}
	env.DisplayMode = m.DisplayMode()
	m.mu.Lock()
	rt := m.runtime
	hosts := m.hosts
	cdp := m.cdp
	dt := m.devtools
	auth := m.auth
	m.mu.Unlock()
	if rt.RuntimeDir != "" {
		env.Root = rt.Root
		env.RuntimeDir = rt.RuntimeDir
		env.Product = rt.Product
	}
	env.DataRoot = m.DataRoot()
	if cdp != nil {
		env.CDPReady = cdp.Connected()
	}
	if dt != nil {
		if st := dt.Status(); st != nil {
			if pids, ok := st["injected_pids"].([]uint32); ok && len(pids) > 0 {
				env.DevToolsReady = true
			}
		}
	}
	if auth != nil {
		ast := auth.Status()
		env.LoggedIn = ast.LoggedIn
		if ast.Nickname != "" {
			env.LoginUser = ast.Nickname
		} else if ast.OpenID != "" {
			env.LoginUser = ast.OpenID
		}
	}
	if hosts == nil {
		env.Note = "自研小程序宿主未接线：daemon 未注册 wmpf 宿主管理器。"
		return env
	}
	running := 0
	total := 0
	if be, ok := hosts.(brokerEngine); ok {
		brokers := be.BrokerList()
		env.BrokerCount = len(brokers)
		total += len(brokers)
		for _, b := range brokers {
			if b.Running {
				running++
			}
		}
	}
	instances := hosts.List()
	total += len(instances)
	for _, instance := range instances {
		if instance.Running {
			running++
		}
	}
	env.Instances = total
	live := running > 0
	switch {
	case rt.RuntimeDir == "":
		env.Note = "未找到 WMPF 运行时。把 WeChatAppEx.exe 与 runtime 目录放到任意位置（例如 D:\\wmpf_portable），或用 CAPX_WMPF_ROOT 指定插件根目录。"
	case !live && total > 0:
		env.Note = "宿主实例已退出。重新启动实例后即可打开小程序。"
	case !live:
		env.Note = "运行时已就绪，尚未启动自研宿主实例；扫码登录并启动实例后即可打开小程序。"
	case env.CDPReady:
		env.Available = true
		env.AppletReady = true
		env.Note = "自研宿主已运行且小程序已回连 CDP，可读取画面并操作。"
	case env.BrokerCount > 0 && !env.LoggedIn:
		env.Available = true
		env.Note = "自研零补丁宿主已运行；建议先完成微信扫码登录，再输入 AppID 打开小程序并回连 CDP。"
	default:
		env.Available = true
		env.Note = "自研宿主已运行；打开小程序并启用 F12/CDP 后即可读取画面并操作。"
	}
	return env
}

// Windows lists controllable targets: one per live broker or legacy host instance.
func (m *Manager) Windows() ([]Window, error) {
	if m == nil || m.hosts == nil {
		return nil, fmt.Errorf("自研小程序宿主未启用")
	}
	connected := false
	if m.cdp != nil {
		connected = m.cdp.Connected()
	}
	seen := map[string]bool{}
	windows := []Window{}
	if be := m.brokers(); be != nil {
		for _, b := range be.BrokerList() {
			seen[b.ID] = true
			width, height := m.cachedViewport(b.ID)
			pid := b.BrowserPID
			if pid == 0 {
				pid = uint32(b.PID)
			}
			title := fmt.Sprintf("自研宿主 %s · broker", b.ID)
			if connected {
				title = fmt.Sprintf("自研宿主 %s · 小程序", b.ID)
			}
			verdict := "broker_ready"
			if !b.Running {
				verdict = "exited"
			}
			var pids []uint32
			if b.Running {
				if b.PID > 0 {
					pids = append(pids, uint32(b.PID))
				}
				if b.BrowserPID != 0 {
					pids = append(pids, b.BrowserPID)
				}
			}
			windows = append(windows, Window{
				ID:           b.ID,
				PID:          pid,
				Title:        title,
				Class:        "WMPFHost",
				Process:      "WeChatAppEx.exe",
				Kind:         "miniapp",
				Width:        width,
				Height:       height,
				Running:      b.Running,
				Connected:    connected,
				DisplayMode:  m.windowMode(b.ID),
				NativeWindow: m.countNativeWindows(pids) > 0,
				Verdict:      verdict,
				Foreground:   true,
			})
		}
	}
	for _, instance := range m.hosts.List() {
		if seen[instance.ID] {
			continue
		}
		width, height := m.cachedViewport(instance.ID)
		title := fmt.Sprintf("自研宿主 %s", instance.ID)
		if connected {
			title = fmt.Sprintf("自研宿主 %s · 小程序", instance.ID)
		}
		var pids []uint32
		if instance.Running && instance.PID != 0 {
			pids = []uint32{instance.PID}
		}
		windows = append(windows, Window{
			ID:           instance.ID,
			PID:          instance.PID,
			Title:        title,
			Class:        "WMPFHost",
			Process:      "WeChatAppEx.exe",
			Kind:         "miniapp",
			Width:        width,
			Height:       height,
			Running:      instance.Running,
			Connected:    connected,
			DisplayMode:  m.windowMode(instance.ID),
			NativeWindow: m.countNativeWindows(pids) > 0,
			Verdict:      instance.Verdict,
			Foreground:   true,
			Listeners:    ports(instance.Listeners),
		})
	}
	sort.SliceStable(windows, func(i, j int) bool { return windows[i].ID < windows[j].ID })
	return windows, nil
}

func (m *Manager) cachedViewport(id string) (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cached, ok := m.layout[id]; ok {
		return cached.Width, cached.Height
	}
	return 0, 0
}

// Launch starts a self-hosted instance. When the host engine supports the
// persistent zero-patch broker, Launch prefers BrokerStart, starts the CDP
// bridge, attaches wxhook DevTools to BrowserPID, and applies cached PCSDK
// login credentials if present.
func (m *Manager) Launch(id string) (wxhost.Status, error) {
	return m.LaunchWithProduct(id, 0)
}

// LaunchWithProduct starts a self-hosted instance with an optional WMPF product_id.
func (m *Manager) LaunchWithProduct(id string, productID int) (wxhost.Status, error) {
	return m.LaunchWithOptions(id, productID, "")
}

// LaunchWithOptions starts a self-hosted instance with optional product_id and root_dir.
func (m *Manager) LaunchWithOptions(id string, productID int, rootDir string) (wxhost.Status, error) {
	return m.launchWithMode(id, productID, rootDir, "")
}

func (m *Manager) LaunchWithDisplayMode(id string, productID int, rootDir, mode string) (wxhost.Status, error) {
	normalized, err := NormalizeDisplayMode(mode)
	if err != nil {
		return wxhost.Status{}, err
	}
	return m.launchWithMode(id, productID, rootDir, normalized)
}

func (m *Manager) launchWithMode(id string, productID int, rootDir, mode string) (wxhost.Status, error) {
	if m == nil || m.hosts == nil {
		return wxhost.Status{}, fmt.Errorf("自研小程序宿主未启用")
	}
	m.mu.Lock()
	rt := m.runtime
	auth := m.auth
	m.mu.Unlock()
	if rt.RuntimeDir == "" {
		return wxhost.Status{}, fmt.Errorf("未找到 WMPF 运行时，无法启动自研宿主")
	}

	if be := m.brokers(); be != nil {
		return m.launchBroker(be, rt, auth, id, productID, rootDir, mode)
	}

	opts := wxhost.DefaultOptions(rt, 0)
	if strings.TrimSpace(rootDir) != "" {
		opts.RootDir = strings.TrimSpace(rootDir)
	}
	status, err := m.hosts.Launch(id, opts)
	if err != nil {
		return wxhost.Status{}, err
	}
	if m.cdp != nil {
		if _, err := m.cdp.Start(); err != nil {
			m.logf("wxapp: CDP bridge not ready: " + err.Error())
		}
	}
	instance := m.instanceIDFor(id, status.PID)
	m.applyLaunchWindowMode(instance, mode)
	if settled, ok := m.waitReady(instance, 15*time.Second); ok {
		return settled, nil
	}
	return status, nil
}

func (m *Manager) applyLaunchWindowMode(id, mode string) {
	if id == "" || mode == "" {
		return
	}
	m.windowModeMu.Lock()
	defer m.windowModeMu.Unlock()
	pids := m.targetPIDs(id)
	if len(pids) == 0 {
		return
	}
	m.mu.Lock()
	m.windowModes[pids[0]] = mode
	ctrl := m.winCtrl
	m.mu.Unlock()
	if ctrl != nil {
		ctrl.ApplyMode(pids, mode)
		m.scheduleWindowModeSync(id)
	}
}

type brokerLoginWaiter interface {
	BrokerWaitLoginReady(id string, timeout time.Duration) error
}

func (m *Manager) applyBrokerLogin(ctx context.Context, be brokerEngine, auth authProvider, id string, productID int) error {
	if auth == nil || !auth.Status().LoggedIn || productID == 1002 {
		return nil
	}
	waiter, hasWaiter := be.(brokerLoginWaiter)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		lb, _, err := auth.EnsureLoginBuffer(ctx, true)
		if err != nil {
			if wxauth.RequiresReauthorization(err) {
				return fmt.Errorf("微信登录凭证已失效（%v），请点击「退出登录 → 生成登录二维码」重新扫码", err)
			}
			lastErr = err
			continue
		}
		if lb == "" {
			lastErr = fmt.Errorf("未获取到有效 login_buffer")
			continue
		}
		if _, err := be.BrokerLogin(id, wxhost.BrokerLoginReq{
			Mode:        "third_app_login",
			LoginBuffer: lb,
		}); err != nil {
			lastErr = err
			continue
		}
		if hasWaiter {
			if err := waiter.BrokerWaitLoginReady(id, 12*time.Second); err != nil {
				lastErr = err
				m.logf(fmt.Sprintf("wxapp: BrokerWaitLoginReady(%s) attempt %d failed: %v", id, attempt+1, err))
				continue
			}
			// Give ILinkServiceHost a short beat after xweb_call_notify_login_finish to persist session state.
			time.Sleep(500 * time.Millisecond)
		}
		m.mu.Lock()
		m.brokerLoggedIn[id] = true
		m.mu.Unlock()
		return nil
	}
	return lastErr
}

func (m *Manager) launchBroker(be brokerEngine, rt wxhost.Runtime, auth authProvider, id string, productID int, rootDir, mode string) (wxhost.Status, error) {
	loggedIn := auth != nil && auth.Status().LoggedIn
	resolvedRoot := strings.TrimSpace(rootDir)
	if resolvedRoot == "" || isOfficialWeChatDataDir(resolvedRoot) {
		if isOfficialWeChatDataDir(resolvedRoot) {
			m.logf("wxapp: refusing official WeChat cache dir for broker launch, falling back to isolated DataRoot: " + resolvedRoot)
		}
		resolvedRoot = m.DataRoot()
	}
	brokerOpts := wxhost.BrokerOptions{
		RuntimeDir: rt.RuntimeDir,
		RootDir:    resolvedRoot,
		ProductID:  productID,
	}
	if brokerOpts.ProductID == 0 {
		if loggedIn {
			brokerOpts.ProductID = 2888
		} else {
			brokerOpts.ProductID = 1002
			brokerOpts.LoginUin = "10001"
		}
	} else if brokerOpts.ProductID == 1002 {
		brokerOpts.LoginUin = "10001"
	}

	st, err := be.BrokerStart(id, brokerOpts)
	if err != nil {
		return wxhost.Status{}, err
	}
	m.mu.Lock()
	m.brokerProduct[st.ID] = brokerOpts.ProductID
	m.brokerLoggedIn[st.ID] = false
	m.mu.Unlock()

	m.applyLaunchWindowMode(st.ID, mode)
	m.ensureDevToolsAndBridge(st.BrowserPID)

	if loggedIn && brokerOpts.ProductID != 1002 {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		loginErr := m.applyBrokerLogin(ctx, be, auth, st.ID, brokerOpts.ProductID)
		cancel()
		if loginErr != nil {
			m.logf("wxapp: auto ThirdAppLogin failed: " + loginErr.Error())
		}
	}

	pid := st.BrowserPID
	if pid == 0 {
		pid = uint32(st.PID)
	}
	return wxhost.Status{
		PID:        pid,
		Running:    st.Running,
		Verdict:    "browser_init",
		ChildCount: st.Children,
		StartedAt:  st.StartedAt,
	}, nil
}

func (m *Manager) ensureDevToolsAndBridge(browserPID uint32) (bridgeReady bool, hooked bool, hookErr string) {
	if m.cdp != nil {
		if _, err := m.cdp.Start(); err != nil {
			m.logf("wxapp: CDP bridge not ready: " + err.Error())
		} else {
			bridgeReady = true
		}
	}
	m.mu.Lock()
	dt := m.devtools
	alreadyHooked := browserPID != 0 && m.hookedPIDs[browserPID]
	m.mu.Unlock()
	if dt == nil || browserPID == 0 {
		return bridgeReady, alreadyHooked, ""
	}
	if alreadyHooked {
		return bridgeReady, true, ""
	}
	if _, err := dt.Enable(browserPID); err != nil {
		hookErr = err.Error()
		m.logf(fmt.Sprintf("wxapp: wxhook Enable(pid=%d) skipped: %v", browserPID, err))
		return bridgeReady, false, hookErr
	}
	m.mu.Lock()
	m.hookedPIDs[browserPID] = true
	m.mu.Unlock()
	return bridgeReady, true, ""
}

// OpenApplet ensures a zero-patch broker is running, applies standalone QR
// login credentials if logged in, mints a field-27 LaunchConfig envelope when
// requested (or on product_id=3000), attaches wxhook + CDP bridge, and calls
// IAppletManagerV3::LaunchApplet.
func (m *Manager) OpenApplet(ctx context.Context, opts OpenOptions) (map[string]any, error) {
	if m == nil || m.hosts == nil {
		return nil, fmt.Errorf("自研小程序宿主未启用")
	}
	appID := strings.TrimSpace(opts.AppID)
	if appID == "" {
		return nil, fmt.Errorf("app_id 不能为空")
	}
	be := m.brokers()
	if be == nil {
		return nil, fmt.Errorf("当前宿主引擎不支持零补丁 broker 启动小程序")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if strings.TrimSpace(opts.DisplayMode) != "" {
		if _, err := NormalizeDisplayMode(opts.DisplayMode); err != nil {
			return nil, err
		}
	}

	// Pick an existing running broker or start a new one.
	targetID := strings.TrimSpace(opts.WindowID)
	var activeBroker *wxhost.BrokerStatus
	if targetID != "" {
		if st, ok := be.BrokerGet(targetID); ok && st.Running {
			activeBroker = &st
		}
	} else {
		for _, st := range be.BrokerList() {
			if st.Running {
				copySt := st
				activeBroker = &copySt
				targetID = st.ID
				break
			}
		}
	}

	m.mu.Lock()
	rt := m.runtime
	auth := m.auth
	m.mu.Unlock()

	wantRoot := strings.TrimSpace(opts.RootDir)
	var rootWarning string
	if wantRoot == "" {
		wantRoot = m.DataRoot()
	} else if isOfficialWeChatDataDir(wantRoot) {
		rootWarning = fmt.Sprintf("已忽略官方微信缓存目录 %s，自动改用隔离目录 %s", wantRoot, m.DataRoot())
		wantRoot = m.DataRoot()
	} else {
		_ = m.SetDataRoot(wantRoot)
	}
	if activeBroker != nil && wantRoot != "" && activeBroker.RootDir != "" && !strings.EqualFold(filepath.Clean(activeBroker.RootDir), filepath.Clean(wantRoot)) {
		// The user selected a new root_dir: recycle the old broker so the applet loads into the requested location.
		_ = m.Stop(activeBroker.ID)
		activeBroker = nil
	}

	if activeBroker == nil {
		if rt.RuntimeDir == "" {
			return nil, fmt.Errorf("未找到 WMPF 运行时，无法启动自研宿主")
		}
		if _, err := m.launchBroker(be, rt, auth, targetID, opts.ProductID, wantRoot, ""); err != nil {
			return nil, err
		}
		if targetID != "" {
			if st, ok := be.BrokerGet(targetID); ok {
				activeBroker = &st
			}
		}
		if activeBroker == nil {
			for _, st := range be.BrokerList() {
				if st.Running {
					copySt := st
					activeBroker = &copySt
					targetID = st.ID
					break
				}
			}
		}
		if activeBroker == nil {
			return nil, fmt.Errorf("自研 broker 启动后未找到运行中实例")
		}
	}

	m.mu.Lock()
	alreadyLoggedIn := m.brokerLoggedIn[activeBroker.ID]
	prodID := m.brokerProduct[activeBroker.ID]
	m.mu.Unlock()

	authApplied := alreadyLoggedIn
	var authWarning string
	if auth != nil && auth.Status().LoggedIn && !alreadyLoggedIn && prodID != 1002 {
		if err := m.applyBrokerLogin(ctx, be, auth, activeBroker.ID, prodID); err != nil {
			authWarning = err.Error()
		} else {
			authApplied = true
		}
	}

	var configB64 string
	var envelopeUsed bool
	if (opts.UseEnvelope || prodID == 3000) && auth != nil && auth.Status().LoggedIn {
		env, err := auth.MintLaunchConfig(ctx, appID, opts.EntryPath)
		if err != nil {
			return nil, fmt.Errorf("签发小程序启动信封失败: %w", err)
		}
		configB64 = env.ConfigB64
		envelopeUsed = true
	}

	bridgeReady, hooked, hookErr := m.ensureDevToolsAndBridge(activeBroker.BrowserPID)
	launchRes, err := be.BrokerLaunchApplet(activeBroker.ID, appID, strings.TrimSpace(opts.EntryPath), configB64)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.DisplayMode) != "" {
		if _, err := m.SetDisplayMode(opts.DisplayMode, activeBroker.ID); err != nil {
			return nil, err
		}
	} else {
		m.scheduleWindowModeSync(activeBroker.ID)
	}
	displayMode := m.windowMode(activeBroker.ID)
	out := map[string]any{
		"ok":              true,
		"window_id":       activeBroker.ID,
		"browser_pid":     activeBroker.BrowserPID,
		"root_dir":        activeBroker.RootDir,
		"display_mode":    displayMode,
		"app_id":          appID,
		"entry_path":      strings.TrimSpace(opts.EntryPath),
		"product_id":      prodID,
		"auth_applied":    authApplied,
		"envelope_used":   envelopeUsed,
		"cdp_bridge":      bridgeReady,
		"devtools_hooked": hooked,
		"launch":          launchRes,
	}
	if authWarning != "" {
		out["auth_warning"] = authWarning
	}
	if rootWarning != "" {
		out["root_warning"] = rootWarning
	}
	if hookErr != "" {
		out["devtools_warning"] = hookErr
	}
	return out, nil
}

// instanceIDFor maps a freshly launched pid back to its instance name.
func (m *Manager) instanceIDFor(id string, pid uint32) string {
	if id != "" {
		return id
	}
	for _, instance := range m.hosts.List() {
		if instance.PID == pid {
			return instance.ID
		}
	}
	return ""
}

// waitReady polls an instance until it reports the browser-initialised verdict.
func (m *Manager) waitReady(id string, timeout time.Duration) (wxhost.Status, bool) {
	if id == "" {
		return wxhost.Status{}, false
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if instance, ok := m.hosts.Get(id); ok {
			if instance.Verdict == "browser_init" {
				return instance.Status, true
			}
			if !instance.Running {
				return instance.Status, false
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if instance, ok := m.hosts.Get(id); ok {
		return instance.Status, instance.Running
	}
	return wxhost.Status{}, false
}

// Stop tears an instance down.
func (m *Manager) Stop(id string) error {
	if m == nil || m.hosts == nil {
		return fmt.Errorf("自研小程序宿主未启用")
	}
	m.windowModeMu.Lock()
	defer m.windowModeMu.Unlock()
	m.cancelWindowSync(id)
	pid := m.windowModePID(id)
	m.mu.Lock()
	delete(m.windowModes, pid)
	delete(m.layout, id)
	delete(m.brokerLoggedIn, id)
	delete(m.brokerProduct, id)
	ctrl := m.winCtrl
	m.mu.Unlock()
	if ctrl != nil {
		defer ctrl.Prune()
	}
	if be := m.brokers(); be != nil {
		if st, ok := be.BrokerGet(id); ok {
			if st.BrowserPID != 0 {
				m.mu.Lock()
				delete(m.hookedPIDs, st.BrowserPID)
				m.mu.Unlock()
			}
			return be.BrokerStop(id)
		}
	}
	return m.hosts.Stop(id)
}

// Screenshot captures the mini-program viewport as PNG through CDP.
func (m *Manager) Screenshot(id string) ([]byte, error) {
	client, err := m.requireClient()
	if err != nil {
		return nil, err
	}
	if err := m.refreshLayout(client, id); err != nil {
		return nil, err
	}
	raw, err := client.Call("Page.captureScreenshot", map[string]any{"format": "png", "fromSurface": true}, 15*time.Second)
	if err != nil {
		return nil, err
	}
	var env struct {
		Data   string `json:"data"`
		Result struct {
			Data string `json:"data"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("解析截图结果失败: %w", err)
	}
	if env.Error != nil && env.Error.Message != "" {
		return nil, fmt.Errorf("小程序截图失败: %s", env.Error.Message)
	}
	data := env.Data
	if data == "" {
		data = env.Result.Data
	}
	if data == "" {
		return nil, fmt.Errorf("小程序未返回画面")
	}
	png, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, fmt.Errorf("解码截图失败: %w", err)
	}
	return png, nil
}

// Tap dispatches a click at image-space coordinates.
func (m *Manager) Tap(id string, x, y, width, height int) error {
	if x < 0 || y < 0 || width <= 0 || height <= 0 || width > 8192 || height > 8192 || x >= width || y >= height {
		return fmt.Errorf("点击坐标或截图尺寸无效")
	}
	client, err := m.requireClient()
	if err != nil {
		return err
	}
	m.mu.Lock()
	cached, ok := m.layout[id]
	m.mu.Unlock()
	if ok && (cached.Width != width || cached.Height != height) {
		return fmt.Errorf("页面尺寸已变化，请刷新截图再点击")
	}
	for _, kind := range []string{"mousePressed", "mouseReleased"} {
		if _, err := client.Call("Input.dispatchMouseEvent", map[string]any{
			"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1,
		}, 8*time.Second); err != nil {
			return err
		}
	}
	return nil
}

// Input inserts text into the focused mini-program input.
func (m *Manager) Input(id, text string) error {
	if len([]rune(text)) > 2000 || strings.ContainsAny(text, "\r\n\x00") {
		return fmt.Errorf("输入最多 2000 个字符，不能包含换行或 NUL")
	}
	if text == "" {
		return fmt.Errorf("输入内容为空")
	}
	client, err := m.requireClient()
	if err != nil {
		return err
	}
	_, err = client.Call("Input.insertText", map[string]any{"text": text}, 8*time.Second)
	return err
}

// Key dispatches a named key press.
func (m *Manager) Key(id, key string) error {
	spec, ok := lookupKey(key)
	if !ok {
		return fmt.Errorf("不支持的按键 %q", key)
	}
	client, err := m.requireClient()
	if err != nil {
		return err
	}
	down := map[string]any{"type": "keyDown", "key": spec.Key, "code": spec.Code, "windowsVirtualKeyCode": spec.VK}
	up := map[string]any{"type": "keyUp", "key": spec.Key, "code": spec.Code, "windowsVirtualKeyCode": spec.VK}
	if spec.Modifiers != 0 {
		down["modifiers"] = spec.Modifiers
		up["modifiers"] = spec.Modifiers
	}
	for _, event := range []map[string]any{down, up} {
		if _, err := client.Call("Input.dispatchKeyEvent", event, 8*time.Second); err != nil {
			return err
		}
	}
	return nil
}

// Scroll dispatches a wheel event; a positive delta scrolls the page up.
func (m *Manager) Scroll(id string, delta int) error {
	if delta == 0 || delta < -1200 || delta > 1200 {
		return fmt.Errorf("delta 必须在 -1200 到 1200 之间且不能为 0")
	}
	client, err := m.requireClient()
	if err != nil {
		return err
	}
	x, y := 0, 0
	m.mu.Lock()
	if cached, ok := m.layout[id]; ok {
		x, y = cached.Width/2, cached.Height/2
	}
	m.mu.Unlock()
	_, err = client.Call("Input.dispatchMouseEvent", map[string]any{
		"type": "mouseWheel", "x": x, "y": y, "deltaX": 0, "deltaY": -delta,
	}, 8*time.Second)
	return err
}

func (m *Manager) requireClient() (cdpClient, error) {
	if m == nil || m.cdp == nil {
		return nil, fmt.Errorf("自研小程序宿主未启用")
	}
	if !m.cdp.Connected() {
		return nil, fmt.Errorf("小程序未回连 CDP：先启动自研宿主、打开小程序并启用 F12/CDP 桥接")
	}
	return m.cdp, nil
}

func (m *Manager) QAStep(ctx context.Context, pid uint32, action string, input wxauto.QAInput) (map[string]any, error) {
	client, ok := m.cdp.(interface {
		Bind(context.Context, uint32) (func(string, any, time.Duration) (json.RawMessage, error), error)
	})
	if !ok {
		return nil, fmt.Errorf("无法验证小程序调试连接的归属")
	}
	call, err := client.Bind(ctx, pid)
	if err != nil {
		return nil, err
	}
	return wxauto.NewController(call).RunQAStep(action, input)
}

func (m *Manager) refreshLayout(client cdpClient, id string) error {
	raw, err := client.Call("Page.getLayoutMetrics", map[string]any{}, 8*time.Second)
	if err != nil {
		return err
	}
	type box struct {
		ClientWidth  float64 `json:"clientWidth"`
		ClientHeight float64 `json:"clientHeight"`
	}
	type layoutBody struct {
		CSSLayoutViewport *box `json:"cssLayoutViewport"`
		LayoutViewport    *box `json:"layoutViewport"`
	}
	var metrics struct {
		layoutBody
		Result *layoutBody `json:"result"`
	}
	if err := json.Unmarshal(raw, &metrics); err != nil {
		return nil
	}
	chosen := metrics.CSSLayoutViewport
	if chosen == nil {
		chosen = metrics.LayoutViewport
	}
	if chosen == nil && metrics.Result != nil {
		chosen = metrics.Result.CSSLayoutViewport
		if chosen == nil {
			chosen = metrics.Result.LayoutViewport
		}
	}
	if chosen == nil || chosen.ClientWidth < 1 || chosen.ClientHeight < 1 {
		return nil
	}
	m.mu.Lock()
	m.layout[id] = viewport{Width: int(chosen.ClientWidth), Height: int(chosen.ClientHeight)}
	m.mu.Unlock()
	return nil
}

// ports converts wxhost listeners into the wire shape this package exposes.
func ports(in []wxhost.Listener) []Port {
	if len(in) == 0 {
		return nil
	}
	out := make([]Port, 0, len(in))
	for _, listener := range in {
		out = append(out, Port{Address: listener.Address, Port: listener.Port, PID: listener.PID})
	}
	return out
}

// DevtoolsPort reports the port --enable-ui-devtools makes a host bind, or 0 when
// no live instance holds one.
func (m *Manager) DevtoolsPort() uint16 {
	if m == nil || m.hosts == nil {
		return 0
	}
	for _, instance := range m.hosts.List() {
		if !instance.Running {
			continue
		}
		for _, listener := range instance.Listeners {
			if listener.Port == devtoolsPort {
				return listener.Port
			}
		}
	}
	return 0
}

// devtoolsPort is the fixed port flue binds for --enable-ui-devtools.
const devtoolsPort = 9223
