//go:build windows

package wxhost

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const createNoWindow = 0x08000000

// BrokerOptions configures a persistent zero-patch WMPF broker host managed by
// capx-wxshim.exe -mode broker-serve.
type BrokerOptions struct {
	Binary     string `json:"binary,omitempty"`
	RuntimeDir string `json:"runtime_dir,omitempty"`
	RootDir    string `json:"root_dir,omitempty"`
	ProductID  int    `json:"product_id,omitempty"`
	LoginUin   string `json:"login_uin,omitempty"`
	LoginUser  string `json:"login_user,omitempty"`
}

// BrokerLoginReq triggers either PC WeChat non-SDK login (bservice_on_login_finish)
// or SDK ThirdAppLogin / GetUserInfo on a running broker instance.
type BrokerLoginReq struct {
	Mode        string `json:"mode,omitempty"` // "login_finish" (default if uin set) | "third_app_login" | "get_user_info"
	Uin         string `json:"uin,omitempty"`
	Username    string `json:"username,omitempty"`
	LoginBuffer string `json:"login_buffer,omitempty"`
}

// BrokerEvent records one streamed event from the broker child process.
type BrokerEvent struct {
	Type    string `json:"type"`
	Event   string `json:"event,omitempty"`
	Kind    string `json:"kind,omitempty"`
	App     string `json:"app,omitempty"`
	API     string `json:"api,omitempty"`
	AppID   string `json:"app_id,omitempty"`
	TaskID  uint32 `json:"task_id,omitempty"`
	Code    int    `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Data    string `json:"data,omitempty"`
	At      string `json:"at"`
}

// BrokerStatus is the JSON snapshot of one managed zero-patch broker host.
type BrokerStatus struct {
	ID              string        `json:"id"`
	Running         bool          `json:"running"`
	PID             int           `json:"pid"`
	BrowserPID      uint32        `json:"browser_pid,omitempty"`
	ILinkPID        uint32        `json:"ilink_pid,omitempty"`
	RootDir         string        `json:"root_dir,omitempty"`
	RuntimeDir      string        `json:"runtime_dir,omitempty"`
	ProductGate     uint32        `json:"product_gate,omitempty"`
	ServiceReady    uint32        `json:"service_ready,omitempty"`
	LoginFinishSent bool          `json:"login_finish_sent,omitempty"`
	Children        int           `json:"children"`
	StartedAt       time.Time     `json:"started_at"`
	UptimeSec       float64       `json:"uptime_sec"`
	LastError       string        `json:"last_error,omitempty"`
	Events          []BrokerEvent `json:"events,omitempty"`
}

// BrokerSession wraps one persistent capx-wxshim -mode broker-serve child process.
type BrokerSession struct {
	id         string
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	writeMu    sync.Mutex
	mu         sync.Mutex
	nextID     int
	pending    map[int]chan map[string]any
	readyCh    chan error
	doneCh     chan struct{}
	running    bool
	startedAt  time.Time
	runtimeDir string
	rootDir    string
	browserPID uint32
	ilinkPID   uint32
	prodGate   uint32
	svcReady   uint32
	loginSent  bool
	loginReady bool
	loginCh    chan error
	children   int
	lastErr    string
	events     []BrokerEvent
}

// FindShimBinary locates capx-wxshim.exe next to the current executable or in dist/.
func FindShimBinary(explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		if st, err := os.Stat(s); err == nil && !st.IsDir() {
			return s, nil
		}
		return "", fmt.Errorf("未找到指定的 capx-wxshim: %s", s)
	}
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "capx-wxshim.exe"),
			filepath.Join(filepath.Dir(dir), "dist", "capx-wxshim.exe"),
		)
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(wd, "dist", "capx-wxshim.exe"),
			filepath.Join(wd, "capx-wxshim.exe"),
			filepath.Join(filepath.Dir(wd), "dist", "capx-wxshim.exe"),
			filepath.Join(filepath.Dir(filepath.Dir(wd)), "dist", "capx-wxshim.exe"),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("未找到 capx-wxshim.exe（请先运行 scripts\\build-windows.ps1 构建 dist\\capx-wxshim.exe）")
}

func brokerArgs(opts BrokerOptions) []string {
	args := []string{"-runtime-dir", opts.RuntimeDir, "-mode", "broker-serve", "-json"}
	if opts.ProductID > 0 {
		args = append(args, "-product-id", strconv.Itoa(opts.ProductID))
	}
	if s := strings.TrimSpace(opts.RootDir); s != "" {
		args = append(args, "-root-dir", s)
	}
	if s := strings.TrimSpace(opts.LoginUin); s != "" {
		args = append(args, "-login-uin", s)
	}
	if s := strings.TrimSpace(opts.LoginUser); s != "" {
		args = append(args, "-login-user", s)
	}
	return args
}

// StartBroker launches one persistent zero-patch broker host and waits for its
// ready handshake.
func StartBroker(id string, opts BrokerOptions) (*BrokerSession, error) {
	if strings.TrimSpace(opts.RuntimeDir) == "" {
		rt, err := Probe()
		if err != nil {
			return nil, err
		}
		opts.RuntimeDir = rt.RuntimeDir
	}
	bin, err := FindShimBinary(opts.Binary)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.RootDir) == "" {
		dir, derr := EnsureRuntimeDir(filepath.Join(os.TempDir(), "capx-wmpf-brokers"), 0)
		if derr == nil {
			opts.RootDir = filepath.Join(filepath.Dir(dir), "broker-"+sanitizeID(id))
			_ = os.MkdirAll(opts.RootDir, 0o755)
		}
	}
	cmd := exec.Command(bin, brokerArgs(opts)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	s := &BrokerSession{
		id:         id,
		cmd:        cmd,
		stdin:      stdin,
		pending:    map[int]chan map[string]any{},
		readyCh:    make(chan error, 1),
		doneCh:     make(chan struct{}),
		running:    true,
		startedAt:  time.Now(),
		runtimeDir: opts.RuntimeDir,
		rootDir:    opts.RootDir,
	}
	go s.readLoop(stdout)
	go s.waitLoop()

	select {
	case rerr := <-s.readyCh:
		if rerr != nil {
			_ = s.Stop()
			return nil, rerr
		}
		return s, nil
	case <-time.After(15 * time.Second):
		_ = s.Stop()
		return nil, errors.New("broker-serve 启动超时（15s 内未收到 ready）")
	}
}

func sanitizeID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func (s *BrokerSession) readLoop(r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	readySent := false
	signalReady := func(err error) {
		if !readySent {
			readySent = true
			s.readyCh <- err
		}
	}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg map[string]any
		if json.Unmarshal([]byte(line), &msg) != nil {
			continue
		}
		typ, _ := msg["type"].(string)
		switch typ {
		case "ready":
			s.mu.Lock()
			s.browserPID = uint32(asInt(msg["browser_pid"]))
			s.ilinkPID = uint32(asInt(msg["ilink_pid"]))
			s.prodGate = uint32(asInt(msg["product_gate"]))
			s.svcReady = uint32(asInt(msg["service_ready"]))
			s.loginSent, _ = msg["login_finish_sent"].(bool)
			s.children = asInt(msg["children"])
			if rd, ok := msg["root_dir"].(string); ok && rd != "" {
				s.rootDir = rd
			}
			s.mu.Unlock()
			signalReady(nil)
		case "error":
			errText, _ := msg["error"].(string)
			s.mu.Lock()
			s.lastErr = errText
			s.mu.Unlock()
			signalReady(errors.New(errText))
		case "reply":
			id := asInt(msg["id"])
			s.mu.Lock()
			if bp := uint32(asInt(msg["browser_pid"])); bp != 0 {
				s.browserPID = bp
			}
			if ip := uint32(asInt(msg["ilink_pid"])); ip != 0 {
				s.ilinkPID = ip
			}
			if c, ok := msg["children"]; ok {
				s.children = asInt(c)
			}
			if ls, ok := msg["login_finish_sent"].(bool); ok {
				s.loginSent = ls
			}
			ch := s.pending[id]
			delete(s.pending, id)
			s.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
		case "service_event", "jsapi_event", "launch_callback", "auth_callback":
			ev := BrokerEvent{
				Type:    typ,
				Event:   asStr(msg["event"]),
				Kind:    asStr(msg["kind"]),
				App:     asStr(msg["app"]),
				API:     asStr(msg["api"]),
				AppID:   asStr(msg["app_id"]),
				TaskID:  uint32(asInt(msg["task_id"])),
				Code:    asInt(msg["code"]),
				Message: asStr(msg["message"]),
				Data:    asStr(msg["data"]),
				At:      time.Now().Format(time.RFC3339),
			}
			s.mu.Lock()
			if ev.Event == "cservice_event_report_process" {
				var pe struct {
					PID         uint32 `json:"pid"`
					ProcessName string `json:"process_name"`
				}
				if json.Unmarshal([]byte(ev.Data), &pe) == nil && pe.PID != 0 {
					switch pe.ProcessName {
					case "Browser":
						s.browserPID = pe.PID
					case "flue.mojom.ILinkServiceHost":
						s.ilinkPID = pe.PID
					}
				}
			}
			if ev.Event == "xweb_call_notify_login_finish" {
				s.loginReady = true
				if s.loginCh != nil {
					select {
					case s.loginCh <- nil:
					default:
					}
				}
			} else if typ == "auth_callback" {
				// 0x40000005 (1073741829) means ILinkServiceHost is already logged in
				// for this root_dir; negative codes (e.g. -10) are real auth failures.
				if ev.Code == 0x40000005 {
					s.loginReady = true
					if s.loginCh != nil {
						select {
						case s.loginCh <- nil:
						default:
						}
					}
				} else if ev.Code < 0 {
					if s.loginCh != nil {
						select {
						case s.loginCh <- fmt.Errorf("iLink ThirdAppLogin 失败 (code=%d)", ev.Code):
						default:
						}
					}
				}
			}
			s.events = append(s.events, ev)
			if len(s.events) > 128 {
				s.events = s.events[len(s.events)-128:]
			}
			s.mu.Unlock()
		}
	}
	if !readySent {
		signalReady(errors.New("broker-serve 进程在发送 ready 前退出"))
	}
}

func (s *BrokerSession) waitLoop() {
	err := s.cmd.Wait()
	s.mu.Lock()
	s.running = false
	if err != nil && s.lastErr == "" {
		s.lastErr = err.Error()
	}
	for id, ch := range s.pending {
		close(ch)
		delete(s.pending, id)
	}
	s.mu.Unlock()
	close(s.doneCh)
}

// Call sends one JSON command to the broker and waits for its matching reply.
func (s *BrokerSession) Call(payload map[string]any, timeout time.Duration) (map[string]any, error) {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil, errors.New("broker 实例已退出")
	}
	s.nextID++
	id := s.nextID
	ch := make(chan map[string]any, 1)
	s.pending[id] = ch
	s.mu.Unlock()

	payload["id"] = id
	raw, err := json.Marshal(payload)
	if err != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return nil, err
	}
	s.writeMu.Lock()
	_, werr := s.stdin.Write(append(raw, '\n'))
	s.writeMu.Unlock()
	if werr != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return nil, werr
	}
	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("broker 在回复前已退出")
		}
		if okFlag, _ := resp["ok"].(bool); !okFlag {
			return resp, errors.New(asStr(resp["error"]))
		}
		return resp, nil
	case <-time.After(timeout):
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return nil, fmt.Errorf("broker 命令 %v 超时", payload["cmd"])
	}
}

// Status returns a live snapshot (refreshing child counts if the broker is up).
func (s *BrokerSession) Status(refresh bool) BrokerStatus {
	if refresh {
		_, _ = s.Call(map[string]any{"cmd": "status"}, 2*time.Second)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pid := 0
	if s.cmd != nil && s.cmd.Process != nil {
		pid = s.cmd.Process.Pid
	}
	evs := make([]BrokerEvent, len(s.events))
	copy(evs, s.events)
	return BrokerStatus{
		ID:              s.id,
		Running:         s.running,
		PID:             pid,
		BrowserPID:      s.browserPID,
		ILinkPID:        s.ilinkPID,
		RootDir:         s.rootDir,
		RuntimeDir:      s.runtimeDir,
		ProductGate:     s.prodGate,
		ServiceReady:    s.svcReady,
		LoginFinishSent: s.loginSent,
		Children:        s.children,
		StartedAt:       s.startedAt,
		UptimeSec:       time.Since(s.startedAt).Seconds(),
		LastError:       s.lastErr,
		Events:          evs,
	}
}

// Stop gracefully asks the broker to exit, falling back to Kill so its
// KILL_ON_JOB_CLOSE job object tears down every WeChatAppEx.exe child.
func (s *BrokerSession) Stop() error {
	_, _ = s.Call(map[string]any{"cmd": "stop"}, 2*time.Second)
	_ = s.stdin.Close()
	select {
	case <-s.doneCh:
		return nil
	case <-time.After(2 * time.Second):
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		<-s.doneCh
		return nil
	}
}

func asInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	default:
		return 0
	}
}

func asStr(v any) string {
	s, _ := v.(string)
	return s
}

// --- Manager integration ---

func (m *Manager) ensureBrokersLocked() {
	if m.brokers == nil {
		m.brokers = map[string]*BrokerSession{}
	}
}

// BrokerStart spawns one persistent zero-patch broker host under id.
func (m *Manager) BrokerStart(id string, opts BrokerOptions) (BrokerStatus, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = "broker0"
	}
	m.mu.Lock()
	m.ensureBrokersLocked()
	if existing, ok := m.brokers[id]; ok {
		if existing.Status(false).Running {
			m.mu.Unlock()
			return BrokerStatus{}, fmt.Errorf("broker %q already running", id)
		}
		delete(m.brokers, id)
	}
	m.mu.Unlock()

	s, err := StartBroker(id, opts)
	if err != nil {
		return BrokerStatus{}, err
	}
	m.mu.Lock()
	m.ensureBrokersLocked()
	m.brokers[id] = s
	m.mu.Unlock()
	st := s.Status(false)
	m.logf(fmt.Sprintf("[wxhost] broker %s started pid=%d browser=%d ilink=%d children=%d", id, st.PID, st.BrowserPID, st.ILinkPID, st.Children))
	return st, nil
}

// BrokerList returns all managed broker instances.
func (m *Manager) BrokerList() []BrokerStatus {
	m.mu.Lock()
	list := make([]*BrokerSession, 0, len(m.brokers))
	for _, s := range m.brokers {
		list = append(list, s)
	}
	m.mu.Unlock()
	out := make([]BrokerStatus, 0, len(list))
	for _, s := range list {
		out = append(out, s.Status(true))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

// BrokerGet returns one broker instance's live status.
func (m *Manager) BrokerGet(id string) (BrokerStatus, bool) {
	m.mu.Lock()
	s := m.brokers[strings.TrimSpace(id)]
	m.mu.Unlock()
	if s == nil {
		return BrokerStatus{}, false
	}
	return s.Status(true), true
}

func (m *Manager) lookupBroker(id string) (*BrokerSession, error) {
	id = strings.TrimSpace(id)
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == "" {
		if len(m.brokers) == 1 {
			for _, s := range m.brokers {
				return s, nil
			}
		}
		return nil, errors.New("broker id required")
	}
	s := m.brokers[id]
	if s == nil {
		return nil, fmt.Errorf("unknown broker %q", id)
	}
	return s, nil
}

// BrokerLaunchApplet invokes 5-arg IAppletManagerV3::LaunchApplet on a live broker.
func (m *Manager) BrokerLaunchApplet(id, appID, entryPath, configB64 string) (map[string]any, error) {
	s, err := m.lookupBroker(id)
	if err != nil {
		return nil, err
	}
	return s.Call(map[string]any{
		"cmd":        "launch_applet",
		"app_id":     strings.TrimSpace(appID),
		"entry_path": strings.TrimSpace(entryPath),
		"config_b64": strings.TrimSpace(configB64),
	}, 8*time.Second)
}

// BrokerLogin triggers login_finish, third_app_login, or get_user_info on a live broker.
func (m *Manager) BrokerLogin(id string, req BrokerLoginReq) (map[string]any, error) {
	s, err := m.lookupBroker(id)
	if err != nil {
		return nil, err
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		switch {
		case strings.TrimSpace(req.LoginBuffer) != "":
			mode = "third_app_login"
		case strings.TrimSpace(req.Uin) != "":
			mode = "login_finish"
		default:
			mode = "get_user_info"
		}
	}
	payload := map[string]any{"cmd": mode}
	if req.Uin != "" {
		payload["uin"] = req.Uin
	}
	if req.Username != "" {
		payload["username"] = req.Username
	}
	if req.LoginBuffer != "" {
		payload["login_buffer"] = req.LoginBuffer
	}
	if mode == "third_app_login" {
		s.mu.Lock()
		s.loginReady = false
		s.loginCh = make(chan error, 1)
		s.mu.Unlock()
	}
	return s.Call(payload, 8*time.Second)
}

// BrokerWaitLoginReady blocks until the broker emits xweb_call_notify_login_finish
// (signalling ILinkServiceHost completed ThirdAppLogin) or reports a non-zero
// auth_callback error code.
func (m *Manager) BrokerWaitLoginReady(id string, timeout time.Duration) error {
	s, err := m.lookupBroker(id)
	if err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	s.mu.Lock()
	if s.loginReady {
		s.mu.Unlock()
		return nil
	}
	ch := s.loginCh
	if ch == nil {
		ch = make(chan error, 1)
		s.loginCh = ch
	}
	done := s.doneCh
	s.mu.Unlock()
	select {
	case err := <-ch:
		return err
	case <-done:
		return errors.New("broker 在等待登录完成期间退出")
	case <-time.After(timeout):
		return errors.New("等待 iLink 登录完成（xweb_call_notify_login_finish）超时")
	}
}

// BrokerCommand invokes browsing-service vtable slot 9 (CallCommonCommand) on a live broker.
func (m *Manager) BrokerCommand(id, name string, taskID uint32, payload string) (map[string]any, error) {
	s, err := m.lookupBroker(id)
	if err != nil {
		return nil, err
	}
	return s.Call(map[string]any{
		"cmd":     "common_command",
		"name":    strings.TrimSpace(name),
		"task_id": taskID,
		"payload": payload,
	}, 8*time.Second)
}

// BrokerStop stops one managed broker and removes it from the registry.
func (m *Manager) BrokerStop(id string) error {
	id = strings.TrimSpace(id)
	m.mu.Lock()
	s := m.brokers[id]
	delete(m.brokers, id)
	m.mu.Unlock()
	if s == nil {
		return fmt.Errorf("unknown broker %q", id)
	}
	return s.Stop()
}

// BrokerStopAll terminates every managed broker host.
func (m *Manager) BrokerStopAll() {
	m.mu.Lock()
	all := make([]*BrokerSession, 0, len(m.brokers))
	for _, s := range m.brokers {
		all = append(all, s)
	}
	m.brokers = map[string]*BrokerSession{}
	m.mu.Unlock()
	for _, s := range all {
		_ = s.Stop()
	}
}
