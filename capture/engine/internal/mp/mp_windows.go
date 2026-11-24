//go:build windows

package mp

// mp hosts WeChat Official Accounts (公众号) without the WeChat client.
//
// The reason this works at all: an official account is a plain web page served
// from mp.weixin.qq.com. WeChat's own renderer reaches it through an internal
// pseudo-URL (weixin://resourceid/Search/app.html?...) that only its resource
// interceptor understands, but the same content is reachable over HTTPS. So the
// account side needs no WMPF at all — just a Chromium shell with the right
// identity and its own storage.
//
// The one real obstacle is risk control: requests from a desktop Chrome UA get
// an "环境异常" interstitial. Presenting a mobile WeChat UA is what makes the
// page load normally.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IPhoneUA is the user agent the official mobile client sends. A desktop Chrome
// UA is rejected by mp.weixin.qq.com's risk control, so this is not cosmetic.
const IPhoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) " +
	"AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 " +
	"MicroMessenger/8.0.50(0x18003228) NetType/WIFI Language/zh_CN"

// HomeURL is the account list. The search page is reachable the same way.
const (
	HomeURL   = "https://mp.weixin.qq.com/"
	SearchURL = "https://mp.weixin.qq.com/cgi-bin/searchbiz"
)

// Shell describes an available Chromium host.
type Shell struct {
	// Exe is the browser binary.
	Exe string `json:"exe"`
	// Kind is "edge" or "webview2": edge runs as its own window, webview2 would
	// need a COM host, so only edge is driven here.
	Kind string `json:"kind"`
	// Version is the product version when readable.
	Version string `json:"version"`
}

// FindShells returns the Chromium hosts present on this machine, best first.
// Edge is preferred because it can be launched as an app window with its own
// profile, which is exactly the isolation the standalone path needs.
func FindShells() []Shell {
	var out []Shell
	for _, p := range []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, Shell{Exe: p, Kind: "edge", Version: fileVersion(p)})
		}
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		p := filepath.Join(localAppData, "Microsoft", "EdgeWebView", "Application", "msedgewebview2.exe")
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, Shell{Exe: p, Kind: "webview2", Version: fileVersion(p)})
		}
	}
	// Chrome is a fallback: same engine, same UA handling.
	for _, p := range []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, Shell{Exe: p, Kind: "chrome", Version: fileVersion(p)})
		}
	}
	return out
}

// fileVersion reads the fixed file version from the PE resource table. Errors are
// not interesting: the version is informational.
func fileVersion(path string) string {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return ""
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return ""
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var n uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n); err != nil || fixed == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff,
		fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff)
}

// Options configures one account shell.
type Options struct {
	// ShellExe overrides shell discovery.
	ShellExe string
	// UserDataDir is the private profile directory. Isolating it is what keeps
	// this shell out of the user's normal browser state.
	UserDataDir string
	// URL defaults to the account home.
	URL string
	// UserAgent defaults to IPhoneUA.
	UserAgent string
	// ExtraArgs are appended verbatim.
	ExtraArgs []string
	// Visible shows the window; false runs headless (useful for automation).
	Visible bool
	// DisableBridge skips CDP WeixinJSBridge / mobile platform injection.
	DisableBridge bool
}

func (o *Options) normalize() error {
	resolved, _ := NormalizeTargetURL(o.URL)
	o.URL = resolved
	if o.UserAgent == "" {
		o.UserAgent = IPhoneUA
	}
	if o.ShellExe == "" {
		shells := FindShells()
		if len(shells) == 0 {
			return errors.New("no Chromium shell found (Edge, WebView2 or Chrome)")
		}
		o.ShellExe = shells[0].Exe
	}
	if st, err := os.Stat(o.ShellExe); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("shell %s is not a file", o.ShellExe)
	}
	if o.UserDataDir == "" {
		base := filepath.Join(os.Getenv("LOCALAPPDATA"), "capx", "mp", "profile")
		o.UserDataDir = base
	}
	if err := os.MkdirAll(o.UserDataDir, 0o755); err != nil {
		return err
	}
	return nil
}

// Session is one running account shell.
type Session struct {
	opts           Options
	mu             sync.Mutex
	proc           windows.Handle
	job            windows.Handle
	pid            uint32
	started        time.Time
	running        bool
	exitCode       int
	cmdline        string
	cdpPort        int
	bridgeInjected int
	currentURL     string
	searchQuery    string
	waitDone       chan struct{}
}

// Status is the observable state of a shell.
type Status struct {
	PID            uint32    `json:"pid"`
	Running        bool      `json:"running"`
	ExitCode       int       `json:"exit_code"`
	StartedAt      time.Time `json:"started_at"`
	UptimeSec      float64   `json:"uptime_sec"`
	URL            string    `json:"url"`
	CurrentURL     string    `json:"current_url,omitempty"`
	SearchQuery    string    `json:"search_query,omitempty"`
	UserAgent      string    `json:"user_agent"`
	Profile        string    `json:"profile"`
	Shell          string    `json:"shell"`
	CDPPort        int       `json:"cdp_port,omitempty"`
	BridgeInjected int       `json:"bridge_injected"`
	Cmdline        string    `json:"cmdline"`
}

// Launch starts the shell as an app window with its own profile.
func Launch(opts Options) (*Session, error) {
	_, query := NormalizeTargetURL(opts.URL)
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	cdpPort := 0
	if !opts.DisableBridge {
		if p, perr := pickLoopbackPort(); perr == nil {
			cdpPort = p
		}
	}
	s := &Session{opts: opts, cdpPort: cdpPort, currentURL: opts.URL, searchQuery: query, waitDone: make(chan struct{})}
	args := []string{
		"--user-data-dir=" + opts.UserDataDir,
		"--user-agent=" + opts.UserAgent,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-features=msEdgeSidebarV2,msImplicitSignin",
		"--disable-sync",
	}
	if cdpPort > 0 {
		args = append(args, fmt.Sprintf("--remote-debugging-port=%d", cdpPort), "--remote-allow-origins=*")
	}
	if !opts.Visible {
		args = append(args, "--headless=new", "--disable-gpu")
	} else {
		args = append(args, "--new-window", "--window-size=480,900")
	}
	args = append(args, opts.ExtraArgs...)
	args = append(args, opts.URL)
	cmdline := syscall.EscapeArg(opts.ShellExe)
	for _, a := range args {
		cmdline += " " + syscall.EscapeArg(a)
	}
	s.cmdline = cmdline

	appName, err := windows.UTF16PtrFromString(opts.ShellExe)
	if err != nil {
		return nil, err
	}
	cmdPtr, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return nil, err
	}
	wd, _ := windows.UTF16PtrFromString(filepath.Dir(opts.ShellExe))
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(appName, cmdPtr, nil, nil, false,
		windows.CREATE_NO_WINDOW, nil, wd, &si, &pi); err != nil {
		return nil, fmt.Errorf("CreateProcess: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	s.proc = pi.Process
	s.pid = pi.ProcessId
	s.running = true
	s.started = time.Now()

	// Bind the tree to a job so closing capx closes the browser too; Edge spawns
	// renderer children and they would otherwise outlive us.
	if job, jerr := windows.CreateJobObject(nil, nil); jerr == nil {
		info := &windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, serr := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(info)), uint32(unsafe.Sizeof(*info))); serr == nil {
			if aerr := windows.AssignProcessToJobObject(job, pi.Process); aerr == nil {
				s.job = job
			} else {
				windows.CloseHandle(job)
			}
		} else {
			windows.CloseHandle(job)
		}
	}
	go s.wait()
	if cdpPort > 0 {
		go s.attachCDPLoop(cdpPort, opts.UserAgent)
	}
	return s, nil
}

func (s *Session) wait() {
	defer close(s.waitDone)
	_, _ = windows.WaitForSingleObject(s.proc, windows.INFINITE)
	var code uint32
	if err := windows.GetExitCodeProcess(s.proc, &code); err != nil {
		code = 0xffffffff
	}
	s.mu.Lock()
	s.running = false
	s.exitCode = int(int32(code))
	s.mu.Unlock()
}

// Status returns a snapshot.
func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{
		PID:            s.pid,
		Running:        s.running,
		ExitCode:       s.exitCode,
		StartedAt:      s.started,
		URL:            s.opts.URL,
		CurrentURL:     s.currentURL,
		SearchQuery:    s.searchQuery,
		UserAgent:      s.opts.UserAgent,
		Profile:        s.opts.UserDataDir,
		Shell:          s.opts.ShellExe,
		CDPPort:        s.cdpPort,
		BridgeInjected: s.bridgeInjected,
		Cmdline:        s.cmdline,
	}
	if s.running {
		st.UptimeSec = time.Since(s.started).Seconds()
	}
	return st
}

// Wait blocks until the shell exits or the timeout elapses.
func (s *Session) Wait(timeout time.Duration) bool {
	if timeout <= 0 {
		<-s.waitDone
		return true
	}
	select {
	case <-s.waitDone:
		return true
	case <-time.After(timeout):
		return false
	}
}

// Stop closes the shell and its renderer children.
func (s *Session) Stop() error {
	s.mu.Lock()
	proc, job, running := s.proc, s.job, s.running
	s.mu.Unlock()
	if !running {
		return nil
	}
	if job != 0 {
		_ = windows.TerminateJobObject(job, 1)
	}
	_ = windows.TerminateProcess(proc, 1)
	s.Wait(5 * time.Second)
	return nil
}

// Close releases handles.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job != 0 {
		windows.CloseHandle(s.job)
		s.job = 0
	}
	if s.proc != 0 {
		windows.CloseHandle(s.proc)
		s.proc = 0
	}
}

// Manager tracks account shells by id.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*Session
	logf     func(string)
}

// NewManager returns a shell manager.
func NewManager(logf func(string)) *Manager {
	if logf == nil {
		logf = func(string) {}
	}
	return &Manager{sessions: map[string]*Session{}, logf: logf}
}

// InstanceStatus pairs an id with its shell status.
type InstanceStatus struct {
	ID string `json:"id"`
	Status
}

// Launch starts a shell under id.
func (m *Manager) Launch(id string, opts Options) (InstanceStatus, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = "mp"
	}
	m.mu.Lock()
	if cur, ok := m.sessions[id]; ok && cur.Status().Running {
		m.mu.Unlock()
		return InstanceStatus{}, fmt.Errorf("instance %q already running (pid %d)", id, cur.Status().PID)
	}
	m.mu.Unlock()
	s, err := Launch(opts)
	if err != nil {
		return InstanceStatus{}, err
	}
	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	m.logf(fmt.Sprintf("[mp] %s started pid=%d profile=%s", id, s.pid, opts.UserDataDir))
	return InstanceStatus{ID: id, Status: s.Status()}, nil
}

// List returns all shells.
func (m *Manager) List() []InstanceStatus {
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	out := make([]InstanceStatus, 0, len(ids))
	for _, id := range ids {
		if st, ok := m.Get(id); ok {
			out = append(out, st)
		}
	}
	return out
}

// Get returns one shell's status.
func (m *Manager) Get(id string) (InstanceStatus, bool) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return InstanceStatus{}, false
	}
	return InstanceStatus{ID: id, Status: s.Status()}, true
}

// Stop closes one shell.
func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if s == nil {
		return fmt.Errorf("unknown instance %q", id)
	}
	err := s.Stop()
	s.Close()
	return err
}

// StopAll closes every shell.
func (m *Manager) StopAll() {
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.sessions = map[string]*Session{}
	m.mu.Unlock()
	for _, s := range all {
		_ = s.Stop()
		s.Close()
	}
}

// Reap drops exited shells.
func (m *Manager) Reap() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, s := range m.sessions {
		if !s.Status().Running {
			s.Close()
			delete(m.sessions, id)
			n++
		}
	}
	return n
}
