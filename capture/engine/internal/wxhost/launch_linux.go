//go:build linux

package wxhost

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options configures a standalone Linux WMPF host instance backed by wmpf-linux-host.
type Options struct {
	HostBinary   string   `json:"host_binary,omitempty"`
	RuntimeDir   string   `json:"runtime_dir"`
	RootDir      string   `json:"root_dir"`
	AppID        string   `json:"appid"`
	LoginBufPath string   `json:"login_buf_path,omitempty"`
	LoginBufRaw  string   `json:"-"`
	LaunchCfg    string   `json:"launch_cfg,omitempty"`
	LaunchCfgB64 string   `json:"-"`
	DebugPort    int      `json:"debug_port"`
	DisableCDP   bool     `json:"disable_cdp,omitempty"`
	EnableGPU    bool     `json:"enable_gpu"`
	ForceLogin   bool     `json:"force_login"`
	CloseFile    string   `json:"close_file,omitempty"`
	TimeoutSec   int      `json:"timeout_sec,omitempty"`
	Display      string   `json:"display,omitempty"`
	XAuthority   string   `json:"-"`
	ProxyServer  string   `json:"proxy_server,omitempty"`
	CACertPath   string   `json:"-"`
	ExtraArgs    []string `json:"extra_args,omitempty"`
}

// Status reports the live state of a standalone Linux WMPF host session.
type Status struct {
	PID         uint32    `json:"pid"`
	Verdict     string    `json:"verdict"`
	Running     bool      `json:"running"`
	AppID       string    `json:"appid"`
	RuntimeDir  string    `json:"runtime_dir"`
	RootDir     string    `json:"root_dir"`
	DebugPort   int       `json:"debug_port"`
	StartedAt   time.Time `json:"started_at"`
	ExitedAt    time.Time `json:"exited_at,omitempty"`
	ExitError   string    `json:"exit_error,omitempty"`
	UserStatus  int       `json:"user_status"`
	UIN         uint64    `json:"uin"`
	Renderers   int       `json:"renderers"`
	RecentLines []string  `json:"recent_lines,omitempty"`
}

// ProbeResult is the parsed result of running `wmpf-linux-host --probe --json`.
type ProbeResult struct {
	Ready      bool   `json:"ready"`
	UserStatus int    `json:"status"`
	UIN        uint64 `json:"uin"`
	CDPPort    int    `json:"cdp"`
	RuntimeDir string `json:"runtime_dir"`
	RawOutput  string `json:"raw_output"`
}

// Session owns one running wmpf-linux-host process group.
type Session struct {
	opts Options
	cmd  *exec.Cmd
	done chan struct{}

	mu          sync.Mutex
	running     bool
	startedAt   time.Time
	exitedAt    time.Time
	exitErr     string
	userStatus  int
	uin         uint64
	renderers   int
	recentLines []string
}

// FindLinuxHostBinary locates the compiled wmpf-linux-host binary.
// Priority: CAPX_WMPF_LINUX_HOST env var > bundled next to the running
// executable > PATH. Never trusts the current working directory.
func FindLinuxHostBinary() string {
	if v := strings.TrimSpace(os.Getenv("CAPX_WMPF_LINUX_HOST")); v != "" && isFile(v) {
		return v
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if p := findLinuxHostBinaryForExe(exe); p != "" {
			return p
		}
	}
	if p, err := exec.LookPath("wmpf-linux-host"); err == nil {
		return p
	}
	return ""
}

func findLinuxHostBinaryForExe(exe string) string {
	dir := filepath.Dir(exe)
	candidates := []string{
		filepath.Join(dir, "wmpf-linux-host"),
		filepath.Join(dir, "bin", "wmpf-linux-host"),
	}
	for _, c := range candidates {
		if abs, err := filepath.Abs(c); err == nil && isFile(abs) {
			return abs
		}
	}
	return ""
}

// ProbeHost runs `wmpf-linux-host --probe --json` to verify that
// libwmpf_host_export.so loads, initializes Chromium/Mojo, and responds to GetUserInfo.
func ProbeHost(ctx context.Context, runtimeDir, hostBin string, cdpPort int) (ProbeResult, error) {
	if hostBin == "" {
		hostBin = FindLinuxHostBinary()
	}
	if hostBin == "" {
		return ProbeResult{}, errors.New("wmpf-linux-host binary not found; build it with `make -C capx/native/wmpf-linux-host`")
	}
	if runtimeDir == "" {
		rt, err := Probe()
		if err != nil {
			return ProbeResult{}, err
		}
		runtimeDir = rt.Root
	}
	if cdpPort < 0 {
		cdpPort = 9421
	}
	args := []string{"--runtime", runtimeDir, "--cdp", strconv.Itoa(cdpPort), "--probe", "--json"}
	cmd := exec.CommandContext(ctx, hostBin, args...)
	env := os.Environ()
	if os.Getenv("DISPLAY") == "" {
		env = append(env, "DISPLAY=:0")
	}
	cmd.Env = env
	raw, err := cmd.CombinedOutput()
	res := ProbeResult{
		RuntimeDir: runtimeDir,
		CDPPort:    cdpPort,
		UserStatus: -1,
		RawOutput:  string(raw),
	}
	sc := bufio.NewScanner(strings.NewReader(res.RawOutput))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev struct {
			Event  string `json:"event"`
			Ready  bool   `json:"ready"`
			Status int    `json:"status"`
			UIN    uint64 `json:"uin"`
			CDP    int    `json:"cdp"`
		}
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == "probe" {
			res.Ready = ev.Ready
			res.UserStatus = ev.Status
			res.UIN = ev.UIN
			res.CDPPort = ev.CDP
		}
	}
	if err != nil {
		return res, fmt.Errorf("wmpf-linux-host probe failed: %w", err)
	}
	if !res.Ready {
		return res, errors.New("wmpf-linux-host probe exited 0 without ready=true event")
	}
	return res, nil
}

// Launch starts a standalone Linux WMPF mini-program host process.
func Launch(opts Options) (*Session, error) {
	if opts.HostBinary == "" {
		opts.HostBinary = FindLinuxHostBinary()
	}
	if opts.HostBinary == "" {
		return nil, errors.New("wmpf-linux-host binary not found; build it with `make -C native/wmpf-linux-host`")
	}
	if opts.RuntimeDir == "" {
		rt, err := Probe()
		if err != nil {
			return nil, err
		}
		opts.RuntimeDir = rt.Root
	}
	if strings.TrimSpace(opts.AppID) == "" {
		return nil, errors.New("wxhost: AppID is required")
	}
	if opts.RootDir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			opts.RootDir = filepath.Join(home, ".wmpf-linux-profile")
		} else {
			opts.RootDir = "/tmp/wmpf-linux-profile"
		}
	}
	if opts.DisableCDP || opts.DebugPort < 0 {
		opts.DebugPort = 0
	} else if opts.DebugPort == 0 {
		opts.DebugPort = 9421
	}
	if opts.LoginBufPath == "-" && opts.LoginBufRaw != "" {
		return nil, errors.New("wxhost: cannot set both LoginBufPath=\"-\" and LoginBufRaw")
	}

	args := []string{
		"--runtime", opts.RuntimeDir,
		"--root", opts.RootDir,
		"--appid", opts.AppID,
		"--cdp", strconv.Itoa(opts.DebugPort),
		"--json",
	}
	var stdin io.Reader
	if opts.LoginBufRaw != "" {
		args = append(args, "--login-buf", "-")
		stdin = strings.NewReader(opts.LoginBufRaw)
	} else if opts.LoginBufPath != "" {
		args = append(args, "--login-buf", opts.LoginBufPath)
		if opts.LoginBufPath == "-" {
			stdin = os.Stdin
		}
	}
	if opts.LaunchCfg != "" {
		args = append(args, "--launch-cfg", opts.LaunchCfg)
	}
	if opts.LaunchCfgB64 != "" {
		args = append(args, "--launch-cfg-b64", opts.LaunchCfgB64)
	}
	if opts.EnableGPU {
		args = append(args, "--gpu")
	} else {
		args = append(args, "--no-gpu")
	}
	if opts.ForceLogin {
		args = append(args, "--force-login")
	}
	if opts.CloseFile != "" {
		args = append(args, "--close-file", opts.CloseFile)
	}
	if opts.TimeoutSec > 0 {
		args = append(args, "--timeout", strconv.Itoa(opts.TimeoutSec))
	}
	if opts.ProxyServer != "" {
		args = append(args, "--proxy-server", opts.ProxyServer, "--ignore-cert-errors")
	}
	args = append(args, opts.ExtraArgs...)

	cmd := exec.Command(opts.HostBinary, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	env := os.Environ()
	display := opts.Display
	if display == "" && os.Getenv("DISPLAY") == "" {
		display = ":0"
	}
	if display != "" {
		env = append(env, "DISPLAY="+display)
	}
	if opts.XAuthority != "" {
		env = append(env, "XAUTHORITY="+opts.XAuthority)
	}
	if opts.ProxyServer != "" {
		env = append(env,
			"HTTP_PROXY="+opts.ProxyServer,
			"HTTPS_PROXY="+opts.ProxyServer,
			"http_proxy="+opts.ProxyServer,
			"https_proxy="+opts.ProxyServer,
			"NO_PROXY=127.0.0.1,localhost,::1",
			"no_proxy=127.0.0.1,localhost,::1",
		)
	}
	if opts.CACertPath != "" {
		env = append(env, "SSL_CERT_FILE="+opts.CACertPath, "CURL_CA_BUNDLE="+opts.CACertPath)
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	opts.LoginBufRaw = ""
	opts.LaunchCfgB64 = ""

	s := &Session{
		opts:       opts,
		cmd:        cmd,
		done:       make(chan struct{}),
		running:    true,
		startedAt:  time.Now(),
		userStatus: -1,
	}
	go s.readStream(stdout)
	go s.readStream(stderr)
	go func() {
		werr := cmd.Wait()
		s.mu.Lock()
		s.running = false
		s.exitedAt = time.Now()
		if werr != nil {
			s.exitErr = werr.Error()
		}
		s.mu.Unlock()
		close(s.done)
	}()
	return s, nil
}

func (s *Session) readStream(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		s.mu.Lock()
		s.recentLines = append(s.recentLines, line)
		if len(s.recentLines) > 200 {
			s.recentLines = s.recentLines[len(s.recentLines)-200:]
		}
		if strings.HasPrefix(strings.TrimSpace(line), "{") {
			var ev struct {
				Event     string `json:"event"`
				Status    int    `json:"status"`
				UIN       uint64 `json:"uin"`
				Renderers int    `json:"renderers"`
			}
			if json.Unmarshal([]byte(line), &ev) == nil {
				switch ev.Event {
				case "user_info":
					s.userStatus = ev.Status
					s.uin = ev.UIN
				case "obs":
					s.renderers = ev.Renderers
				}
			}
		}
		s.mu.Unlock()
	}
}

// PID returns the OS process id of the host CLI.
func (s *Session) PID() int {
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

// Status returns a snapshot of the session state.
func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	lines := append([]string(nil), s.recentLines...)
	return Status{
		PID:         uint32(s.PID()),
		Running:     s.running,
		AppID:       s.opts.AppID,
		RuntimeDir:  s.opts.RuntimeDir,
		RootDir:     s.opts.RootDir,
		DebugPort:   s.opts.DebugPort,
		StartedAt:   s.startedAt,
		ExitedAt:    s.exitedAt,
		ExitError:   s.exitErr,
		UserStatus:  s.userStatus,
		UIN:         s.uin,
		Renderers:   s.renderers,
		RecentLines: lines,
	}
}

// Stop terminates the host process group cleanly.
func (s *Session) Stop() error {
	pid := s.PID()
	if pid <= 0 {
		return nil
	}
	select {
	case <-s.done:
		return nil
	default:
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-s.done:
		return nil
	case <-time.After(2 * time.Second):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	select {
	case <-s.done:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("Linux WMPF host did not exit")
	}
}

func (s *Session) Done() <-chan struct{} { return s.done }
