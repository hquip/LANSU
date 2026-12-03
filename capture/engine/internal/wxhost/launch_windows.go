//go:build windows

package wxhost

// Standalone WMPF host launching.
//
// The shipped WeChatAppEx.exe is a thin loader: it resolves --flue-runtime-dir,
// calls LoadLibrary on flue.dll, then calls its FlueMain export. Everything the
// framework needs at runtime (Chromium, the mini-program engine, the network
// stack) lives inside that directory, which is why a relocated copy starts with
// no WeChat client installed.
//
// One thing the loader cannot provide by itself is the mojo platform channel:
// the process only leaves its bootstrap path when the parent hands it an
// inheritable handle via --mojo-platform-channel-handle. Observed behaviour on
// build 25819 is a hard fork in lifespan:
//
//	no channel handle -> exits rc=0 in ~1.6 s, zero child processes
//	channel handle    -> lives ~10.5 s, spawns gpu-process and
//	                     utility/network.mojom.NetworkService
//
// Getting even that far requires the channel to be built the way mojo builds
// it. See mojo_windows.go: an anonymous byte-mode pipe leaves the handle
// completely unused, because mojo reads the channel with overlapped I/O. With
// the real flags the host writes an 80-byte bootstrap frame and then blocks
// waiting for the peer's invitation.
//
// A replacement host must therefore own that pipe. This file implements the
// launch side: job-object cleanup, handle inheritance, and lifecycle
// observation; mojo_windows.go owns the channel itself.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Options describes one standalone host instance.
type Options struct {
	// Loader is the outer WeChatAppEx.exe path. It must sit outside the
	// runtime directory; the inner copy refuses to load its own runtime.
	Loader string `json:"loader"`
	// RuntimeDir contains flue.dll.
	RuntimeDir string `json:"runtime_dir"`
	// RootDir becomes --wmpf_root_dir: all profile and cache state lands here,
	// so two instances never share storage.
	RootDir string `json:"root_dir"`
	// FilesPath becomes --wechat-files-path.
	FilesPath string `json:"files_path"`
	// InstanceIndex is passed through as --instance-index.
	InstanceIndex int `json:"instance_index"`
	// ProductID is the WMPF product id (3000 clears ProductGate >=1003 && !=1022).
	ProductID int `json:"product_id"`
	// ClientVersion is the numeric client build, e.g. 4065598732.
	ClientVersion string `json:"client_version"`
	// Lang is the UI language, e.g. zh-CN.
	Lang string `json:"lang"`
	// DrmPluginPath points at the Widevine CDM directory when one exists.
	DrmPluginPath string `json:"drm_plugin_path"`
	// DebugPort adds --remote-debugging-port. Note that Chromium only honours
	// this once the process completes browser init, which requires the mojo
	// channel; with a channel it still does not listen on current builds.
	DebugPort int `json:"debug_port"`
	// UIDevtools adds --enable-ui-devtools, which is the only switch that makes
	// the host open a listener of its own: 127.0.0.1:9223. The socket accepts
	// connections but does not speak HTTP or CDP over it, so treat the port as a
	// liveness signal rather than a control channel.
	UIDevtools bool `json:"ui_devtools"`
	// NoMojo deliberately omits the channel handle. Useful as a control: the
	// process then exits in about a second, which proves the handle is what
	// keeps it alive.
	NoMojo bool `json:"no_mojo"`
	// ExtraArgs are appended verbatim.
	ExtraArgs []string `json:"extra_args"`
	// CaptureOutput keeps stdout/stderr and attaches them to the status.
	CaptureOutput bool `json:"capture_output"`
	// ReplayInvitation is a hex-encoded platform-channel frame written back as
	// soon as the host produces its bootstrap frame.
	//
	// The host writes 80 bytes and then blocks in ReadFile; without a peer it
	// idles out in roughly ten seconds. Replaying a frame captured from the
	// official parent (Weixin.exe writes a 112-byte invitation at the same
	// point) makes the host consume it and answer, which is the only observed
	// way past the bootstrap stage on a host with no real broker.
	ReplayInvitation string `json:"replay_invitation"`
	// PatchUnpin stages a copy of the runtime with the browser's self-shutdown
	// disabled and launches from that copy instead.
	//
	// A browser with no applet has nothing keeping it alive, so
	// BrowserProcessImpl::Unpin runs its quit closure about eleven seconds in and
	// the process exits cleanly. That ceiling is what stopped every attempt from
	// reaching an applet launch. Staging is a disk-level change: the original
	// runtime stays untouched, and the staged tree hard-links every file except
	// flue.dll, so the cost is one duplicated image rather than a second tree.
	PatchUnpin bool `json:"patch_unpin"`
	// StagedRuntime is where PatchUnpin put the patched copy, filled in by
	// normalize so callers can report it.
	StagedRuntime string `json:"staged_runtime,omitempty"`
}

func (o *Options) normalize() error {
	if o.Loader == "" {
		return errors.New("loader path required")
	}
	if o.RuntimeDir == "" {
		return errors.New("runtime directory required")
	}
	if !isFile(filepath.Join(o.RuntimeDir, "flue.dll")) {
		return fmt.Errorf("runtime directory has no flue.dll: %s", o.RuntimeDir)
	}
	if !isFile(o.Loader) {
		return fmt.Errorf("loader not found: %s", o.Loader)
	}
	// The inner copy of the loader self-rejects; catch it before spawning.
	inner := filepath.Join(o.RuntimeDir, "WeChatAppEx.exe")
	if strings.EqualFold(filepath.Clean(o.Loader), filepath.Clean(inner)) {
		return fmt.Errorf("loader %s is the in-runtime copy and refuses --flue-runtime-dir pointing at itself", o.Loader)
	}
	if o.RootDir == "" {
		o.RootDir = filepath.Join(os.TempDir(), "capx-wmpf", fmt.Sprintf("inst%d", o.InstanceIndex))
	}
	if o.FilesPath == "" {
		o.FilesPath = filepath.Join(o.RootDir, "files")
	}
	if o.ProductID == 0 {
		o.ProductID = 3000
	}
	if o.Lang == "" {
		o.Lang = "zh-CN"
	}
	if err := os.MkdirAll(o.RootDir, 0o755); err != nil {
		return fmt.Errorf("create root dir: %w", err)
	}
	if o.PatchUnpin {
		// Stage beside the runtime so the hard links stay on one volume; a cross
		// volume link fails and every file gets copied instead.
		clean := filepath.Clean(o.RuntimeDir)
		o.StagedRuntime = filepath.Join(filepath.Dir(clean), filepath.Base(clean)+"-stage")
	}
	return nil
}

// Status is the observable state of one host instance.
type Status struct {
	PID       uint32    `json:"pid"`
	Running   bool      `json:"running"`
	ExitCode  int       `json:"exit_code"`
	StartedAt time.Time `json:"started_at"`
	UptimeSec float64   `json:"uptime_sec"`
	// MojoChannel is true when a channel handle was inherited.
	MojoChannel bool `json:"mojo_channel"`
	// Channel is the platform-channel view: whether the host actually spoke on
	// it, and the frames either side sent. A host that never reaches browser
	// init writes nothing, so Recv here is the most direct evidence that the
	// handshake started.
	Channel *ChannelStatus `json:"channel,omitempty"`
	// Children lists the child process roles observed, e.g. "gpu-process".
	Children []Child `json:"children"`
	// ChildCount is len(Children).
	ChildCount int `json:"child_count"`
	// RootFiles is how many files the runtime created under RootDir. A launch
	// that never reaches browser init leaves this at zero.
	RootFiles int `json:"root_files"`
	// Listeners are the TCP sockets this instance's process tree is listening
	// on. --enable-ui-devtools makes the host open 127.0.0.1:9223, so this field
	// is how a caller discovers the runtime's own control port.
	Listeners []Listener `json:"listeners,omitempty"`
	// Verdict summarises whether the launch reached browser init.
	Verdict string `json:"verdict"`
	// Stderr / Stdout are the captured tails when CaptureOutput is set.
	Stderr string `json:"stderr,omitempty"`
	Stdout string `json:"stdout,omitempty"`
	// Cmdline is the exact command line used.
	Cmdline string `json:"cmdline"`
	// Unpin is the shutdown-guard rewrite when PatchUnpin staged a runtime, so a
	// caller can see which bytes changed and where.
	Unpin *UnpinPatch `json:"unpin,omitempty"`
	// RuntimeDir is the directory the loader was actually resolved from: the
	// staged copy when PatchUnpin is set, otherwise the original.
	RuntimeDir string `json:"runtime_dir"`
}

// Child is one child process of the host.
type Child struct {
	PID  uint32 `json:"pid"`
	Role string `json:"role"`
}

// Session is a launched host instance.
type Session struct {
	opts Options

	mu       sync.Mutex
	cmdline  string
	proc     windows.Handle
	thread   windows.Handle
	job      windows.Handle
	mojo     *mojoChannel
	pid      uint32
	started  time.Time
	running  bool
	exitCode int
	stdout   strings.Builder
	stderr   strings.Builder
	waitDone chan struct{}
	// patch records the shutdown-guard rewrite when PatchUnpin staged a runtime.
	patch *UnpinPatch
}

// Launch starts one standalone host instance.
func Launch(opts Options) (*Session, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	s := &Session{opts: opts, started: time.Now(), waitDone: make(chan struct{})}

	// Staging has to happen before the loader is resolved from the runtime
	// directory, because the staged copy is what gets launched.
	if opts.PatchUnpin {
		patch, perr := StageRuntime(opts.RuntimeDir, opts.StagedRuntime)
		if perr != nil {
			return nil, fmt.Errorf("stage runtime: %w", perr)
		}
		s.patch = patch
		opts.RuntimeDir = opts.StagedRuntime
		opts.Loader = filepath.Join(opts.StagedRuntime, filepath.Base(opts.Loader))
		// The in-runtime loader is the only one that works once the runtime moves;
		// the plugin-directory loader reaches for the plugin's own versioned
		// subdirectory.
		if !isFile(opts.Loader) {
			opts.Loader = filepath.Join(opts.StagedRuntime, "WeChatAppEx.exe")
		}
		s.opts = opts
	}

	var inherit []windows.Handle
	// The mojo channel: parent keeps the duplex server end, child inherits the
	// client end. The child is told the raw handle value, so it only needs
	// inheritance, not naming.
	if !opts.NoMojo {
		ch, cerr := createMojoChannel()
		if cerr != nil {
			return nil, cerr
		}
		if opts.ReplayInvitation != "" {
			raw, derr := hex.DecodeString(strings.TrimSpace(opts.ReplayInvitation))
			if derr != nil {
				ch.close()
				return nil, fmt.Errorf("replay_invitation: %w", derr)
			}
			// A platform-channel frame carries its own total length at offset 4.
			// A frame shorter than that is discarded by the receiver without an
			// error: WriteFile still returns success, the host still ignores the
			// bytes, and the handshake simply never advances. Rejecting it here
			// turns a silent no-op into a diagnosable mistake.
			if err := validateFrame(raw); err != nil {
				ch.close()
				return nil, fmt.Errorf("replay_invitation: %w", err)
			}
			ch.setReplay(raw)
		}
		s.mojo = ch
		inherit = append(inherit, ch.childHandle())
	}

	var outR, outW, errR, errW windows.Handle
	if opts.CaptureOutput {
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
		if err := windows.CreatePipe(&outR, &outW, &sa, 0); err != nil {
			s.closeHandles()
			return nil, fmt.Errorf("create stdout pipe: %w", err)
		}
		if err := windows.CreatePipe(&errR, &errW, &sa, 0); err != nil {
			windows.CloseHandle(outR)
			windows.CloseHandle(outW)
			s.closeHandles()
			return nil, fmt.Errorf("create stderr pipe: %w", err)
		}
		_ = windows.SetHandleInformation(outR, windows.HANDLE_FLAG_INHERIT, 0)
		_ = windows.SetHandleInformation(errR, windows.HANDLE_FLAG_INHERIT, 0)
		inherit = append(inherit, outW, errW)
	}

	args := s.buildArgs()
	cmdline := syscall.EscapeArg(opts.Loader)
	for _, a := range args {
		cmdline += " " + syscall.EscapeArg(a)
	}
	s.cmdline = cmdline

	appName, err := windows.UTF16PtrFromString(opts.Loader)
	if err != nil {
		s.closeHandles()
		return nil, err
	}
	cmdPtr, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		s.closeHandles()
		return nil, err
	}
	wd, _ := windows.UTF16PtrFromString(filepath.Dir(opts.Loader))
	runtimeDir := opts.RuntimeDir
	if abs, err := filepath.Abs(runtimeDir); err == nil {
		runtimeDir = abs
	}
	env := windowsLoaderEnv(os.Environ(), runtimeDir)

	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	if opts.CaptureOutput {
		si.Flags |= windows.STARTF_USESTDHANDLES
		si.StdInput = windows.InvalidHandle
		si.StdOutput = outW
		si.StdErr = errW
	}
	var pi windows.ProcessInformation
	creationFlags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT)

	// Restrict inheritance to exactly the handles we chose. Without this the
	// child would inherit every inheritable handle in the process.
	var attrList *windows.ProcThreadAttributeListContainer
	if len(inherit) > 0 {
		attrList, err = windows.NewProcThreadAttributeList(1)
		if err == nil {
			if uerr := attrList.Update(
				windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
				unsafe.Pointer(&inherit[0]),
				unsafe.Sizeof(inherit[0])*uintptr(len(inherit)),
			); uerr == nil {
				creationFlags |= windows.EXTENDED_STARTUPINFO_PRESENT
			} else {
				attrList.Delete()
				attrList = nil
			}
		} else {
			attrList = nil
		}
	}

	var siex *windows.StartupInfoEx
	if attrList != nil {
		// Cb must describe STARTUPINFOEX, not STARTUPINFO, whenever
		// EXTENDED_STARTUPINFO_PRESENT is set: the kernel rejects the call with
		// ERROR_INVALID_PARAMETER ("The parameter is incorrect") otherwise.
		siEx := windows.StartupInfoEx{StartupInfo: si, ProcThreadAttributeList: attrList.List()}
		siEx.Cb = uint32(unsafe.Sizeof(windows.StartupInfoEx{}))
		siex = &siEx
		err = windows.CreateProcess(appName, cmdPtr, nil, nil, true, creationFlags, &env[0], wd, &siex.StartupInfo, &pi)
		attrList.Delete()
	} else {
		err = windows.CreateProcess(appName, cmdPtr, nil, nil, true, creationFlags, &env[0], wd, &si, &pi)
	}
	if err != nil {
		s.closeHandles()
		return nil, fmt.Errorf("CreateProcess: %w", err)
	}
	windows.CloseHandle(pi.Thread)

	// Parent no longer needs the child-side pipe ends.
	if opts.CaptureOutput {
		windows.CloseHandle(outW)
		windows.CloseHandle(errW)
	}

	s.proc = pi.Process
	s.pid = pi.ProcessId
	s.running = true
	if s.mojo != nil {
		s.mojo.start()
	}

	// Kill the whole tree if capx dies: WMPF spawns gpu and network children.
	if job, jerr := windows.CreateJobObject(nil, nil); jerr == nil {
		info := jobLimitInfo()
		if _, serr := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(info)), uint32(unsafe.Sizeof(*info))); serr == nil {
			if aerr := windows.AssignProcessToJobObject(job, pi.Process); aerr == nil {
				s.job = job
			}
		}
		if s.job == 0 {
			windows.CloseHandle(job)
		}
	}

	if opts.CaptureOutput {
		go s.drain(outR, &s.stdout)
		go s.drain(errR, &s.stderr)
	}

	go s.wait()
	return s, nil
}

func (s *Session) buildArgs() []string {
	o := s.opts
	args := []string{
		"--flue-runtime-dir=" + o.RuntimeDir,
		"--wmpf_root_dir=" + o.RootDir,
		"--wechat-files-path=" + o.FilesPath,
		"--lang=" + o.Lang,
		"--product-id=" + strconv.Itoa(o.ProductID),
		"--instance-index=" + strconv.Itoa(o.InstanceIndex),
	}
	if o.ClientVersion != "" {
		args = append(args, "--client_version="+o.ClientVersion)
	}
	if o.DrmPluginPath != "" {
		args = append(args, "--wmpf-drm-plugin-path="+o.DrmPluginPath)
	}
	if o.DebugPort > 0 {
		args = append(args,
			"--remote-debugging-port="+strconv.Itoa(o.DebugPort),
			"--remote-allow-origins=*",
		)
	}
	hasSubUA := false
	for _, a := range o.ExtraArgs {
		if strings.HasPrefix(a, "--wechat-sub-user-agent") {
			hasSubUA = true
			break
		}
	}
	if !hasSubUA {
		args = append(args, "--wechat-sub-user-agent=MicroMessenger/3.7.6(0x03070006) WindowsWechat")
	}
	if o.UIDevtools {
		args = append(args, "--enable-ui-devtools")
	}
	if s.mojo != nil {
		args = append(args, "--mojo-platform-channel-handle="+strconv.FormatUint(uint64(s.mojo.childHandle()), 10))
	}
	return append(args, o.ExtraArgs...)
}

func (s *Session) drain(h windows.Handle, dst *strings.Builder) {
	defer windows.CloseHandle(h)
	buf := make([]byte, 4096)
	for {
		var n uint32
		err := windows.ReadFile(h, buf, &n, nil)
		if n > 0 {
			s.mu.Lock()
			if dst.Len() < 64<<10 {
				dst.Write(buf[:n])
			}
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
		if n == 0 {
			return
		}
	}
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

// Wait blocks until the host exits or the timeout elapses.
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

// Stop terminates the instance and its child tree.
func (s *Session) Stop() error {
	s.mu.Lock()
	proc := s.proc
	running := s.running
	s.mu.Unlock()
	if !running || proc == 0 {
		s.closeHandles()
		return nil
	}
	if s.job != 0 {
		_ = windows.TerminateJobObject(s.job, 1)
	}
	_ = windows.TerminateProcess(proc, 1)
	s.Wait(5 * time.Second)
	s.closeHandles()
	return nil
}

func (s *Session) closeHandles() {
	s.mu.Lock()
	ch := s.mojo
	s.mojo = nil
	var handles []windows.Handle
	for _, h := range []*windows.Handle{&s.job, &s.proc} {
		if *h != 0 {
			handles = append(handles, *h)
			*h = 0
		}
	}
	s.mu.Unlock()
	for _, h := range handles {
		windows.CloseHandle(h)
	}
	// Closing the channel aborts its pending read, so it must happen outside the
	// session lock: readLoop takes no session lock but close waits for it.
	if ch != nil {
		ch.close()
	}
}

// Status samples the live state: children, storage footprint, and a verdict
// that distinguishes "reached browser init" from "bootstrap only".
func (s *Session) Status() Status {
	s.mu.Lock()
	st := Status{
		PID:         s.pid,
		Running:     s.running,
		ExitCode:    s.exitCode,
		StartedAt:   s.started,
		MojoChannel: s.opts.NoMojo == false,
		Cmdline:     s.cmdline,
		Stdout:      s.stdout.String(),
		Stderr:      s.stderr.String(),
		RuntimeDir:  s.opts.RuntimeDir,
		Unpin:       s.patch,
	}
	ch := s.mojo
	s.mu.Unlock()
	if ch != nil {
		st.Channel = ch.status()
	}

	if st.Running {
		st.UptimeSec = time.Since(s.started).Seconds()
	}
	st.Children = childrenOf(s.pid)
	st.ChildCount = len(st.Children)
	st.RootFiles = countFiles(s.opts.RootDir)
	// The devtools listener belongs to the host itself, but a utility child may
	// own it in some builds, so poll the whole tree.
	if st.Running {
		owners := map[uint32]bool{s.pid: true}
		for _, child := range st.Children {
			owners[child.PID] = true
		}
		st.Listeners = loopbackListeners(ListenersFor(owners))
	}

	switch {
	case st.Running && st.ChildCount > 0:
		st.Verdict = "browser_init"
	case st.Running:
		st.Verdict = "booting"
	case st.MojoChannel && st.ChildCount > 0:
		st.Verdict = "bootstrap_complete_then_exited"
	case !st.MojoChannel:
		st.Verdict = "no_mojo_channel"
	default:
		st.Verdict = "exited_before_browser_init"
	}
	return st
}

// RootDir is where this instance keeps all of its state.
func (s *Session) RootDir() string { return s.opts.RootDir }

// PID is the host process id.
func (s *Session) PID() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid
}

// Channel returns the platform-channel transcript, or nil when this instance was
// launched without one.
func (s *Session) Channel() *ChannelStatus {
	s.mu.Lock()
	ch := s.mojo
	s.mu.Unlock()
	if ch == nil {
		return nil
	}
	return ch.status()
}

// SendFrames writes hex-encoded frames into the platform channel. It reports how
// many frames were accepted so a caller replaying a captured invitation sees a
// partial failure instead of a silent success.
func (s *Session) SendFrames(hexFrames []string) (*ChannelStatus, int, error) {
	s.mu.Lock()
	ch := s.mojo
	s.mu.Unlock()
	if ch == nil {
		return nil, 0, errors.New("instance has no platform channel")
	}
	sent := 0
	for i, raw := range hexFrames {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		data, err := hex.DecodeString(raw)
		if err != nil {
			return ch.status(), sent, fmt.Errorf("frame %d: %w", i, err)
		}
		if err := ch.send(data); err != nil {
			return ch.status(), sent, fmt.Errorf("frame %d: %w", i, err)
		}
		sent++
	}
	if sent == 0 {
		return ch.status(), 0, errors.New("no frames to send")
	}
	return ch.status(), sent, nil
}

// childrenOf enumerates direct children of pid and labels their role from the
// command line, mirroring what the runtime itself reports.
func childrenOf(pid uint32) []Child {
	if pid == 0 {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}
	var out []Child
	for {
		if entry.ParentProcessID == pid {
			out = append(out, Child{PID: entry.ProcessID, Role: childRole(entry.ProcessID)})
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}

func childRole(pid uint32) string {
	cmd := commandLineOf(pid)
	if cmd == "" {
		return "unknown"
	}
	if i := strings.Index(cmd, "--utility-sub-type="); i >= 0 {
		rest := cmd[i+len("--utility-sub-type="):]
		if j := strings.IndexByte(rest, ' '); j > 0 {
			return rest[:j]
		}
		return rest
	}
	if i := strings.Index(cmd, "--wmpf-render-type="); i >= 0 {
		rest := cmd[i+len("--wmpf-render-type="):]
		if j := strings.IndexByte(rest, ' '); j > 0 {
			return "renderer/type=" + rest[:j]
		}
		return "renderer/type=" + rest
	}
	if i := strings.Index(cmd, "--type="); i >= 0 {
		rest := cmd[i+len("--type="):]
		if j := strings.IndexByte(rest, ' '); j > 0 {
			return rest[:j]
		}
		return rest
	}
	return "unknown"
}

// commandLineOf reads a process command line without spawning a helper process.
func commandLineOf(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	return readCommandLine(h)
}

var (
	ntdll                     = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationPrc = ntdll.NewProc("NtQueryInformationProcess")
)

// Offsets into the x64 PEB and RTL_USER_PROCESS_PARAMETERS. Both structures have
// been stable across Windows 10 and 11, and the runtime only ever ships x64
// images, so the layout is pinned rather than probed.
const (
	pebProcessParameters = 0x20
	uppCommandLine       = 0x70 // UNICODE_STRING{Length, MaxLength, Buffer}
)

// readCommandLine pulls the command line straight out of the target PEB.
//
// The alternatives are all worse for a status poll that runs once a second:
// WMI shells out to a child powershell (hundreds of milliseconds and a visible
// process), and QueryFullProcessImageName only yields the image path, which
// cannot distinguish gpu-process from network service because they share one
// executable.
func readCommandLine(h windows.Handle) string {
	type processBasicInformation struct {
		ExitStatus                   uintptr
		PebBaseAddress               uintptr
		AffinityMask                 uintptr
		BasePriority                 int32
		_                            uint32
		UniqueProcessID              uintptr
		InheritedFromUniqueProcessID uintptr
	}
	var pbi processBasicInformation
	var retLen uint32
	r, _, _ := procNtQueryInformationPrc.Call(
		uintptr(h), 0,
		uintptr(unsafe.Pointer(&pbi)), unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)))
	if r != 0 || pbi.PebBaseAddress == 0 {
		return ""
	}
	var params uintptr
	if err := windows.ReadProcessMemory(h, pbi.PebBaseAddress+pebProcessParameters,
		(*byte)(unsafe.Pointer(&params)), unsafe.Sizeof(params), nil); err != nil || params == 0 {
		return ""
	}
	var us struct {
		Length        uint16
		MaximumLength uint16
		_             uint32
		Buffer        uintptr
	}
	if err := windows.ReadProcessMemory(h, params+uppCommandLine,
		(*byte)(unsafe.Pointer(&us)), unsafe.Sizeof(us), nil); err != nil || us.Buffer == 0 || us.Length == 0 {
		return ""
	}
	if us.Length > 32<<10 {
		return ""
	}
	buf := make([]uint16, us.Length/2)
	if err := windows.ReadProcessMemory(h, us.Buffer,
		(*byte)(unsafe.Pointer(&buf[0])), uintptr(us.Length), nil); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf)
}

// jobLimitInfo builds the extended limit structure that makes the job kill its
// whole tree when the last handle closes: without it a crashed capx would leave
// orphaned gpu and network children holding hundreds of megabytes.
func jobLimitInfo() *windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
	info := &windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	return info
}

func countFiles(root string) int {
	n := 0
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			n++
		}
		if n > 5000 {
			return filepath.SkipAll
		}
		return nil
	})
	return n
}
