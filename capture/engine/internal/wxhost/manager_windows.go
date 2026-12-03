//go:build windows

package wxhost

// Manager owns the set of standalone WMPF host instances capx has started.
// Instances are keyed by a caller-chosen id so the API and MCP layers can
// address one runtime without tracking pids, which change on every launch.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Manager tracks live host sessions.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*Session
	brokers  map[string]*BrokerSession
	logf     func(string)
}

// NewManager returns a Manager. logf (optional) receives status lines.
func NewManager(logf func(string)) *Manager {
	if logf == nil {
		logf = func(string) {}
	}
	return &Manager{sessions: map[string]*Session{}, brokers: map[string]*BrokerSession{}, logf: logf}
}

// Launch starts an instance under the given id. Launching an id that is already
// running returns an error rather than silently leaking a second process tree.
func (m *Manager) Launch(id string, opts Options) (Status, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = fmt.Sprintf("inst%d", opts.InstanceIndex)
	}
	m.mu.Lock()
	if existing, ok := m.sessions[id]; ok {
		if existing.Status().Running {
			m.mu.Unlock()
			return Status{}, fmt.Errorf("instance %q already running (pid %d)", id, existing.PID())
		}
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	s, err := Launch(opts)
	if err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	m.logf(fmt.Sprintf("[wxhost] %s started pid=%d mojo=%v root=%s", id, s.PID(), !opts.NoMojo, opts.RootDir))
	return s.Status(), nil
}

// List returns the status of every instance, most recently started first.
func (m *Manager) List() []InstanceStatus {
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	out := make([]InstanceStatus, 0, len(ids))
	for _, id := range ids {
		m.mu.Lock()
		s := m.sessions[id]
		m.mu.Unlock()
		if s == nil {
			continue
		}
		out = append(out, InstanceStatus{ID: id, Status: s.Status()})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Status.StartedAt.After(out[j].Status.StartedAt) })
	return out
}

// InstanceStatus pairs a caller id with its live status.
type InstanceStatus struct {
	ID string `json:"id"`
	Status
}

// Get returns one instance's status.
func (m *Manager) Get(id string) (InstanceStatus, bool) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return InstanceStatus{}, false
	}
	return InstanceStatus{ID: id, Status: s.Status()}, true
}

// Channel returns the platform-channel transcript of one instance. An instance
// launched with NoMojo has no channel, and that reports as not found so a
// caller can distinguish "no channel" from "channel silent".
func (m *Manager) Channel(id string) (*ChannelStatus, bool) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return nil, false
	}
	return s.Channel(), true
}

// Channels lists this instance's named pipes and keeps only the ones whose ends
// belong to different processes.
//
// The filter is the whole point. A launch writes its frames into a
// CreateMessagePipe pair that both ends of which live in the host process, so a
// reader that trusts the name alone happily reads a channel the browser cannot
// see and reports "the frame is delivered". The channel the browser actually
// inherited shows up in the same scan as a server end in the host and a client
// end in the browser, and that is the only thing that separates the two.
func (m *Manager) Channels(id string) ([]NamedChannel, error) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("unknown instance %q", id)
	}
	return ChannelsForPID(s.pid)
}

// ChannelsForPID lists the named pipes owned by pid and its direct children and
// keeps only the ones whose ends belong to different processes. It is exported
// separately from Channels so a caller holding only a pid - a probe, or the
// parent-side reader - can make the same judgement without a Manager.
func ChannelsForPID(pid uint32) ([]NamedChannel, error) {
	pids := []uint32{pid}
	for _, c := range childrenOf(pid) {
		pids = append(pids, c.PID)
	}
	all, err := NamedChannels(pids)
	if err != nil {
		return nil, err
	}
	return CrossProcessPipes(all), nil
}

// ReadFrames reads frames the browser has written back to the embedder.
//
// The browser is the client side of the applet protocol, so everything it emits - the greeting, the
// report frames, the five frames it writes the instant a launch returns - arrives on the server end of
// a cross-process channel that this host owns. Until this existed nothing in the product read them:
// the shipped host has a reader for that shape, but the function that installs it is reachable only
// through a vtable slot nothing in the binary references, so in a relocated runtime it is never
// constructed and the frames are consumed by nobody.
func (m *Manager) ReadFrames(id string, want int, timeout time.Duration) ([]ParentFrame, error) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("unknown instance %q", id)
	}
	pending, err := m.parentChannel(id)
	if err != nil {
		return nil, err
	}
	return ReadServerFrames(pending, want, timeout)
}

// parentChannel picks the channel an instance's frames belong on. An end with bytes already waiting
// wins, because that is the only channel in the tree with something in it, and child-to-child channels
// (browser to network, browser to gpu) never carry applet traffic.
func (m *Manager) parentChannel(id string) (NamedChannel, error) {
	channels, err := m.Channels(id)
	if err != nil {
		return NamedChannel{}, err
	}
	if len(channels) == 0 {
		return NamedChannel{}, ErrNoCrossProcessEnds
	}
	for _, c := range channels {
		if len(c.Unread()) > 0 {
			return c, nil
		}
	}
	return channels[0], nil
}

// SendFrames writes hex-encoded frames into an instance's platform channel and
// returns the resulting transcript. It exists to replay a frame captured from
// the official parent: the host writes one bootstrap frame and then blocks, so
// nothing else advances without a peer.
func (m *Manager) SendFrames(id string, hexFrames []string) (*ChannelStatus, int, error) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return nil, 0, fmt.Errorf("unknown instance %q", id)
	}
	return s.SendFrames(hexFrames)
}

// Stop terminates one instance and removes it from the registry.
func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if s == nil {
		return fmt.Errorf("unknown instance %q", id)
	}
	err := s.Stop()
	m.logf(fmt.Sprintf("[wxhost] %s stopped", id))
	return err
}

// StopAll terminates every tracked instance. It is safe to call at shutdown.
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
	}
	m.BrokerStopAll()
}

// Reap drops instances that exited on their own so a long-lived capx does not
// accumulate dead session objects.
func (m *Manager) Reap() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, s := range m.sessions {
		if !s.Status().Running {
			delete(m.sessions, id)
			n++
		}
	}
	return n
}

// EnsureRuntimeDir prepares a per-instance storage root and returns it. The
// runtime never shares --wmpf_root_dir between instances: profile locks and the
// leveldb stores inside would otherwise be opened by two processes at once.
func EnsureRuntimeDir(base string, index int) (string, error) {
	if base == "" {
		base = filepath.Join(os.Getenv("LOCALAPPDATA"), "capx", "wmpf")
	}
	dir := filepath.Join(base, fmt.Sprintf("inst%d", index))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

// DefaultOptions fills the launch parameters implied by a discovered runtime so
// the common case needs no arguments beyond a runtime directory.
func DefaultOptions(rt Runtime, index int) Options {
	opts := Options{
		Loader:        rt.Loader,
		RuntimeDir:    rt.RuntimeDir,
		InstanceIndex: index,
		ProductID:     3000,
		Lang:          "zh-CN",
		// The client version the runtime reports is a packed build number
		// (e.g. 4065598732), unrelated to the "xwechat_2026T7_2.5.7" tag, so it
		// is read from the client's own registry key when present and left
		// unset otherwise rather than guessed.
		ClientVersion: clientVersionFromRegistry(),
		// --enable-ui-devtools is the only switch observed to make the host open
		// a socket of its own (127.0.0.1:9223). It costs nothing when unused and
		// gives Status a listener to report, so it is on by default.
		UIDevtools: true,
	}
	if dir, err := EnsureRuntimeDir("", index); err == nil {
		opts.RootDir = dir
	}
	return opts
}

// clientVersionFromRegistry reads HKCU\Software\Tencent\Weixin\Version. The
// standalone host works without it; supplying the same value the official build
// uses keeps user-agent strings and server-side feature flags consistent.
// ClientVersion exposes the numeric client version (e.g. 4065598732) that the
// runtime expects on its command line and in ilink's start config. It is read
// from the installed client's registry value; 0 means it could not be resolved.
func ClientVersion() uint64 {
	raw := clientVersionFromRegistry()
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func clientVersionFromRegistry() string {
	var key windows.Handle
	path, err := windows.UTF16PtrFromString(`Software\Tencent\Weixin`)
	if err != nil {
		return ""
	}
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, path, 0, windows.KEY_READ, &key); err != nil {
		return ""
	}
	defer windows.CloseHandle(key)
	name, err := windows.UTF16PtrFromString("Version")
	if err != nil {
		return ""
	}
	var typ, size uint32
	if err := windows.RegQueryValueEx(key, name, nil, &typ, nil, &size); err != nil || size == 0 {
		return ""
	}
	switch typ {
	case windows.REG_DWORD:
		var v uint32
		buf := (*byte)(unsafe.Pointer(&v))
		if err := windows.RegQueryValueEx(key, name, nil, &typ, buf, &size); err != nil {
			return ""
		}
		return strconv.FormatUint(uint64(v), 10)
	case windows.REG_SZ:
		buf := make([]uint16, size/2+1)
		if err := windows.RegQueryValueEx(key, name, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
			return ""
		}
		return strings.TrimSpace(windows.UTF16ToString(buf))
	}
	return ""
}

// ErrNoRuntime means no WMPF layout was found in any candidate location.
var ErrNoRuntime = errors.New("no WMPF runtime found; set CAPX_WMPF_ROOT or copy a runtime to D:\\wmpf_portable")

// ErrNoLoaderRuntime means at least one WMPF runtime was found (e.g. a bundled
// broker-only runtime) but none carries the outer WeChatAppEx.exe loader.
var ErrNoLoaderRuntime = errors.New("no WMPF runtime with outer WeChatAppEx.exe loader found")

func selectLoaderRuntime(rts []Runtime) (Runtime, bool) {
	for _, rt := range rts {
		if rt.Loader != "" {
			return rt, true
		}
	}
	return Runtime{}, false
}

// Probe returns the first discovered runtime, or ErrNoRuntime.
func Probe() (Runtime, error) {
	rts := Discover()
	if len(rts) == 0 {
		return Runtime{}, ErrNoRuntime
	}
	return rts[0], nil
}

// ProbeLoader returns the highest-priority discovered runtime that includes the
// outer WeChatAppEx.exe loader required by direct Launch().
func ProbeLoader() (Runtime, error) {
	rts := Discover()
	if len(rts) == 0 {
		return Runtime{}, ErrNoRuntime
	}
	rt, ok := selectLoaderRuntime(rts)
	if !ok {
		return Runtime{}, ErrNoLoaderRuntime
	}
	return rt, nil
}

// LaunchDefault starts one instance against the first loader-capable runtime.
func (m *Manager) LaunchDefault(id string, index int) (Status, error) {
	rt, err := ProbeLoader()
	if err != nil {
		return Status{}, err
	}
	return m.Launch(id, DefaultOptions(rt, index))
}

// WaitReady polls an instance until browser init is reached (children present)
// or the timeout expires. It reports whether init happened.
func (m *Manager) WaitReady(id string, timeout time.Duration) (InstanceStatus, bool) {
	deadline := time.Now().Add(timeout)
	for {
		st, ok := m.Get(id)
		if !ok {
			return InstanceStatus{}, false
		}
		if st.Verdict == "browser_init" {
			return st, true
		}
		if !st.Running {
			return st, false
		}
		if time.Now().After(deadline) {
			return st, false
		}
		time.Sleep(250 * time.Millisecond)
	}
}
