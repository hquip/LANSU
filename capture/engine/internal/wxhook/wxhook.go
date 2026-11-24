// Package wxhook ports the e0e1-wx / wx-hook "force-open DevTools (F12)"
// capability for WeChat mini-programs into capx.
//
// PC WeChat renders mini-programs in WeChatAppEx.exe (the render core lives in
// flue.dll for version >= 13331). WeChat filters CDP debug messages and keeps
// DevTools disabled. This package locates the main WeChatAppEx (WMPF) process,
// detects its version, loads the matching per-version Frida hook offsets
// (embedded from e0e1-wx tools/config/win/addresses.<ver>.json), renders the
// embedded Frida agent (hook.js) with that config, and injects it through capx's
// existing Frida hook engine. The agent:
//
//   - hooks CDPFilterHookOffset (SendToClientFilter) to drop the value that
//     blocks DevTools CDP messages (the core "force-open"), and
//   - hooks LoadStartHookOffset (AppletIndexContainer::OnLoadStart) to force the
//     debug flag and rewrite the launch scene into a debug-allowed one.
//
// Only used against authorized targets.
package wxhook

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/captureengine/internal/hook"
	"lansu/captureengine/internal/wxcdp"
)

type hookEngine interface {
	Available() bool
	Backend() string
	Attach(pid uint32, agent string) (*hook.Session, error)
	Detach(sessionID string) error
	CallRPC(sessionID, method string, args []any) (json.RawMessage, error)
	Sessions() []*hook.Session
}

//go:embed hook.js
var agentJS string

//go:embed addresses/win/*.json
var winAddrFS embed.FS

// agentShim normalizes the Frida agent's send()/console.* so capx's hook
// driver.py (which does dict(payload)) never chokes on the agent's string
// messages: every message is wrapped into a {event:"wxhook", msg:...} object.
const agentShim = `(function(){try{var __s=send;send=function(m,d){try{if(m&&typeof m==='object'){__s(m,d);}else{__s({event:'wxhook',msg:String(m)});}}catch(e){}};var log=function(){try{__s({event:'wxhook',msg:Array.prototype.slice.call(arguments).join(' ')});}catch(e){}};console.log=log;console.error=log;console.warn=log;}catch(e){}})();`

// Process describes a discovered WeChatAppEx process.
type Process struct {
	PID       uint32 `json:"pid"`
	PPID      uint32 `json:"ppid"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Version   int    `json:"version"`   // detected WMPF version (0 if unknown)
	Main      bool   `json:"main"`      // the main WMPF host (injection target)
	Supported bool   `json:"supported"` // offset table has this version
	Role      string `json:"role,omitempty"`
}

// winConfig is the per-version Frida hook offset config (Windows).
type winConfig struct {
	Version                  int    `json:"Version"`
	LoadStartHookOffset      string `json:"LoadStartHookOffset"`
	CDPFilterHookOffset      string `json:"CDPFilterHookOffset"`
	SendToClientFilterOffset string `json:"SendToClientFilterOffset,omitempty"`
	StringCopyFromViewOffset string `json:"StringCopyFromViewOffset,omitempty"`
	SceneOffsets             []int  `json:"SceneOffsets"`
	AppReadyHookOffset    string `json:"AppReadyHookOffset,omitempty"`
	DevToolsStartOffset   string `json:"DevToolsStartOffset,omitempty"`
	RuntimeServerOffset   int    `json:"RuntimeServerOffset,omitempty"`
	ContainerTabOffset    int    `json:"ContainerTabOffset,omitempty"`
	TabWebContentsOffset  int    `json:"TabWebContentsOffset,omitempty"`
	DebugTypeOffset       int    `json:"DebugTypeOffset,omitempty"`
	DebugRoomOffset       int    `json:"DebugRoomOffset,omitempty"`
	RuntimeAppIDOffset    int    `json:"RuntimeAppIDOffset,omitempty"`
	RuntimeDebugURLOffset int    `json:"RuntimeDebugURLOffset,omitempty"`
}

// Manager force-enables WeChat mini-program DevTools via capx's Frida hook engine.
type Manager struct {
	hooks hookEngine
	cdp   *wxcdp.Bridge
	net   *wxcdp.NetworkTap

	mu       sync.Mutex
	sessions map[uint32]string // pid -> DevTools hook session id

	captureAttachMu    sync.Mutex
	captureSessions    map[uint32]string // pid -> redirect hook session id
	captureRetry       map[uint32]time.Time
	captureFailures    map[uint32]int
	capturePort        int
	captureOptions     CaptureOptions
	captureErrors      map[uint32]string
	captureDiagnostics map[uint32]string
	captureCounts      map[string]uint64
	captureRetiring    map[string]uint32
	captureAgent       string
	captureWatch       bool
	captureCancel      context.CancelFunc
	gatePids           map[uint32]string // pid -> gate bypass session id
	closed             bool

	listProcesses func() ([]Process, error)
}

// New returns a wxhook Manager backed by capx's Frida hook manager.
func New(h *hook.Manager) *Manager {
	cdp := wxcdp.New(nil)
	return &Manager{
		hooks:           h,
		cdp:             cdp,
		net:             wxcdp.NewNetworkTap(cdp, 0),
		sessions:        map[uint32]string{},
		captureSessions: map[uint32]string{},
		captureRetry:    map[uint32]time.Time{},
		captureFailures: map[uint32]int{},
		listProcesses:   listWeChatAppEx,
	}
}

// CDP exposes the DevTools bridge so packages that drive the mini-program
// renderer directly (wxapp) can start it and issue CDP calls.
func (m *Manager) CDP() *wxcdp.Bridge { return m.cdp }

// CDPStart starts the DevTools CDP bridge (debug server + CDP proxy).
func (m *Manager) CDPStart() (map[string]any, error) { return m.cdp.Start() }

// CDPStop stops the DevTools CDP bridge.
func (m *Manager) CDPStop() error { return m.cdp.Stop() }

// CDPStatus reports the CDP bridge state including the DevTools URL.
func (m *Manager) CDPStatus() map[string]any { return m.cdp.Status() }

// CDPEval runs a JS expression in the connected mini-program (Runtime.evaluate)
// and returns the raw CDP response JSON. Powers cloud-function calls, route
// inspection, and mini-program jumps.
func (m *Manager) CDPEval(expr string) (string, error) { return m.cdp.Eval(expr, 0) }

// CDPCall forwards a generic Chrome DevTools Protocol command to the connected
// mini-program runtime.
func (m *Manager) CDPCall(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	return m.cdp.Call(method, params, timeout)
}

// NetStart subscribes the network tap to the CDP stream and enables the
// Network domain on the connected mini-program.
func (m *Manager) NetStart() (map[string]any, error) { return m.net.Start() }

// SetNetSink connects the CDP network tap to Capx's central HTTP history store.
func (m *Manager) SetNetSink(fn func(wxcdp.NetTx)) {
	if m != nil && m.net != nil {
		m.net.SetOnTx(fn)
	}
}

// NetStop unsubscribes the network tap.
func (m *Manager) NetStop() error { return m.net.Stop() }

// NetStatus summarises the tap: event count, cap, unique URLs, top URLs.
func (m *Manager) NetStatus() map[string]any { return m.net.Status() }

// NetEvents returns recorded network events. kind filters by event kind
// (request/response/finished/failed/body); limit keeps the newest N; bodies
// controls whether payloads are included.
func (m *Manager) NetEvents(kind string, limit int, bodies bool) []wxcdp.NetEvent {
	return m.net.Events(kind, limit, bodies)
}

// NetClear drops recorded events and returns how many were discarded.
func (m *Manager) NetClear() int { return m.net.Clear() }

// Available reports whether the underlying Frida hook engine is usable.
func (m *Manager) Available() bool {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	return !closed && m.hooks != nil && m.hooks.Available()
}

// Backend returns the underlying hook backend ("frida"/"stub"/"disabled").
func (m *Manager) Backend() string {
	if m.hooks == nil {
		return "disabled"
	}
	return m.hooks.Backend()
}

// SupportedVersions returns the embedded offset-table versions, ascending.
func SupportedVersions() []int {
	entries, err := winAddrFS.ReadDir("addresses/win")
	if err != nil {
		return nil
	}
	out := make([]int, 0, len(entries))
	for _, e := range entries {
		name := e.Name() // addresses.<ver>.json
		s := strings.TrimSuffix(strings.TrimPrefix(name, "addresses."), ".json")
		if v, err := strconv.Atoi(s); err == nil {
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func versionSupported(v int) bool {
	for _, s := range SupportedVersions() {
		if s == v {
			return true
		}
	}
	return false
}

// loadConfig returns the offset config for a version, or error if unsupported.
func loadConfig(version int) (*winConfig, error) {
	data, err := winAddrFS.ReadFile(fmt.Sprintf("addresses/win/addresses.%d.json", version))
	if err != nil {
		return nil, fmt.Errorf("version %d not in offset table", version)
	}
	var cfg winConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("bad offset config for %d: %w", version, err)
	}
	if cfg.Version == 0 {
		cfg.Version = version
	}
	if cfg.LoadStartHookOffset == "" || cfg.CDPFilterHookOffset == "" {
		return nil, fmt.Errorf("offset config %d missing hook offsets", version)
	}
	return &cfg, nil
}

// renderAgent injects the config JSON into the agent and prepends the shim.
func renderAgent(cfg *winConfig) (string, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	if !strings.Contains(agentJS, "@@CONFIG@@") {
		return "", errors.New("embedded agent missing @@CONFIG@@ placeholder")
	}
	script := strings.Replace(agentJS, "@@CONFIG@@", string(raw), 1)
	return agentShim + "\n" + script, nil
}

// Status returns a snapshot of the wxhook state.
func (m *Manager) Status() map[string]any {
	m.mu.Lock()
	pids := make([]uint32, 0, len(m.sessions))
	for pid := range m.sessions {
		pids = append(pids, pid)
	}
	m.mu.Unlock()
	return map[string]any{
		"backend":       m.Backend(),
		"available":     m.Available(),
		"injected_pids": pids,
		"versions":      SupportedVersions(),
		"capture":       m.CaptureStatus(),
	}
}

// Procs lists WeChatAppEx processes with the main WMPF host flagged.
func (m *Manager) Procs() ([]Process, error) {
	if m.listProcesses == nil {
		return listWeChatAppEx()
	}
	return m.listProcesses()
}

// Enable locates the target (auto-selects the main WMPF host when pid==0),
// loads the version offsets, renders the agent, and injects it via Frida.
func (m *Manager) Enable(pid uint32) (map[string]any, error) {
	if !m.Available() {
		return nil, hook.ErrNoFrida
	}
	procs, err := m.Procs()
	if err != nil {
		return nil, err
	}
	if len(procs) == 0 {
		return nil, errors.New("WeChatAppEx.exe not found (open a mini-program first)")
	}
	var target *Process
	if pid != 0 {
		for i := range procs {
			if procs[i].PID == pid {
				target = &procs[i]
				break
			}
		}
		if target == nil {
			return nil, fmt.Errorf("pid %d is not a WeChatAppEx process", pid)
		}
	} else {
		for i := range procs {
			if procs[i].Main {
				target = &procs[i]
				break
			}
		}
		if target == nil {
			target = &procs[0]
		}
	}
	if target.Version == 0 {
		return nil, errors.New("cannot detect WMPF version from process path")
	}
	cfg, err := loadConfig(target.Version)
	if err != nil {
		return nil, fmt.Errorf("%w (supported: %v)", err, SupportedVersions())
	}
	script, err := renderAgent(cfg)
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("wxhook-%d", target.Version)
	hook.RegisterAgent(name, []byte(script))
	sess, err := m.hooks.Attach(target.PID, name)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.sessions[target.PID] = sess.ID
	m.mu.Unlock()
	return map[string]any{
		"ok":      true,
		"pid":     target.PID,
		"version": target.Version,
		"session": sess.ID,
		"hint":    "已注入；打开/重开小程序，按 F12 或右键打开开发者工具",
	}, nil
}

// Disable detaches all active wxhook sessions.
func (m *Manager) Disable() error {
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for _, id := range m.sessions {
		ids = append(ids, id)
	}
	m.sessions = map[uint32]string{}
	m.mu.Unlock()
	var firstErr error
	for _, id := range ids {
		if err := m.hooks.Detach(id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close only detaches this wx manager's sessions and stops its own watcher/CDP.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	err := m.CaptureStop()
	if e := m.Disable(); err == nil {
		err = e
	}
	if _, e := m.GateDisable(); err == nil {
		err = e
	}
	if m.cdp != nil {
		if e := m.CDPStop(); err == nil {
			err = e
		}
	}
	return err
}

// lastNumber returns the last run of digits in s as an int (0 if none); used to
// parse the WMPF version from the process image path (matches e0e1-wx).
func lastNumber(s string) int {
	best := -1
	i := 0
	for i < len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if n, err := strconv.Atoi(s[i:j]); err == nil {
				best = n
			}
			i = j
		} else {
			i++
		}
	}
	if best < 0 {
		return 0
	}
	return best
}
