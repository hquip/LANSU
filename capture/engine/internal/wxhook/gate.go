package wxhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"lansu/captureengine/internal/hook"
	"lansu/captureengine/internal/wxhost"
)

// gateAgentName is the Frida agent namespace used for the encrypt-gate bypass.
const gateAgentName = "wxencrypt"

// gateSession remembers which pid carries the gate patch so it can be reported
// and reverted.
type gateSession struct {
	pid     uint32
	session string
}

// GateStatus reports the offline gate scan for every discovered runtime plus the
// pids currently carrying a live patch.
func (m *Manager) GateStatus() map[string]any {
	reports := []wxhost.GateReport{}
	for _, rt := range wxhost.Discover() {
		rep, err := wxhost.ScanEncryptGate(rt.RuntimeDir + `\flue.dll`)
		if err != nil {
			rep = wxhost.GateReport{Binary: rt.RuntimeDir + `\flue.dll`, Note: err.Error()}
		}
		reports = append(reports, rep)
	}
	m.mu.Lock()
	pids := make([]uint32, 0, len(m.gatePids))
	for pid := range m.gatePids {
		pids = append(pids, pid)
	}
	m.mu.Unlock()
	return map[string]any{
		"available": m.Available(),
		"runtimes":  reports,
		"patched":   pids,
		"note":      "门禁只在启动未加密小程序时触发；patch 后改写的是 LaunchApplet 的接受分支。",
	}
}

// GateEnable injects the encrypt-gate bypass into a WMPF process. pid==0 picks
// the main WMPF host. The agent scans flue.dll for the gate rather than using a
// versioned offset, so it works across runtime builds.
func (m *Manager) GateEnable(pid uint32) (map[string]any, error) {
	if !m.Available() {
		return nil, hook.ErrNoFrida
	}
	procs, err := m.Procs()
	if err != nil {
		return nil, err
	}
	if len(procs) == 0 {
		return nil, errors.New("没有 WeChatAppEx 进程(先启动宿主或打开小程序)")
	}
	target, err := pickProcess(procs, pid)
	if err != nil {
		return nil, err
	}

	script := wxhost.EncryptAgent()
	if script == "" {
		return nil, errors.New("加密门禁 agent 未嵌入")
	}
	hook.RegisterAgent(gateAgentName, []byte(agentShim+"\n"+script))
	sess, err := m.hooks.Attach(target.PID, gateAgentName)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.gatePids == nil {
		m.gatePids = map[uint32]string{}
	}
	m.gatePids[target.PID] = sess.ID
	m.mu.Unlock()
	return map[string]any{
		"ok":      true,
		"pid":     target.PID,
		"session": sess.ID,
		"hint":    "门禁已改写；重新触发 LaunchApplet 即可接受未加密包。agent 的 rpc.exports.apply()/revert() 可重复切换。",
	}, nil
}

// GateDisable reverts every live patch and detaches the gate sessions.
//
// Reverting has to run inside the target before detaching: a Frida detach leaves
// already-written bytes in place, so detaching alone would leave the process
// running with a patched branch and no way to undo it.
func (m *Manager) GateDisable() (map[string]any, error) {
	m.mu.Lock()
	ids := make([]string, 0, len(m.gatePids))
	pids := make([]uint32, 0, len(m.gatePids))
	for pid, id := range m.gatePids {
		pids = append(pids, pid)
		ids = append(ids, id)
	}
	m.gatePids = map[uint32]string{}
	m.mu.Unlock()
	var firstErr error
	reverted := 0
	for _, id := range ids {
		if raw, err := m.hooks.CallRPC(id, "revert", nil); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			var n int
			if json.Unmarshal(raw, &n) == nil {
				reverted += n
			}
		}
		if err := m.hooks.Detach(id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	out := map[string]any{"detached": len(ids), "pids": pids, "reverted": reverted}
	if firstErr != nil {
		out["error"] = firstErr.Error()
	}
	return out, nil
}

// pickProcess resolves pid==0 to the main WMPF host. An explicit pid is accepted
// even when the process is missing from the enumeration: the self-hosted host
// capx launches lives outside the official plugin directory, so the enumerator
// that keys on that path can skip it. The image name is checked instead.
func pickProcess(procs []Process, pid uint32) (Process, error) {
	if pid != 0 {
		for _, p := range procs {
			if p.PID == pid {
				return p, nil
			}
		}
		if path := imagePath(pid); strings.EqualFold(filepath.Base(path), "WeChatAppEx.exe") {
			return Process{PID: pid, Name: filepath.Base(path), Path: path, Main: true}, nil
		}
		return Process{}, fmt.Errorf("pid %d 不是 WeChatAppEx 进程", pid)
	}
	for _, p := range procs {
		if p.Main {
			return p, nil
		}
	}
	return procs[0], nil
}
