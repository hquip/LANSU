package wxhook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"lansu/captureengine/internal/hook"
	"lansu/captureengine/internal/wxhost"
)

// ilinkAgentName is the Frida agent namespace used for the iLink bring-up.
const ilinkAgentName = "wxilink"

// ILinkEnable brings the iLink service up inside a self-hosted WMPF host and
// emits an applet launch through it.
//
// The launch path does not end in a mojo handshake: flue.dll's LaunchApplet
// handler assembles a request and hands it to a process-wide
// ILinkServiceInstance, which is created lazily. Until it exists every launch
// fast-fails with STATUS_INVALID_FAST_FAIL_CODE, and because that is a failed
// CHECK() it bypasses the exception dispatcher - the process simply dies with no
// stack and no log line.
//
// Everything therefore runs inside the target, staged across message-pump ticks:
// create the instance, force the login-state bytes, then emit. The addresses come
// from ScanILink, which derives them from a string xref and the encrypt-gate
// pattern instead of a per-version table.
func (m *Manager) ILinkEnable(pid uint32, appID, runtimeDir string) (map[string]any, error) {
	if !m.Available() {
		return nil, hook.ErrNoFrida
	}
	if appID == "" {
		return nil, errors.New("app_id 必填")
	}
	if runtimeDir == "" {
		runtimes := wxhost.Discover()
		if len(runtimes) == 0 {
			return nil, errors.New("未找到 WMPF 运行时")
		}
		for _, rt := range runtimes {
			if rt.Portable {
				runtimeDir = rt.RuntimeDir
				break
			}
		}
		if runtimeDir == "" {
			runtimeDir = runtimes[0].RuntimeDir
		}
	}
	offsets, err := wxhost.ScanILink(filepath.Join(runtimeDir, "flue.dll"))
	if err != nil {
		return nil, err
	}
	if !offsets.Found {
		return nil, fmt.Errorf("iLink 入口未解析: %s", offsets.Note)
	}
	shim := wxhost.FindHostShim(runtimeDir)
	if shim == "" {
		return nil, errors.New("未找到 wmpf_host_export_x64.dll")
	}
	if _, err := os.Stat(shim); err != nil {
		return nil, err
	}
	agent := wxhost.ILinkAgent(offsets, shim, appID)
	if agent == "" {
		return nil, errors.New("iLink agent 未生成")
	}
	if pid == 0 {
		procs, perr := m.Procs()
		if perr != nil {
			return nil, perr
		}
		target, perr := pickProcess(procs, 0)
		if perr != nil {
			return nil, perr
		}
		pid = target.PID
	} else {
		// An explicit pid is taken as-is: the self-hosted host lives outside the
		// official plugin directory, so the enumerator can skip it entirely.
		if path := imagePath(pid); !strings.EqualFold(filepath.Base(path), "WeChatAppEx.exe") {
			return nil, fmt.Errorf("pid %d 不是 WeChatAppEx 进程", pid)
		}
	}
	hook.RegisterAgent(ilinkAgentName, []byte(agentShim+"\n"+agent))
	sess, err := m.hooks.Attach(pid, ilinkAgentName)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":      true,
		"pid":     pid,
		"session": sess.ID,
		"app_id":  appID,
		"gate":    offsets.GateRVA,
		"ensure":  offsets.EnsureRVA,
		"emit":    offsets.EmitRVA,
		"shim":    shim,
		"hint":    "三段按消息泵 tick 依次执行：建实例 → 开门禁 → emit；轮询 /api/wxhook/ilink/status 取阶段。",
	}, nil
}

// ILinkStatus reports the bring-up phases for every live iLink session.
func (m *Manager) ILinkStatus() map[string]any {
	// Sessions come from the engine rather than from a local registry, so a
	// detached or crashed target shows up as absent instead of as a stale
	// success.
	out := make([]map[string]any, 0, 2)
	for _, sess := range m.hooks.Sessions() {
		if sess.Agent != ilinkAgentName {
			continue
		}
		row := map[string]any{
			"session": sess.ID,
			"pid":     sess.PID,
			"state":   sess.State,
			"ready":   sess.Ready,
		}
		if !sess.Ready {
			out = append(out, row)
			continue
		}
		if raw, err := m.hooks.CallRPC(sess.ID, "status", nil); err == nil {
			row["phase"] = string(raw)
		} else {
			row["error"] = err.Error()
		}
		out = append(out, row)
	}
	return map[string]any{"available": m.Available(), "sessions": out}
}
