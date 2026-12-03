package embed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/captureengine/internal/mcp"
	"lansu/captureengine/internal/mobile"
	"lansu/captureengine/internal/mobilevpn"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/wxhook"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
)

type VPNOptions = mobilevpn.Options
type linkedDevices struct {
	sync.Mutex
	entries map[string]*linkedDevice
}
type linkedDevice struct {
	hooks       []string
	ios         *mobile.IOSController
	iosEndpoint string
	vpnRequest  string
	ingress     *proxy.LinkedIngress
	wx          *wxhook.Manager
	pids        []uint32
	vpn         *mobilevpn.Gateway
}

var linkedID = regexp.MustCompile("^[a-f0-9]{32}$")

func (e *Embedded) StartLinkedWechat(binding string, pids []uint32) (any, error) {
	if !e.components.Server.ActiveAllowed() {
		return nil, errors.New("请先在抓包工作台开启主动操作")
	}
	if !linkedID.MatchString(binding) || len(pids) == 0 || len(pids) > 16 {
		return nil, errors.New("需要任务通道与明确的 1..16 个微信 PID")
	}
	if e.components.Proxy == nil || !e.components.Hook.Available() {
		return nil, errors.New("微信采集需要可用的 Frida 与代理后端")
	}
	e.linked.Lock()
	defer e.linked.Unlock()
	for owner, entry := range e.linked.entries {
		if owner == binding && entry.wx != nil {
			return entry.wx.CaptureStatus(), nil
		}
		for _, oldPID := range entry.pids {
			for _, pid := range pids {
				if pid == 0 || pid == oldPID {
					return nil, fmt.Errorf("PID %d 已被其他通道接管", pid)
				}
			}
		}
	}
	for _, pid := range pids {
		if pid == 0 {
			return nil, errors.New("PID 不能为零")
		}
	}
	ingress, err := e.components.Proxy.OpenLinkedTransparent(binding)
	if err != nil {
		return nil, err
	}
	_, raw, _ := net.SplitHostPort(ingress.Address)
	port, _ := strconv.Atoi(raw)
	manager := wxhook.New(e.components.Hook)
	status, err := manager.CaptureStartWithOptions(wxhook.CaptureOptions{Port: port}, pids, false)
	if err != nil {
		manager.Close()
		ingress.Close()
		return nil, err
	}
	if e.linked.entries == nil {
		e.linked.entries = map[string]*linkedDevice{}
	}
	entry := e.linked.entries[binding]
	if entry == nil {
		entry = &linkedDevice{}
	}
	entry.ingress = ingress
	entry.wx = manager
	entry.pids = append([]uint32(nil), pids...)
	e.linked.entries[binding] = entry
	return status, nil
}
func (e *Embedded) StartLinkedVPN(binding string, options VPNOptions) (any, error) {
	if !e.components.Server.ActiveAllowed() {
		return nil, errors.New("请先在抓包工作台开启主动操作")
	}
	if !linkedID.MatchString(binding) || e.components.Proxy == nil {
		return nil, errors.New("invalid linked VPN channel")
	}
	e.linked.Lock()
	defer e.linked.Unlock()
	options.InterceptHTTP = true
	request, _ := json.Marshal(options)
	if existing := e.linked.entries[binding]; existing != nil {
		if existing.vpn != nil && existing.vpnRequest == string(request) {
			return existing.vpn.Status(), nil
		}
		return nil, errors.New("该通道已拥有设备采集，停止后再配置")
	}
	gateway := mobilevpn.New(filepath.Join(e.stateDir, "task-vpn", binding), func(ctx context.Context, conn net.Conn, destination string) {
		e.components.Proxy.ServeLinkedConn(ctx, conn, destination, binding)
	})
	gateway.SetOutboundGuard(func(network, address string) error {
		if e.components.Proxy.UpstreamConfig().Enabled {
			return fmt.Errorf("generic VPN %s forwarding is blocked by the selected HTTP secondary route", network)
		}
		return nil
	})
	status, err := gateway.Start(options)
	if err != nil {
		gateway.Stop()
		return nil, err
	}
	if e.linked.entries == nil {
		e.linked.entries = map[string]*linkedDevice{}
	}
	e.linked.entries[binding] = &linkedDevice{vpn: gateway, ios: mobile.NewIOS(), vpnRequest: string(request)}
	return status, nil
}
func (e *Embedded) LinkedVPNConfig(binding string) (string, error) {
	e.linked.Lock()
	defer e.linked.Unlock()
	entry := e.linked.entries[binding]
	if entry == nil || entry.vpn == nil {
		return "", errors.New("task VPN is not running")
	}
	return entry.vpn.AndroidConfig()
}
func (e *Embedded) StopLinkedDevice(binding string) error {
	e.linked.Lock()
	defer e.linked.Unlock()
	entry := e.linked.entries[binding]
	if entry == nil {
		return nil
	}
	for _, sid := range entry.hooks {
		if err := e.components.Hook.Detach(sid); err != nil {
			return err
		}
	}
	if entry.wx != nil {
		if err := entry.wx.Close(); err != nil {
			return err
		}
	}
	if entry.ios != nil {
		entry.ios.Disconnect()
	}
	if entry.vpn != nil {
		if err := entry.vpn.Stop(); err != nil {
			return err
		}
	}
	if entry.ingress != nil {
		entry.ingress.Close()
	}
	delete(e.linked.entries, binding)
	return nil
}
func (e *Embedded) LinkedDeviceStatus(binding string) any {
	e.linked.Lock()
	defer e.linked.Unlock()
	entry := e.linked.entries[binding]
	if entry == nil {
		return map[string]any{"running": false}
	}
	if entry.wx != nil {
		return entry.wx.CaptureStatus()
	}
	if entry.vpn != nil {
		return entry.vpn.Status()
	}
	return map[string]any{"running": false}
}
func (e *Embedded) closeLinkedDevices() {
	e.linked.Lock()
	ids := []string{}
	for id := range e.linked.entries {
		ids = append(ids, id)
	}
	e.linked.Unlock()
	for _, id := range ids {
		_ = e.StopLinkedDevice(id)
	}
}
func (e *Embedded) RecoverDevices() error     { return e.components.Mobile.RecoverCaptures() }
func (e *Embedded) DeviceRecoveryStatus() any { return e.components.Mobile.RecoveryStatus() }

func (e *Embedded) AttachLinkedTLS(binding string, pid uint32) (string, error) {
	if !e.components.Server.ActiveAllowed() {
		return "", errors.New("请先开启主动操作")
	}
	if !linkedID.MatchString(binding) || pid == 0 {
		return "", errors.New("require binding and PID")
	}
	e.linked.Lock()
	defer e.linked.Unlock()
	for owner, other := range e.linked.entries {
		if owner != binding {
			for _, owned := range other.pids {
				if owned == pid {
					return "", errors.New("该进程已由另一个任务持有")
				}
			}
		}
	}
	session, err := e.components.Hook.Attach(pid, "tls")
	if err != nil {
		return "", err
	}
	if e.linked.entries == nil {
		e.linked.entries = map[string]*linkedDevice{}
	}
	entry := e.linked.entries[binding]
	if entry == nil {
		entry = &linkedDevice{}
		e.linked.entries[binding] = entry
	}
	entry.hooks = append(entry.hooks, session.ID)
	found := false
	for _, owned := range entry.pids {
		if owned == pid {
			found = true
		}
	}
	if !found {
		entry.pids = append(entry.pids, pid)
	}
	return session.ID, nil
}
func (e *Embedded) CallLinkedAction(ctx context.Context, binding, platform, serial, name string, args json.RawMessage) (any, error) {
	var input map[string]any
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, err
	}
	if input == nil {
		input = map[string]any{}
	}
	if platform == "android" || platform == "ios" {
		allowed := map[string]bool{"capx_mobile_snapshot": true, "capx_mobile_screenshot": true, "capx_mobile_tap": true, "capx_mobile_input": true, "capx_mobile_swipe": true, "capx_mobile_key": true, "capx_mobile_back": true, "capx_mobile_home": true, "capx_mobile_launch": true, "capx_mobile_status": true}
		if !allowed[name] {
			return nil, errors.New("this is not a task-scoped mobile operation")
		}
		input["platform"] = platform
		if platform == "ios" {
			return e.callLinkedIOS(binding, name, input)
		}
		if serial == "" {
			return nil, errors.New("require explicit Android serial")
		}
		port, owned := e.components.Proxy.LinkedPort(binding)
		if name != "capx_mobile_status" && (!owned || !e.components.Mobile.OwnsCapture(serial, port)) {
			return nil, errors.New("Android 尚未接入当前任务通道，请先启动设备采集")
		}
		input["serial"] = serial
	} else if platform == "wechat" {
		if name != "capx_wxhook_net_events" {
			actions := map[string]string{
				"capx_wxdesk_screenshot": "screenshot", "capx_wxdesk_snapshot": "snapshot",
				"capx_wxdesk_tap": "tap", "capx_wxdesk_input": "input", "capx_wxdesk_click": "click",
			}
			action, ok := actions[name]
			if !ok {
				return nil, errors.New("require an owned WeChat QA operation")
			}
			window, _ := input["window_id"].(string)
			params := input
			if body, ok := input["body"].(map[string]any); ok {
				params = body
				if id, ok := body["window_id"].(string); ok && id != "" {
					if window != "" && window != id {
						return nil, errors.New("conflicting WeChat window IDs")
					}
					window = id
				}
			}
			e.linked.Lock()
			entry := e.linked.entries[binding]
			pids := []uint32{}
			if entry != nil {
				pids = append(pids, entry.pids...)
			}
			e.linked.Unlock()
			raw, err := json.Marshal(params)
			if err != nil {
				return nil, err
			}
			result, err := e.components.Server.LinkedWXQAStep(ctx, window, pids, action, raw)
			if err != nil {
				return nil, err
			}
			return mcp.LocalResult(result), nil
		}
	} else {
		return nil, errors.New("device operations require android/ios/wechat binding")
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	return e.CallTool(ctx, name, raw)
}
func (e *Embedded) RuntimeInfo(probe bool) map[string]any {
	result := map[string]any{"active_allowed": e.components.Server.ActiveAllowed(), "sniffer_backend": e.components.Sniffer.Backend(), "inline_backend": e.components.Inline.Backend(), "inline_available": e.components.Inline.Available(), "inline_error": e.components.Inline.LastError(), "hook_backend": e.components.Hook.Backend(), "hook_available": e.components.Hook.Available(), "device_recovery": e.components.Mobile.RecoveryStatus()}
	if probe {
		devices, err := e.components.Sniffer.Interfaces()
		if err != nil {
			result["pcap_error"] = err.Error()
		} else {
			result["interfaces"] = devices
		}
	}
	return result
}
