//go:build windows

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"lansu/captureengine/internal/wxshim"
)

type brokerCmd struct {
	ID          int    `json:"id"`
	Cmd         string `json:"cmd"`
	AppID       string `json:"app_id,omitempty"`
	EntryPath   string `json:"entry_path,omitempty"`
	ConfigB64   string `json:"config_b64,omitempty"`
	Uin         string `json:"uin,omitempty"`
	Username    string `json:"username,omitempty"`
	LoginBuffer string `json:"login_buffer,omitempty"`
	Name        string `json:"name,omitempty"`
	TaskID      uint32 `json:"task_id,omitempty"`
	Payload     string `json:"payload,omitempty"`
}

// brokerServe runs a persistent, zero-patch WMPF broker host controlled via
// newline-delimited JSON on stdin/stdout. All WeChatAppEx.exe children belong
// to a KILL_ON_JOB_CLOSE job object so process exit leaves zero orphans.
func brokerServe(shimPath string, dll, serviceVTable, service uintptr, configJSON, productDir, rootDir string, productID int, loginUin, loginUser string) error {
	if serviceVTable == 0 {
		return errors.New("browsing service 没有 vtable 指针")
	}
	var outMu sync.Mutex
	emitLine := func(v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			return
		}
		outMu.Lock()
		_, _ = os.Stdout.Write(append(raw, '\n'))
		outMu.Unlock()
	}

	core, ipczNode, err := wxshim.WaitBrokerReady(dll, service, 3*time.Second)
	if err != nil {
		emitLine(map[string]any{"type": "error", "stage": "broker-mojo-timeout", "error": err.Error()})
		return err
	}
	if strings.TrimSpace(productDir) == "" {
		productDir = deriveProductDir(shimPath)
	}
	if productDir == "" {
		err = fmt.Errorf("无法从 %s 推导产品目录", shimPath)
		emitLine(map[string]any{"type": "error", "stage": "product-dir", "error": err.Error()})
		return err
	}
	if strings.TrimSpace(rootDir) == "" {
		rootDir = filepath.Join(os.TempDir(), fmt.Sprintf("capx-wmpf-broker-%d", os.Getpid()))
	}
	filesDir := filepath.Join(rootDir, "files")
	_ = os.MkdirAll(filesDir, 0o755)
	if strings.TrimSpace(configJSON) == "" {
		pidVal := productID
		if pidVal <= 0 {
			if strings.TrimSpace(loginUin) != "" {
				pidVal = wxshim.WeChatPCProductID
			} else {
				pidVal = wxshim.ProductReferenceHost
			}
		}
		built, berr := wxshim.BuildHostInitConfig(wxshim.HostInitConfig{
			ProductID:             pidVal,
			WmpfRootDir:           rootDir,
			WeChatFilesPath:       filesDir,
			DisableHeartbeatCheck: true,
			EnableAppletV3:        true,
		})
		if berr != nil {
			return berr
		}
		configJSON = built
	}

	slot5, ok := readPtr(serviceVTable + uintptr(wxshim.ServiceInitBrowsingSlot)*ptrSize)
	if !ok || slot5 == 0 {
		return errors.New("读取 browsing service vtable slot 5 失败")
	}
	slot9, _ := readPtr(serviceVTable + uintptr(wxshim.ServiceCallCommonCommandSlot)*ptrSize)

	var stateMu sync.Mutex
	var browserPID uint32
	var ilinkPID uint32
	var loginSent bool

	// Build 16-slot C++ s_handler object for InitilizeBrowsingCore arg4.
	sHandlerStub := syscall.NewCallback(func(this, a1, a2, a3, a4 uintptr) uintptr { return 0 })
	sHandlerOnEvent := syscall.NewCallback(func(this, evPtr, taskID, dataPtr, dataLen uintptr) uintptr {
		evName := readCString(evPtr, 128)
		n := int(uint32(dataLen))
		readN := n
		if readN <= 0 || readN > 1024 {
			readN = 1024
		}
		data := readCString(dataPtr, readN)

		if evName == "cservice_event_report_process" {
			var procEv struct {
				PID         uint32 `json:"pid"`
				ProcessName string `json:"process_name"`
			}
			if json.Unmarshal([]byte(data), &procEv) == nil && procEv.PID != 0 {
				stateMu.Lock()
				switch procEv.ProcessName {
				case "Browser":
					browserPID = procEv.PID
				case "flue.mojom.ILinkServiceHost":
					ilinkPID = procEv.PID
				}
				stateMu.Unlock()
			}
		}
		// Keep high-signal host reports (lifecycle/preload/JS load) and all non-report events.
		if evName == "cservice_event_host_report" {
			if !strings.Contains(data, `"key":37351`) &&
				!strings.Contains(data, `"key":15815`) &&
				!strings.Contains(data, `"key":35142`) {
				return 0
			}
		}
		emitLine(map[string]any{
			"type":    "service_event",
			"event":   evName,
			"task_id": uint32(taskID),
			"length":  n,
			"data":    data,
		})
		return 0
	})
	var sHandlerVtbl [16]uintptr
	for i := range sHandlerVtbl {
		sHandlerVtbl[i] = sHandlerStub
	}
	sHandlerVtbl[wxshim.ServiceHandlerEventSlot] = sHandlerOnEvent
	var sHandlerObj [4]uintptr
	sHandlerObj[0] = uintptr(unsafe.Pointer(&sHandlerVtbl[0]))

	cfgPtr := cString(configJSON, "{}")
	dirPtr := cString(productDir, "")
	syscall.SyscallN(slot5, service, cfgPtr, dirPtr, uintptr(unsafe.Pointer(&sHandlerObj[0])))

	mgr := dll + wxshim.AppletManagerSingletonOffset
	auth := dll + wxshim.AuthManagerSingletonOffset
	deadline := time.Now().Add(5 * time.Second)
	var runner, host, proxy, hostRemote, authRunner uintptr
	for time.Now().Before(deadline) {
		runner, _ = readPtr(mgr + wxshim.AppletManagerRunnerField)
		host, _ = readPtr(mgr + wxshim.AppletManagerHostField)
		proxy, _ = readPtr(service + wxshim.ServiceRuntimeProxyField)
		if proxy != 0 {
			hostRemote, _ = readPtr(proxy + wxshim.ProxyRunnerField)
		}
		authRunner, _ = readPtr(auth + wxshim.AuthManagerRunnerField)
		if runner != 0 && host != 0 && hostRemote != 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if runner == 0 || host == 0 {
		err = fmt.Errorf("TaskBody 未在期限内填满 manager (runner=%s host=%s)", hex(runner), hex(host))
		emitLine(map[string]any{"type": "error", "stage": "broker-init-incomplete", "error": err.Error()})
		return err
	}

	mgrVT, ok := readPtr(mgr)
	if !ok || mgrVT == 0 {
		return errors.New("manager 没有 vtable 指针")
	}
	authVT, _ := readPtr(auth)

	jsCB := syscall.NewCallback(func(a0, a1, a2, a3 uintptr) uintptr {
		n := int(uint32(a3))
		if n <= 0 || n > 1024 {
			n = 1024
		}
		emitLine(map[string]any{
			"type": "jsapi_event",
			"kind": "jsapi",
			"app":  readCString(a0, 64),
			"api":  readCString(a1, 64),
			"data": readCString(a2, n),
		})
		return 0
	})
	evtCB := syscall.NewCallback(func(a0, a1, a2, a3 uintptr) uintptr {
		n := int(uint32(a3))
		if n <= 0 || n > 1024 {
			n = 1024
		}
		emitLine(map[string]any{
			"type": "jsapi_event",
			"kind": "event",
			"app":  readCString(a0, 64),
			"api":  readCString(a1, 64),
			"data": readCString(a2, n),
		})
		return 0
	})
	if setJS, ok := readPtr(mgrVT + 5*ptrSize); ok && setJS != 0 {
		syscall.SyscallN(setJS, mgr, jsCB)
	}
	if setEvt, ok := readPtr(mgrVT + 6*ptrSize); ok && setEvt != 0 {
		syscall.SyscallN(setEvt, mgr, evtCB)
	}

	launchCB := syscall.NewCallback(func(cbAppID, cbCode, cbMsg uintptr) uintptr {
		emitLine(map[string]any{
			"type":    "launch_callback",
			"app_id":  readCString(cbAppID, 128),
			"code":    int(int32(cbCode)),
			"message": readCString(cbMsg, 256),
		})
		return 1
	})
	authCB := syscall.NewCallback(func(a0, a1, a2, a3 uintptr) uintptr {
		emitLine(map[string]any{
			"type": "auth_callback",
			"code": int(int32(a1)),
			"a0":   hex(a0),
			"a1":   hex(a1),
			"a2":   hex(a2),
			"a3":   hex(a3),
		})
		return 0
	})

	// Wait briefly for browser + NetworkService + GPU startup.
	time.Sleep(1000 * time.Millisecond)

	if strings.TrimSpace(loginUin) != "" && slot9 != 0 {
		if payload, perr := wxshim.BuildLoginFinishPayload(strings.TrimSpace(loginUin), strings.TrimSpace(loginUser)); perr == nil {
			cmdPtr := cString(wxshim.ServiceCommandLoginFinish, "")
			payPtr := cString(payload, "{}")
			syscall.SyscallN(slot9, service, cmdPtr, uintptr(0), payPtr, uintptr(len(payload)))
			loginSent = true
			time.Sleep(3500 * time.Millisecond)
		}
	}

	svcReady, _ := readUint32(service + wxshim.ServiceReadyField)
	prodGate, _ := readUint32(dll + wxshim.ProductGlobalOffset)
	stateMu.Lock()
	bpid, ipid := browserPID, ilinkPID
	stateMu.Unlock()

	emitLine(map[string]any{
		"type":              "ready",
		"pid":               os.Getpid(),
		"browser_pid":       bpid,
		"ilink_pid":         ipid,
		"root_dir":          rootDir,
		"product_gate":      prodGate,
		"service_ready":     svcReady,
		"ipcz_node":         hex(uintptr(ipczNode)),
		"mojo_ready":        core.Ready,
		"manager":           hex(mgr),
		"runner":            hex(runner),
		"applet_host":       hex(host),
		"auth_runner":       hex(authRunner),
		"login_finish_sent": loginSent,
		"children":          countDescendants(),
	})

	launchFn, _ := readPtr(mgrVT + uintptr(wxshim.AppletManagerLaunchSlot)*ptrSize)

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req brokerCmd
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			emitLine(map[string]any{"type": "reply", "ok": false, "error": "invalid json: " + err.Error()})
			continue
		}
		switch req.Cmd {
		case "status":
			stateMu.Lock()
			bpid, ipid = browserPID, ilinkPID
			ls := loginSent
			stateMu.Unlock()
			svcReady, _ = readUint32(service + wxshim.ServiceReadyField)
			prodGate, _ = readUint32(dll + wxshim.ProductGlobalOffset)
			emitLine(map[string]any{
				"type":              "reply",
				"id":                req.ID,
				"ok":                true,
				"pid":               os.Getpid(),
				"browser_pid":       bpid,
				"ilink_pid":         ipid,
				"root_dir":          rootDir,
				"product_gate":      prodGate,
				"service_ready":     svcReady,
				"login_finish_sent": ls,
				"children":          countDescendants(),
			})
		case "login_finish":
			if slot9 == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "slot 9 unavailable"})
				continue
			}
			payload, perr := wxshim.BuildLoginFinishPayload(strings.TrimSpace(req.Uin), strings.TrimSpace(req.Username))
			if perr != nil {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": perr.Error()})
				continue
			}
			cmdPtr := cString(wxshim.ServiceCommandLoginFinish, "")
			payPtr := cString(payload, "{}")
			ret, _, _ := syscall.SyscallN(slot9, service, cmdPtr, uintptr(0), payPtr, uintptr(len(payload)))
			stateMu.Lock()
			loginSent = true
			stateMu.Unlock()
			emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": true, "returned": hex(ret)})
		case "third_app_login":
			if authVT == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "IILinkAuthManager unavailable"})
				continue
			}
			fn, ok := readPtr(authVT + uintptr(wxshim.AuthManagerThirdAppLoginSlot)*ptrSize)
			if !ok || fn == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "ThirdAppLogin slot unavailable"})
				continue
			}
			if strings.TrimSpace(req.LoginBuffer) == "" {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "login_buffer required"})
				continue
			}
			bufPtr := cString(req.LoginBuffer, "")
			ret, _, _ := syscall.SyscallN(fn, auth, bufPtr, authCB, service)
			emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": true, "returned": hex(ret)})
		case "get_user_info":
			if authVT == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "IILinkAuthManager unavailable"})
				continue
			}
			fn, ok := readPtr(authVT + uintptr(wxshim.AuthManagerGetUserInfoSlot)*ptrSize)
			if !ok || fn == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "GetUserInfo slot unavailable"})
				continue
			}
			ret, _, _ := syscall.SyscallN(fn, auth, authCB, service)
			emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": true, "returned": hex(ret)})
		case "common_command":
			if slot9 == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "slot 9 unavailable"})
				continue
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "name required"})
				continue
			}
			cmdPtr := cString(name, "")
			payPtr := cString(req.Payload, "{}")
			ret, _, _ := syscall.SyscallN(slot9, service, cmdPtr, uintptr(req.TaskID), payPtr, uintptr(len(req.Payload)))
			emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": true, "returned": hex(ret)})
		case "launch_applet":
			if launchFn == 0 {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "LaunchApplet slot unavailable"})
				continue
			}
			aid := strings.TrimSpace(req.AppID)
			if aid == "" {
				emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "app_id required"})
				continue
			}
			var launchCfg []byte
			if strings.TrimSpace(req.ConfigB64) != "" {
				decoded, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ConfigB64))
				if derr != nil || len(decoded) == 0 {
					emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "invalid config_b64"})
					continue
				}
				launchCfg = decoded
			} else {
				built, berr := wxshim.BuildLaunchConfig(aid, strings.TrimSpace(req.EntryPath))
				if berr != nil {
					emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": berr.Error()})
					continue
				}
				launchCfg = built
			}
			cfgBuf := append([]byte(nil), launchCfg...)
			held = append(held, cfgBuf)
			aidPtr := cString(aid, "")
			ret, _, _ := syscall.SyscallN(launchFn, mgr, aidPtr,
				uintptr(unsafe.Pointer(&cfgBuf[0])), uintptr(len(cfgBuf)), launchCB)
			emitLine(map[string]any{
				"type":     "reply",
				"id":       req.ID,
				"ok":       true,
				"app_id":   aid,
				"returned": hex(ret),
				"children": countDescendants(),
			})
		case "stop":
			emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": true})
			return nil
		default:
			emitLine(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "unknown cmd: " + req.Cmd})
		}
	}
	// Keep callback tables alive until process teardown.
	_ = sHandlerObj[0]
	_ = sHandlerVtbl[0]
	return nil
}
