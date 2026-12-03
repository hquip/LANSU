//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"lansu/captureengine/internal/wxhost"
	"golang.org/x/sys/windows"
)

// runHost drives WMPF the way the official embedder does, using only the
// exported GetBrowsingService entry and IBrowsingService::QueryInterface, so it
// does not depend on build-specific offsets inside wmpf_host_export_x64.dll:
//
//	GetBrowsingService -> slot 5 InitilizeBrowsingCore(cfg, productDir, handler)
//	-> slot 0 QueryInterface("IAppletManagerV3" / "IILinkAuthManager")
//	-> GetUserInfo -> ThirdAppLogin(login_buffer) -> LaunchApplet(appid, cfg)
var hostKeep []any

func runHost(runtimeDir, config, appID, entryPath string, login bool, productID int, rootDir string) error {
	productDir, shimPath, err := resolveHostProduct(runtimeDir)
	if err != nil {
		return err
	}
	if appID != "" && !login {
		return errors.New("Windows host applet launch requires -login to mint encrypted field 27")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var loginBuffer []byte
	var mint func(context.Context) ([]byte, error)
	if login {
		loginBuffer, mint, err = prepareAppletLogin(ctx, appID, entryPath)
		if err != nil {
			return err
		}
	}
	if rootDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return fmt.Errorf("resolve WMPF data directory: %w", err)
		}
		rootDir = filepath.Join(base, "capx", "wmpf-host")
	}
	cfg, err := hostInitConfig(config, rootDir, productID)
	if err != nil {
		return err
	}
	hostLog("runtime %s", productDir)
	if job := attachSelfKillJob(); job != 0 {
		defer windows.CloseHandle(job)
	}

	if p, err := windows.UTF16PtrFromString(filepath.Join(productDir, "runtime")); err == nil {
		procSetDllDirectory.Call(uintptr(unsafe.Pointer(p)))
	}
	dll, err := windows.LoadLibraryEx(shimPath, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
	if err != nil {
		return fmt.Errorf("load %s: %w", shimPath, err)
	}
	getService, err := windows.GetProcAddress(dll, "GetBrowsingService")
	if err != nil {
		return fmt.Errorf("GetBrowsingService export: %w", err)
	}
	service, _, _ := syscall.SyscallN(getService)
	if service == 0 {
		return errors.New("GetBrowsingService returned null")
	}
	serviceVT, _ := readPtr(service)

	renderers := atomic.Int32{}
	stub := syscall.NewCallback(func(this, a, b, c, d uintptr) uintptr { return 0 })
	onEvent := syscall.NewCallback(func(this, name, id, data, n uintptr) uintptr {
		size := int(uint32(n))
		if size <= 0 || size > 2048 {
			size = 2048
		}
		payload := readCString(data, size)
		if strings.Contains(payload, `"process_name":"Renderer"`) || strings.Contains(payload, "--type=renderer") {
			renderers.Add(1)
		}
		hostLog("event %s %s", readCString(name, 128), payload)
		return 0
	})
	handlerVT := make([]uintptr, 16)
	for i := range handlerVT {
		handlerVT[i] = stub
	}
	handlerVT[5] = onEvent
	handler := make([]uintptr, 4)
	handler[0] = uintptr(unsafe.Pointer(&handlerVT[0]))
	hostKeep = append(hostKeep, handlerVT, handler)

	initCore, _ := readPtr(serviceVT + 5*ptrSize)
	syscall.SyscallN(initCore, service, cString(cfg, "{}"), cString(productDir, ""), uintptr(unsafe.Pointer(&handler[0])))

	queryInterface, _ := readPtr(serviceVT)
	query := func(name string) uintptr {
		var out uintptr
		syscall.SyscallN(queryInterface, service, cString(name, ""), uintptr(unsafe.Pointer(&out)))
		return out
	}
	var mgr, auth uintptr
	for deadline := time.Now().Add(15 * time.Second); (mgr == 0 || auth == 0) && time.Now().Before(deadline); {
		if mgr == 0 {
			mgr = query("IAppletManagerV3")
		}
		if auth == 0 {
			auth = query("IILinkAuthManager")
		}
		if mgr == 0 || auth == 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if mgr == 0 || auth == 0 {
		return fmt.Errorf("WMPF did not expose IAppletManagerV3/IILinkAuthManager (mgr=%s auth=%s)", hex(mgr), hex(auth))
	}
	hostLog("browsing core ready (mgr=%s auth=%s)", hex(mgr), hex(auth))
	authVT, _ := readPtr(auth)
	mgrVT, _ := readPtr(mgr)

	userStatus := make(chan int32, 4)
	onUserInfo := syscall.NewCallback(func(status, typ, uin, scene, cbCtx uintptr) uintptr {
		hostLog("GetUserInfo status=%d type=%d uin=%d scene=%d", int32(status), uint32(typ), uin, int32(scene))
		userStatus <- int32(status)
		return 0
	})
	getUserInfo := func() (int32, error) {
		// The auth manager drops requests until its task runner is attached,
		// so retry instead of reading the runner field at a pinned offset.
		fn, _ := readPtr(authVT + 3*ptrSize)
		for attempt := 0; attempt < 15; attempt++ {
			syscall.SyscallN(fn, auth, onUserInfo, 0)
			select {
			case s := <-userStatus:
				return s, nil
			case <-time.After(2 * time.Second):
			}
		}
		return -1, errors.New("GetUserInfo timed out")
	}
	status, err := getUserInfo()
	if err != nil {
		return err
	}
	if !login {
		hostLog("WMPF host is up without login; press Ctrl+C to exit")
		return waitHost(ctx, hostSeconds())
	}
	if status != 0 {
		loginResult := make(chan [2]int32, 1)
		onLogin := syscall.NewCallback(func(typ, result, msg, n, cbCtx uintptr) uintptr {
			hostLog("ThirdAppLogin type=%d result=%d", int32(typ), int32(result))
			select {
			case loginResult <- [2]int32{int32(typ), int32(result)}:
			default:
			}
			return 0
		})
		fn, _ := readPtr(authVT + 4*ptrSize)
		syscall.SyscallN(fn, auth, cString(strings.TrimSpace(string(loginBuffer)), ""), onLogin, 0)
		select {
		case r := <-loginResult:
			if r[1] != 0 {
				return fmt.Errorf("ThirdAppLogin failed: type=%d result=%d", r[0], r[1])
			}
		case <-time.After(15 * time.Second):
			return errors.New("ThirdAppLogin timed out")
		}
		if status, err = getUserInfo(); err != nil {
			return err
		}
		if status != 0 {
			return fmt.Errorf("WMPF still not logged in after ThirdAppLogin (status=%d)", status)
		}
	}
	if appID == "" {
		hostLog("WMPF host logged in; press Ctrl+C to exit")
		return waitHost(ctx, hostSeconds())
	}
	launchConfig, err := mint(ctx)
	if err != nil {
		return err
	}
	launchResult := make(chan int32, 1)
	onLaunch := syscall.NewCallback(func(cbAppID, code, msg uintptr) uintptr {
		hostLog("LaunchApplet callback app=%s code=%d detail=%s", readCString(cbAppID, 128), int32(code), readCString(msg, 512))
		select {
		case launchResult <- int32(code):
		default:
		}
		return 0
	})
	held = append(held, launchConfig)
	launch, _ := readPtr(mgrVT + 3*ptrSize)
	ret, _, _ := syscall.SyscallN(launch, mgr, cString(appID, ""), uintptr(unsafe.Pointer(&launchConfig[0])), uintptr(len(launchConfig)), onLaunch)
	hostLog("LaunchApplet app=%s cfg_len=%d ret=%d", appID, len(launchConfig), ret)
	select {
	case code := <-launchResult:
		if code != 0 {
			return fmt.Errorf("LaunchApplet failed with code %d", code)
		}
	case <-time.After(30 * time.Second):
		return errors.New("LaunchApplet callback timed out")
	case <-ctx.Done():
		return nil
	}
	hostLog("applet %s launched; press Ctrl+C to exit", appID)
	return waitHost(ctx, hostSeconds())
}

// resolveHostProduct accepts a RadiumWMPF product directory, its runtime
// directory, or nothing (discovery picks the bundled runtime first).
func resolveHostProduct(dir string) (productDir, shimPath string, err error) {
	if dir == "" {
		rt, err := wxhost.Probe()
		if err != nil {
			return "", "", err
		}
		dir = rt.RuntimeDir
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return "", "", err
	}
	for _, candidate := range []string{dir, filepath.Dir(dir)} {
		if fileExists(filepath.Join(candidate, "runtime", "WeChatAppEx.exe")) {
			productDir = candidate
			break
		}
	}
	if productDir == "" {
		return "", "", fmt.Errorf("%s is not a RadiumWMPF directory (no WeChatAppEx.exe under runtime)", dir)
	}
	shimPath = wxhost.FindHostShim(filepath.Join(productDir, "runtime"))
	if shimPath == "" {
		return "", "", fmt.Errorf("%s has no %s", productDir, wxhost.HostShimName)
	}
	return productDir, shimPath, nil
}

func hostInitConfig(config, rootDir string, productID int) (string, error) {
	files := filepath.Join(rootDir, "files")
	if err := os.MkdirAll(files, 0o700); err != nil {
		return "", fmt.Errorf("create WMPF data directory: %w", err)
	}
	if productID <= 0 {
		productID = 3000
	}
	cfg := map[string]any{
		"enable-applet-v3":        true,
		"lang":                    "zh_CN",
		"uin":                     "0",
		"instance-index":          0,
		"log-level":               2,
		"product-id":              productID,
		"disable-heartbeat-check": true,
		"wechat-files-path":       files,
		"wmpf_root_dir":           rootDir,
	}
	if strings.TrimSpace(config) != "" {
		var extra map[string]any
		if err := json.Unmarshal([]byte(config), &extra); err != nil || extra == nil {
			return "", errors.New("host config must be a JSON object")
		}
		for k, v := range extra {
			cfg[k] = v
		}
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func hostSeconds() int {
	n, _ := strconv.Atoi(os.Getenv("CAPX_WMPF_HOST_SECONDS"))
	return n
}

func waitHost(ctx context.Context, seconds int) error {
	if seconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
		defer cancel()
	}
	<-ctx.Done()
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func hostLog(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "capx wmpf-host: "+format+"\n", args...)
}
