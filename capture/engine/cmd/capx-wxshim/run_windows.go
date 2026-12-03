//go:build windows

package main

import (
	"encoding/json"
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

	"lansu/captureengine/internal/wxhost"
	"lansu/captureengine/internal/wxshim"
)

// fieldAppletHost mirrors wxshim's field offset: the applet host the standalone
// launcher needs sits at +0x18 on the browsing-service object.
const fieldAppletHost = 0x18

// report is the single JSON object this command prints.
type report struct {
	Mode       string            `json:"mode"`
	Path       string            `json:"path,omitempty"`
	Loaded     bool              `json:"loaded"`
	ImageBase  string            `json:"image_base,omitempty"`
	Object     string            `json:"browsing_service,omitempty"`
	VTable     string            `json:"vtable,omitempty"`
	AppletHost string            `json:"applet_host,omitempty"`
	SlotRVA    string            `json:"slot_rva,omitempty"`
	Returned   string            `json:"returned,omitempty"`
	Children   int               `json:"children"`
	Fields     map[string]string `json:"fields,omitempty"`
	Mojo       *wxshim.MojoCore  `json:"mojo,omitempty"`
	// SequenceForced reports whether -own-sequence left the sequence-ownership
	// predicate answering true. Without it LaunchAppletStandalone cannot return.
	SequenceForced bool   `json:"sequence_forced"`
	Verdict        string `json:"verdict,omitempty"`
	// Pipe and Frames describe -mode parent-read: the channel it attached to or
	// created, and every frame it lifted off it.
	Pipe   string               `json:"pipe,omitempty"`
	Frames []wxshim.ParentFrame `json:"frames,omitempty"`
	// Manager is the IAppletManagerV3 singleton -mode manager-launch resolved, and
	// Runner is its +0x10 field: the gate that decides whether LaunchApplet posts
	// its task or logs "task_runner not init!" and refuses. Callback and Event are
	// the +0x50/+0x58 handlers slots 5 and 6 install.
	Manager  string `json:"manager,omitempty"`
	Runner   string `json:"runner,omitempty"`
	Callback string `json:"callback,omitempty"`
	Event    string `json:"event,omitempty"`
	// ManagerQuery is the browsing-service vtable slot 0 target used to resolve the
	// interface, so a mismatch against the expected shim+0x1B8150 shows up.
	ManagerQuery string `json:"manager_query,omitempty"`
	// Broker-launch fields record the zero-patch bring-up state and round-trip
	// callback result from flue.dll.
	IpczNode       string `json:"ipcz_node,omitempty"`
	ServiceReady   uint32 `json:"service_ready,omitempty"`
	ProductGateVal uint32 `json:"product_gate,omitempty"`
	RuntimeProxy   string `json:"runtime_proxy,omitempty"`
	HostRemote     string `json:"host_remote,omitempty"`
	AuthRunner     string `json:"auth_runner,omitempty"`
	LaunchFired    bool             `json:"launch_callback_fired,omitempty"`
	LaunchAppID    string           `json:"launch_app_id,omitempty"`
	LaunchCode     int              `json:"launch_code,omitempty"`
	LaunchMessage  string           `json:"launch_message,omitempty"`
	LoginSent      bool             `json:"login_finish_sent,omitempty"`
	ServiceEvents  []serviceEvent   `json:"service_events,omitempty"`
	JsApiEvents    []jsApiEvent     `json:"jsapi_events,omitempty"`
	// Replied is how many bytes -mode parent-read wrote back after the first frame, 0 when it only
	// listened.
	Replied int    `json:"replied,omitempty"`
	Error   string `json:"error,omitempty"`
}

type serviceEvent struct {
	Event  string `json:"event"`
	TaskID uint32 `json:"task_id"`
	Length int    `json:"length"`
	Data   string `json:"data,omitempty"`
}

type jsApiEvent struct {
	Kind string `json:"kind"`
	App  string `json:"app,omitempty"`
	API  string `json:"api,omitempty"`
	Data string `json:"data,omitempty"`
}

func run(runtimeDir, mode, config, arg3, arg4, thisObj, appID, entryPath string, login bool, remote bool, slots string, thenLaunch bool, seedMojo bool, ownSequence bool, asJSON bool, pipeName string, ownPipe bool, parentSeconds int, replyHex string, echo bool, hostPID uint32, productID int, loginUin, loginUser, rootDir string) error {
	if mode == "host" {
		return runHost(runtimeDir, config, appID, entryPath, login, productID, rootDir)
	}
	if runtimeDir == "" {
		rt, err := wxhost.Probe()
		if err != nil {
			return err
		}
		runtimeDir = rt.RuntimeDir
	}
	rep := report{Mode: mode}
	// parent-read needs no shim at all: it is our own implementation of the half the
	// embedder has to provide, so handling it here keeps it runnable on any runtime
	// directory (including one whose shim is missing).
	if mode == "parent-read" {
		if err := parentRead(&rep, pipeName, ownPipe, parentSeconds, replyHex, echo, hostPID); err != nil {
			rep.Error = err.Error()
		}
		emit(rep, asJSON)
		return nil
	}
	path := wxhost.FindHostShim(runtimeDir)
	rep.Path = path
	if path == "" {
		rep.Error = fmt.Sprintf("运行时目录里没有 %s", wxhost.HostShimName)
		emit(rep, asJSON)
		return nil
	}
	if utf16, err := windows.UTF16PtrFromString(runtimeDir); err == nil {
		procSetDllDirectory.Call(uintptr(unsafe.Pointer(utf16)))
	}
	dll, err := windows.LoadLibrary(path)
	if err != nil {
		rep.Error = fmt.Sprintf("LoadLibrary: %v", err)
		emit(rep, asJSON)
		return nil
	}
	rep.Loaded = true
	rep.ImageBase = fmt.Sprintf("0x%x", uintptr(dll))

	// Nothing below this point works with the mojo state word left at zero: every
	// thunk in the shim aborts on it before it reads any argument. Seeding it first
	// turns an unreachable abort into a reachable argument contract.
	//
	// Exception: broker-launch MUST NOT pre-seed Mojo before GetBrowsingService(),
	// because GetBrowsingService's task_thread (0x1B1CD0) initialises Mojo as a
	// broker node (is_broker_process=1, 0x28 bytes) and installs ScopedIPCSupport;
	// pre-seeding with a non-broker config poisons ipcz and makes pack (0x360A80)
	// return a null box.
	if seedMojo && mode != "broker-launch" && mode != "broker-serve" {
		core, coreErr := wxshim.SeedMojoCore(uintptr(dll), false)
		rep.Mojo = &core
		if coreErr != nil {
			fmt.Fprintf(os.Stderr, "seed mojo: %v\n", coreErr)
		}
	}
	if mode == "broker-launch" || mode == "broker-serve" {
		if job := attachSelfKillJob(); job != 0 {
			defer windows.CloseHandle(job)
		}
	}

	get, err := windows.GetProcAddress(dll, "GetBrowsingService")
	if err != nil {
		rep.Error = fmt.Sprintf("GetProcAddress(GetBrowsingService): %v", err)
		emit(rep, asJSON)
		return nil
	}
	// LaunchAppletStandalone only returns when the calling thread owns the launch
	// context's sequence, and a thread this process created never does; the fallback
	// branch destroys the context mid-call. Forcing the predicate is what makes the
	// launcher reachable at all outside a browser. See wxshim.SequenceGateOffset.
	if ownSequence {
		if err := wxshim.ForceSequenceOwner(uintptr(dll)); err != nil {
			fmt.Fprintf(os.Stderr, "force sequence owner: %v\n", err)
		} else {
			rep.SequenceForced = wxshim.SequenceOwnerForced(uintptr(dll))
		}
	}
	obj, _, _ := syscall.SyscallN(get)
	rep.Object = hex(obj)
	if obj == 0 {
		rep.Error = "GetBrowsingService 返回空"
		emit(rep, asJSON)
		return nil
	}
	// Slots live in the vtable, not in the object: the object only holds data
	// members, so reading obj+index*8 returns a field value that happens to look
	// like a code pointer and faults on call.
	var vtable uintptr
	if v, ok := readPtr(obj); ok {
		vtable = v
		rep.VTable = hex(v)
	}
	if host, ok := readPtr(obj + fieldAppletHost); ok && host != 0 {
		rep.AppletHost = hex(host)
	}
	rep.Fields = fieldSnapshot(obj)

	switch mode {
	case "dump", "status":
		rep.Verdict = wxshim.VerdictAppletHost
		if rep.AppletHost == "" {
			rep.Verdict = wxshim.VerdictNoAppletHost
		}
	case "init-browsing", "init-applet", "init-core", "slot-run":
		indexes := []int{5}
		switch mode {
		case "init-applet":
			indexes = []int{6}
		case "init-core":
			indexes = []int{5, 6}
		case "slot-run":
			indexes = parseSlots(slots)
			if len(indexes) == 0 {
				rep.Error = "slot-run 需要至少一个槽位序号"
				emit(rep, asJSON)
				return nil
			}
		}
		if vtable == 0 {
			rep.Error = "对象没有 vtable 指针"
			emit(rep, asJSON)
			return nil
		}
		// Both init slots take (this, config, arg3, arg4) and run strlen on arg3,
		// so arg3 must be a live NUL-terminated string. Passing fewer arguments
		// leaves r8 holding whatever Go last put there and the call dies on ud2.
		cfgPtr := cString(config, "{}")
		arg3Ptr := cString(arg3, "{}")
		arg4Ptr := cString(arg4, "")
		var rvas []string
		for _, index := range indexes {
			slot, ok := readPtr(vtable + uintptr(index)*ptrSize)
			if !ok || slot == 0 {
				rep.Error = fmt.Sprintf("vtable slot %d 为空", index)
				emit(rep, asJSON)
				return nil
			}
			rvas = append(rvas, hex(slot))
			ret, _, _ := syscall.SyscallN(slot,
				uintptr(obj), cfgPtr, arg3Ptr, arg4Ptr)
			rep.Returned = hex(ret)
		}
		rep.SlotRVA = strings.Join(rvas, ",")
		rep.Fields = fieldSnapshot(obj)
		rep.Verdict = "slot-returned"
		if thenLaunch {
			// Slot 5 and 6 only post a task to the executor at [this+0x28]; the
			// launch must be issued from the same process right after, otherwise
			// the freshly initialised core is gone.
			if err := launchApplet(&rep, path, uintptr(dll), obj, appID, config, remote); err != nil {
				rep.Error = err.Error()
			}
		}
	case "launch-standalone":
		if rep.AppletHost == "" {
			rep.Error = "applet host 为空，无法调用 LaunchAppletStandalone"
			emit(rep, asJSON)
			return nil
		}
		launch, err := wxhost.InspectHostShim(path)
		if err != nil {
			rep.Error = fmt.Sprintf("InspectHostShim: %v", err)
			emit(rep, asJSON)
			return nil
		}
		var rva string
		for _, symbol := range launch.Symbols {
			if symbol.Name == "LaunchAppletStandalone" {
				rva = symbol.FuncStart
			}
		}
		if rva == "" {
			rep.Error = "静态分析没有给出 LaunchAppletStandalone 的函数区间"
			emit(rep, asJSON)
			return nil
		}
		var start uint
		if _, err := fmt.Sscanf(rva, "0x%x", &start); err != nil {
			rep.Error = fmt.Sprintf("解析 %q: %v", rva, err)
			emit(rep, asJSON)
			return nil
		}
		rep.SlotRVA = rva
		fn := uintptr(dll) + uintptr(start)
		// The gate at 0x35d9d0 is `cmp qword ptr [rcx+0x30],0` plus
		// `cmp qword ptr [rbx+0x28],0`, so RCX must be the browsing-service
		// object, not the applet host: only the service carries those fields.
		target := obj
		if thisObj == "applet" {
			if rep.AppletHost == "" {
				rep.Error = "applet host 为空"
				emit(rep, asJSON)
				return nil
			}
			if _, err := fmt.Sscanf(rep.AppletHost, "0x%x", &target); err != nil {
				rep.Error = fmt.Sprintf("解析 applet host: %v", err)
				emit(rep, asJSON)
				return nil
			}
		}
		// RDX is treated as a string (0x35da74 reads byte [rdi+0x17] and picks
		// either the inline buffer at [rdi] or the heap pointer at [rdi+8]), and
		// R9 is a move-only remote: the callee reads [r9] then zeroes it.
		namePtr := cString(config, "{}")
		remoteBuf := make([]byte, 8)
		held = append(held, remoteBuf)
		before := countChildren()
		ret, _, _ := syscall.SyscallN(fn, target, namePtr, uintptr(0),
			uintptr(unsafe.Pointer(&remoteBuf[0])))
		rep.Returned = hex(ret)
		rep.Children = countChildren() - before
		rep.Fields = fieldSnapshot(obj)
		rep.Verdict = "launch-returned"
	case "parent-read":
		// Unreachable: parent-read is handled before the shim is loaded, because it
		// needs no shim. Kept so the switch stays exhaustive against main.go's mode
		// list.
		rep.Error = "parent-read 应在加载 shim 前处理"
	case "launch-applet":
		// The shim prints "LaunchAppletInternal success. app_id = " and branches on
		// its fourth argument: true takes the mojo-remote path through
		// 0x1801035c0, false builds a local config by calling 0x1801cd6c0 and
		// 0x1801027a0. A self-hosted parent has no remote, so false is the route.
		if err := launchApplet(&rep, path, uintptr(dll), obj, appID, config, remote); err != nil {
			rep.Error = err.Error()
		}
	case "manager-launch":
		// The route the reference implementation takes and the one every browser-side
		// measurement missed: ask the service for IAppletManagerV3 and let the manager
		// start the applet. See wxshim.AppletManagerNote for why the runner field at
		// manager+0x10 decides the outcome before anything else is read.
		if err := managerLaunch(&rep, vtable, obj, appID, config); err != nil {
			rep.Error = err.Error()
		}
	case "broker-launch":
		// Official zero-patch bring-up: wait for GetBrowsingService's task_thread
		// (0x1B1CD0) to initialise broker Mojo + ScopedIPCSupport, attach a 16-slot
		// s_handler vtable and call slot 5 (InitilizeBrowsingCore), optionally send
		// slot 9 bservice_on_login_finish, wait for TaskBody to populate proxy+0x38
		// and manager+0x10/+0x18, and invoke 5-arg IAppletManagerV3::LaunchApplet.
		if err := brokerLaunch(&rep, path, uintptr(dll), vtable, obj, config, arg3, rootDir, appID, productID, loginUin, loginUser); err != nil {
			rep.Error = err.Error()
		}
	case "broker-serve":
		// Persistent zero-patch broker daemon speaking NDJSON over stdin/stdout.
		return brokerServe(path, uintptr(dll), vtable, obj, config, arg3, rootDir, productID, loginUin, loginUser)
	default:
		rep.Error = "未知 mode: " + mode
	}
	emit(rep, asJSON)
	return nil
}

// managerLaunch resolves IAppletManagerV3 and asks it to start an applet.
//
// This is the half of the protocol the shipped client plays and the one every
// browser-side measurement in this investigation could not see: the browser writes a
// request out on the platform channel and waits for an embedder to answer, and the
// answer in the real product is not a reply frame but a manager call in the client's
// own process. wxshim.AppletManagerNote has the derivation; the shape here is:
//
//	svc->vtable[0](svc, "IAppletManagerV3", &out)   ; shim+0x1B8150 dispatches
//
// and then LaunchApplet = manager->vtable[3]:
//
//	LaunchApplet(manager, app_id, cfg, cfg_len)     ; shim+0x2434D0
//
// Four arguments, and cfg is a (pointer, length) pair rather than a string: the
// callee copies it into an fbstring itself, choosing its inline buffer at or below
// 0x16 bytes. Passing the fbstring the other launch path wants here would make the
// callee strlen a 24-byte struct.
//
// The gate is manager+0x10 and it is reported before the call rather than after,
// because with it null the call returns nothing observable - the callee logs
// "LaunchApplet, task_runner not init!" and dispatches a refusal code of 100 to a peer
// that may not exist. A host with no runner is the normal state for a process we
// started: the field is transplanted from a live client's TLS by shim+0x241391, and
// our threads carry no such entry.
func managerLaunch(rep *report, serviceVTable, service uintptr, appID, config string) error {
	if serviceVTable == 0 {
		return errors.New("browsing service 没有 vtable 指针")
	}
	query, ok := readPtr(serviceVTable)
	if !ok || query == 0 {
		return errors.New("读取 vtable slot 0 失败")
	}
	rep.ManagerQuery = hex(query)
	// The dispatcher takes (this, interface name, out slot) and answers 0 on a hit,
	// writing the singleton into the out slot. The name is a C string: the dispatcher
	// runs strcmp against its literal table.
	namePtr := cString(wxshim.AppletManagerInterfaceName, "")
	var out uintptr
	ret, _, _ := syscall.SyscallN(query, service, namePtr, uintptr(unsafe.Pointer(&out)))
	if out == 0 {
		return fmt.Errorf("接口查询返回空（rv=%s），IAppletManagerV3 不可用", hex(ret))
	}
	rep.Manager = hex(out)
	managerVTable, ok := readPtr(out)
	if !ok || managerVTable == 0 {
		return errors.New("manager 没有 vtable 指针")
	}
	runner, _ := readPtr(out + wxshim.AppletManagerRunnerField)
	host, _ := readPtr(out + wxshim.AppletManagerHostField)
	callback, _ := readPtr(out + wxshim.AppletManagerCallbackField)
	event, _ := readPtr(out + wxshim.AppletManagerEventField)
	rep.Runner = hex(runner)
	rep.AppletHost = hex(host)
	rep.Callback = hex(callback)
	rep.Event = hex(event)
	if runner == 0 {
		// Reported as its own verdict rather than as an error: the call is well defined
		// and its outcome is known, so a caller comparing hosts wants the distinction
		// between "refused for lack of a runner" and "called and returned nothing".
		rep.Verdict = "manager-without-runner"
		return nil
	}
	launch, ok := readPtr(managerVTable + uintptr(wxshim.AppletManagerLaunchSlot)*ptrSize)
	if !ok || launch == 0 {
		return fmt.Errorf("manager vtable slot %d 为空", wxshim.AppletManagerLaunchSlot)
	}
	rep.SlotRVA = hex(launch)
	appIDPtr := cString(appID, "{}")
	cfg := append([]byte(config), 0)
	held = append(held, cfg)
	before := countChildren()
	// 0x2434D0 reads its fifth argument at [rsp+0x260] (launch completion callback);
	// pass explicit 0 when no callback is attached so stack garbage is never saved.
	ret, _, _ = syscall.SyscallN(launch, out, appIDPtr,
		uintptr(unsafe.Pointer(&cfg[0])), uintptr(len(config)), uintptr(0))
	rep.Returned = hex(ret)
	rep.Children = countChildren() - before
	rep.Verdict = "manager-launch-returned"
	return nil
}

// brokerLaunch runs the clean, zero-patch official bring-up sequence documented in
// wxshim.BrokerInitNote and wxshim.LoginFinishNote, attaches a 16-slot s_handler
// vtable plus JSAPI/Event handlers, optionally sends bservice_on_login_finish via
// slot 9, and invokes 5-arg IAppletManagerV3::LaunchApplet with a Go completion
// callback.
func brokerLaunch(rep *report, shimPath string, dll, serviceVTable, service uintptr, configJSON, productDir, rootDir, appID string, productID int, loginUin, loginUser string) error {
	if serviceVTable == 0 {
		return errors.New("browsing service 没有 vtable 指针")
	}
	core, ipczNode, err := wxshim.WaitBrokerReady(dll, service, 3*time.Second)
	rep.Mojo = &core
	rep.IpczNode = hex(uintptr(ipczNode))
	if err != nil {
		rep.Verdict = "broker-mojo-timeout"
		return err
	}

	if strings.TrimSpace(productDir) == "" {
		productDir = deriveProductDir(shimPath)
	}
	if productDir == "" {
		return fmt.Errorf("无法从 %s 推导产品目录（请用 -arg3 指定含 runtime\\WeChatAppEx.exe 的目录）", shimPath)
	}
	if strings.TrimSpace(configJSON) == "" {
		if strings.TrimSpace(rootDir) == "" {
			rootDir = filepath.Join(os.TempDir(), "capx-wmpf-broker")
		}
		filesDir := filepath.Join(rootDir, "files")
		_ = os.MkdirAll(filesDir, 0o755)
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
	rep.SlotRVA = hex(slot5 - dll)

	// Build a 16-slot C++ s_handler object passed as arg4 of InitilizeBrowsingCore.
	// Slot 5 (+0x28) receives OnServiceEvent(this, event_name, task_id, payload, len).
	var evMu sync.Mutex
	sHandlerStub := syscall.NewCallback(func(this, a1, a2, a3, a4 uintptr) uintptr { return 0 })
	sHandlerOnEvent := syscall.NewCallback(func(this, evPtr, taskID, dataPtr, dataLen uintptr) uintptr {
		evName := readCString(evPtr, 128)
		n := int(uint32(dataLen))
		readN := n
		if readN <= 0 || readN > 320 {
			readN = 320
		}
		data := readCString(dataPtr, readN)
		evMu.Lock()
		if len(rep.ServiceEvents) < 64 {
			rep.ServiceEvents = append(rep.ServiceEvents, serviceEvent{
				Event:  evName,
				TaskID: uint32(taskID),
				Length: n,
				Data:   data,
			})
		}
		evMu.Unlock()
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
	ret, _, _ := syscall.SyscallN(slot5, service, cfgPtr, dirPtr, uintptr(unsafe.Pointer(&sHandlerObj[0])))
	rep.Returned = hex(ret)
	if v, ok := readUint32(service + wxshim.ServiceReadyField); ok {
		rep.ServiceReady = v
	}
	if v, ok := readUint32(dll + wxshim.ProductGlobalOffset); ok {
		rep.ProductGateVal = v
	}

	// Wait for task_thread to execute TaskBody (0x1B8370) -> InitCore -> IAppletManagerV3::Init.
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
	rep.Manager = hex(mgr)
	rep.Runner = hex(runner)
	rep.AppletHost = hex(host)
	rep.RuntimeProxy = hex(proxy)
	rep.HostRemote = hex(hostRemote)
	rep.AuthRunner = hex(authRunner)
	rep.Fields = fieldSnapshot(service)

	if runner == 0 || host == 0 {
		rep.Children = countDescendants()
		rep.Verdict = "broker-init-incomplete"
		return fmt.Errorf("TaskBody 未在期限内填满 manager (runner=%s host=%s proxy=%s remote=%s)",
			rep.Runner, rep.AppletHost, rep.RuntimeProxy, rep.HostRemote)
	}

	// Attach JSAPI & AppletEvent callbacks on manager slots 5 and 6.
	mgrVT, ok := readPtr(mgr)
	if !ok || mgrVT == 0 {
		return errors.New("manager 没有 vtable 指针")
	}
	jsCB := syscall.NewCallback(func(a0, a1, a2, a3 uintptr) uintptr {
		n := int(uint32(a3))
		if n <= 0 || n > 320 {
			n = 320
		}
		evMu.Lock()
		if len(rep.JsApiEvents) < 32 {
			rep.JsApiEvents = append(rep.JsApiEvents, jsApiEvent{
				Kind: "jsapi",
				App:  readCString(a0, 64),
				API:  readCString(a1, 64),
				Data: readCString(a2, n),
			})
		}
		evMu.Unlock()
		return 0
	})
	evtCB := syscall.NewCallback(func(a0, a1, a2, a3 uintptr) uintptr {
		n := int(uint32(a3))
		if n <= 0 || n > 320 {
			n = 320
		}
		evMu.Lock()
		if len(rep.JsApiEvents) < 32 {
			rep.JsApiEvents = append(rep.JsApiEvents, jsApiEvent{
				Kind: "event",
				App:  readCString(a0, 64),
				API:  readCString(a1, 64),
				Data: readCString(a2, n),
			})
		}
		evMu.Unlock()
		return 0
	})
	if setJS, ok := readPtr(mgrVT + 5*ptrSize); ok && setJS != 0 {
		syscall.SyscallN(setJS, mgr, jsCB)
	}
	if setEvt, ok := readPtr(mgrVT + 6*ptrSize); ok && setEvt != 0 {
		syscall.SyscallN(setEvt, mgr, evtCB)
	}

	// Give the spawned WeChatAppEx.exe browser ~1.0s to bring up NetworkService & GPU.
	time.Sleep(1000 * time.Millisecond)

	// Optional non-SDK login handshake: CallCommonCommand(svc, "bservice_on_login_finish", 0, payload, len).
	if strings.TrimSpace(loginUin) != "" {
		slot9, ok := readPtr(serviceVTable + uintptr(wxshim.ServiceCallCommonCommandSlot)*ptrSize)
		if !ok || slot9 == 0 {
			return errors.New("读取 browsing service vtable slot 9 (CallCommonCommand) 失败")
		}
		payload, perr := wxshim.BuildLoginFinishPayload(strings.TrimSpace(loginUin), strings.TrimSpace(loginUser))
		if perr != nil {
			return perr
		}
		cmdPtr := cString(wxshim.ServiceCommandLoginFinish, "")
		payPtr := cString(payload, "{}")
		syscall.SyscallN(slot9, service, cmdPtr, uintptr(0), payPtr, uintptr(len(payload)))
		rep.LoginSent = true
		// Wait for OnLoginFinish -> ILinkServiceHost spawn (and optional user-switch relaunch).
		time.Sleep(3500 * time.Millisecond)
	}

	if strings.TrimSpace(appID) == "" {
		rep.Children = countDescendants()
		rep.Verdict = "broker-ready"
		return nil
	}

	launchFn, ok := readPtr(mgrVT + uintptr(wxshim.AppletManagerLaunchSlot)*ptrSize)
	if !ok || launchFn == 0 {
		return fmt.Errorf("manager vtable slot %d 为空", wxshim.AppletManagerLaunchSlot)
	}
	launchCfg, err := wxshim.BuildLaunchConfig(appID, "")
	if err != nil {
		return err
	}
	cfgBuf := append([]byte(nil), launchCfg...)
	held = append(held, cfgBuf)
	appIDPtr := cString(appID, "")

	cbDone := make(chan struct{}, 1)
	cb := syscall.NewCallback(func(cbAppID, cbCode, cbMsg uintptr) uintptr {
		evMu.Lock()
		rep.LaunchFired = true
		rep.LaunchAppID = readCString(cbAppID, 128)
		rep.LaunchCode = int(int32(cbCode))
		rep.LaunchMessage = readCString(cbMsg, 256)
		evMu.Unlock()
		select {
		case cbDone <- struct{}{}:
		default:
		}
		return 0
	})

	ret, _, _ = syscall.SyscallN(launchFn, mgr, appIDPtr,
		uintptr(unsafe.Pointer(&cfgBuf[0])), uintptr(len(cfgBuf)), cb)
	rep.Returned = hex(ret)

	select {
	case <-cbDone:
		rep.Verdict = "broker-launch-callback"
	case <-time.After(4 * time.Second):
		evMu.Lock()
		gotEvents := len(rep.JsApiEvents) > 0 || len(rep.ServiceEvents) > 0
		evMu.Unlock()
		if gotEvents {
			rep.Verdict = "broker-launch-accepted"
		} else {
			rep.Verdict = "broker-launch-timeout"
		}
	}
	rep.Children = countDescendants()
	// Keep sHandlerVtbl / sHandlerObj alive until this function returns.
	_ = sHandlerObj[0]
	_ = sHandlerVtbl[0]
	return nil
}

// deriveProductDir resolves the directory containing runtime\WeChatAppEx.exe from
// the shim DLL path (typically <productDir>\host\wmpf_host_export_x64.dll).
func deriveProductDir(shimPath string) string {
	dir := filepath.Dir(shimPath)
	for _, candidate := range []string{filepath.Dir(dir), dir} {
		if _, err := os.Stat(filepath.Join(candidate, "runtime", "WeChatAppEx.exe")); err == nil {
			return candidate
		}
	}
	return ""
}

// parseSlots turns "5,6" into []int{5, 6}, ignoring blanks and bad input.
func parseSlots(value string) []int {
	var out []int
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			continue
		}
		out = append(out, n)
	}
	return out
}

// launchApplet calls the shim's LaunchProcessAndApplet on the browsing-service
// object. It is factored out because the same call must run immediately after the
// init slots in one process: the slots only post a task, so a separate process
// would find an uninitialised core.
func launchApplet(rep *report, path string, dll, obj uintptr, appID, config string, remote bool) error {
	launch, err := wxhost.InspectHostShim(path)
	if err != nil {
		return fmt.Errorf("InspectHostShim: %w", err)
	}
	var rva string
	for _, symbol := range launch.Symbols {
		if symbol.Name == "LaunchProcessAndApplet" {
			rva = symbol.FuncStart
		}
	}
	if rva == "" {
		return errors.New("静态分析没有给出 LaunchProcessAndApplet 的函数区间")
	}
	var start uint
	if _, err := fmt.Sscanf(rva, "0x%x", &start); err != nil {
		return fmt.Errorf("解析 %q: %w", rva, err)
	}
	rep.SlotRVA = rva
	fn := dll + uintptr(start)
	// LaunchProcessAndApplet(this, app_id, config, has_remote, arg5, arg6).
	// The prologue pushes seven registers and subtracts 0x1a0, so the caller's
	// fifth and sixth arguments land at [rsp+0x200] and [rsp+0x208]; passing only
	// four leaves those slots holding whatever was on the stack and the callee
	// dereferences the garbage. Both are zero on the local path: argument five is
	// only read as r8 when has_remote is true, and argument six becomes rsi which
	// is dereferenced only on that same branch.
	//
	// The app id is an fbstring, not a C string. Its prologue does
	//	movsx r8, byte ptr [rbx+0x17] ; test r8,r8 ; jns inline
	//	mov r8, qword ptr [rbx+8] ; mov rdx, qword ptr [rbx]
	// so a bare char* makes the callee read the byte past our buffer, decide the
	// string is heap-allocated, and dereference the first eight characters as an
	// address. That fault surfaces as 0xC0000409 from the stack cookie.
	appIDPtr := fbString(appID, "{}")
	configPtr := cString(config, "{}")
	remoteFlag := uintptr(0)
	if remote {
		remoteFlag = 1
	}
	before := countChildren()
	ret, _, _ := syscall.SyscallN(fn, obj, appIDPtr, configPtr, remoteFlag,
		uintptr(0), uintptr(0))
	rep.Returned = hex(ret)
	rep.Children = countChildren() - before
	rep.Fields = fieldSnapshot(obj)
	rep.Verdict = "launch-applet-returned"
	return nil
}

// parentRead implements -mode parent-read: the half of the applet protocol the embedder is supposed
// to provide and our host does not.
//
// Why it exists at all is on wxshim.ParentReaderNote; in short, the browser writes its 112-byte
// applet request out on the platform channel and nothing in the shipped shim ever reads that channel
// in our process (its ReadFile IAT slot is never entered, and the only loop that could consume it is
// installed by a vtable slot with no static reference in the image). Everything else in this
// investigation measured the absence; this function is the reader that ends it.
//
// Two shapes:
//
//	-pipe <name>          join an existing channel as its client
//	-pipe <name> -own     create the channel, print the name, wait for a client
//	-host-pid <pid>       find the channel the host owns and read its server end
//
// The third shape is the one that works against a live host. Opening a named pipe
// by name always yields a client end, and the frames a browser writes arrive at
// the server end the host holds, so joining by name attaches to a connection
// nobody writes to. Duplicating the host's server end is the only way in; see
// wxhost.DuplicateServer.
//
// Frames are carved out of the byte stream by the length each declares, because the peer writes a
// long report, a short one and the request back to back and a byte-mode pipe coalesces them.
//
// -reply <hex> answers the first frame byte for byte, and -echo answers it with the frame itself.
// Only a reader never advances the handshake: the browser leaves a pending read on a request nobody
// acknowledges, which is what a frame sitting at ReadDataAvailable=112 for the browser's whole
// lifetime looks like. See wxshim.ParentMintNote for why the answer eventually has to be minted in
// this process rather than captured.
func parentRead(rep *report, name string, own bool, seconds int, replyHex string, echo bool, hostPID uint32) error {
	if name == "" && hostPID == 0 {
		return errors.New("parent-read 需要 -pipe <名字> 或 -host-pid <pid>")
	}
	if name != "" && hostPID != 0 {
		return errors.New("parent-read 的 -pipe 与 -host-pid 只能给一个：一个是按名加入，另一个是按 pid 从宿主复制 server 端")
	}
	if seconds <= 0 {
		seconds = 10
	}
	var reply []byte
	if replyHex != "" {
		parsed, parseErr := parseHexFrame(replyHex)
		if parseErr != nil {
			return parseErr
		}
		// Checked here rather than at send time so a bad literal fails before the pipe is opened.
		if len(parsed) >= 16 {
			if head := uint32(parsed[0]) | uint32(parsed[1])<<8 | uint32(parsed[2])<<16 | uint32(parsed[3])<<24; int(head) != 16 {
				return fmt.Errorf("-reply 帧头是 %d，应当是 16", head)
			}
			if total := uint32(parsed[4]) | uint32(parsed[5])<<8 | uint32(parsed[6])<<16 | uint32(parsed[7])<<24; int(total) != len(parsed) {
				return fmt.Errorf("-reply 声明 %d 字节但实际 %d 字节", total, len(parsed))
			}
		} else {
			return fmt.Errorf("-reply 只有 %d 字节，至少需要 16", len(parsed))
		}
		reply = parsed
	}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)

	var handle windows.Handle
	switch {
	case hostPID != 0:
		// The frames land on the server end the host owns, and the channel does not exist until the
		// shim has finished bring-up, so wait for it rather than assuming it is already there.
		target, findErr := wxshim.WaitParentChannel(hostPID, time.Until(deadline))
		if findErr != nil {
			rep.Verdict = "no-channel"
			return findErr
		}
		rep.Pipe = target.Channel.Name
		dup, dupErr := wxhost.DuplicateServer(target.Channel)
		if dupErr != nil {
			rep.Verdict = "duplicate-failed"
			return dupErr
		}
		handle = dup
		fmt.Fprintf(os.Stderr, "attached %s\n", target.Describe())
	case own:
		utf16, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return fmt.Errorf("UTF16PtrFromString(%q): %w", name, err)
		}
		// Same shape the shim's own channel uses: duplex, byte mode, one instance. The shim opens
		// CreateNamedPipeW with 0x40080003 and a 64 KiB quota on each side.
		handle, err = windows.CreateNamedPipe(utf16,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
			1, 0x10000, 0x10000, 0, nil)
		if err != nil {
			return fmt.Errorf("CreateNamedPipe(%q): %w", name, err)
		}
		rep.Pipe = name
		rep.Verdict = "waiting-for-client"
		emit(*rep, true)
		// ConnectNamedPipe blocks until a client opens; a peer that never arrives must not hang the
		// caller forever, so poll availability before committing to the blocking call.
		for {
			if time.Now().After(deadline) {
				windows.CloseHandle(handle)
				return errors.New("等待客户端超时")
			}
			if connectErr := windows.ConnectNamedPipe(handle, nil); connectErr == nil {
				break
			} else if connectErr == windows.ERROR_PIPE_CONNECTED {
				break
			} else if connectErr != windows.ERROR_PIPE_LISTENING && connectErr != windows.ERROR_NO_DATA {
				windows.CloseHandle(handle)
				return fmt.Errorf("ConnectNamedPipe: %w", connectErr)
			}
			time.Sleep(20 * time.Millisecond)
		}
	default:
		// Joining by name yields a client end. Frames written by the peer arrive at the server end, so
		// this shape only sees traffic on a channel whose other side writes to us — which is what the
		// -own side of a test does, and is why -host-pid exists for a live host.
		if err := waitForPipeName(name, deadline); err != nil {
			return err
		}
		utf16, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return fmt.Errorf("UTF16PtrFromString(%q): %w", name, err)
		}
		handle, err = windows.CreateFile(utf16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			return fmt.Errorf("CreateFile(%q): %w", name, err)
		}
		rep.Pipe = name
	}
	defer windows.CloseHandle(handle)

	reader := wxshim.NewParentReader(0x20000)
	replied := false
	for {
		if time.Now().After(deadline) {
			rep.Verdict = "deadline"
			return nil
		}
		frame, readErr := reader.NextFrame(handle, 0x20000)
		if readErr != nil {
			if wxshim.IsClosedChannel(readErr) {
				// The peer has not connected yet, or connected and closed. Both are "not now", not
				// "never": giving up here is exactly how a missing reader stays invisible. The host's
				// server end is opened with FILE_FLAG_OVERLAPPED, so a synchronous read on it also
				// reports zero bytes instead of blocking, which lands here on every quiet iteration.
				time.Sleep(20 * time.Millisecond)
				continue
			}
			rep.Verdict = "read-error"
			return readErr
		}
		rep.Frames = append(rep.Frames, frame)
		fmt.Fprintf(os.Stderr, "frame %d %s head=%s\n",
			len(rep.Frames), frame.Describe(), headHex(frame.Raw, 32))
		if !replied && (len(reply) > 0 || echo) {
			replied = true
			answer := reply
			if echo {
				answer = frame.Raw
			}
			if sendErr := wxshim.WriteParentFrame(handle, answer); sendErr != nil {
				rep.Verdict = "reply-failed"
				return sendErr
			}
			rep.Replied = len(answer)
			fmt.Fprintf(os.Stderr, "replied %d bytes head=%s\n", len(answer), headHex(answer, 32))
		}
	}
}

// parseHexFrame turns a hex string into frame bytes.
//
// The point of -reply is that the frame has to reach the browser byte for byte: the length fields and
// the handle block inside it are what the receiver validates, so an approximation is dropped silently.
// A hex literal is therefore used rather than anything that could normalise the bytes.
func parseHexFrame(text string) ([]byte, error) {
	clean := make([]byte, 0, len(text))
	for _, r := range text {
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '-' || r == ':':
			continue
		}
		clean = append(clean, byte(r))
	}
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("-reply 的十六进制长度是奇数: %d", len(clean))
	}
	out := make([]byte, len(clean)/2)
	for i := 0; i < len(out); i++ {
		hi, err := hexNibble(clean[i*2])
		if err != nil {
			return nil, err
		}
		lo, err := hexNibble(clean[i*2+1])
		if err != nil {
			return nil, err
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNibble(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("-reply 里有非十六进制字符 %q", string(rune(c)))
}

// headHex renders at most n bytes of raw as hex, so a report line stays readable.
//
// Spelled out instead of calling encoding/hex because this package already declares a function named
// hex (sys_windows.go) and importing the package under that name collides with it.
func headHex(raw []byte, n int) string {
	if len(raw) < n {
		n = len(raw)
	}
	const digits = "0123456789abcdef"
	out := make([]byte, n*2)
	for i := 0; i < n; i++ {
		out[i*2] = digits[raw[i]>>4]
		out[i*2+1] = digits[raw[i]&0x0f]
	}
	return string(out)
}

// waitForPipeName blocks until the named pipe exists, because CreateFile on a pipe that is not there
// yet fails with ERROR_FILE_NOT_FOUND and that is indistinguishable from a typo in the name.
func waitForPipeName(name string, deadline time.Time) error {
	utf16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fmt.Errorf("UTF16PtrFromString(%q): %w", name, err)
	}
	for {
		handle, openErr := windows.CreateFile(utf16, windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, nil, windows.OPEN_EXISTING, 0, 0)
		if openErr == nil {
			windows.CloseHandle(handle)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("管道 %q 在期限内没有出现: %w", name, openErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// held keeps string buffers alive across a slot call: Go's GC would otherwise be
// free to move or drop them while the shim holds the raw pointer.
var held [][]byte

// cString returns a live NUL-terminated buffer holding value, or fallback when
// value is empty. The caller must keep the returned pointer valid for the whole
// native call, which held takes care of.
func cString(value, fallback string) uintptr {
	if value == "" {
		value = fallback
	}
	buf := append([]byte(value), 0)
	held = append(held, buf)
	return uintptr(unsafe.Pointer(&buf[0]))
}

// fbString builds a folly::fbstring holding value and returns its address.
//
// The shim takes app ids as fbstring: a 24-byte object whose last byte records
// the storage category. Zero there means "small", i.e. the characters are inline
// at offset 0, which is what this builds. Anything at or above 0x80 would be read
// as a heap pointer, so the byte is cleared explicitly.
func fbString(value, fallback string) uintptr {
	if value == "" {
		value = fallback
	}
	buf := make([]byte, 24)
	copy(buf, value) // leaves the terminator and the category byte at zero
	held = append(held, buf)
	return uintptr(unsafe.Pointer(&buf[0]))
}

// fieldSnapshot reads the pointer-sized data members of the browsing-service
// object. InitilizeBrowsingCore stores its task at +0x28 and the launcher gate
// checks +0x30 and +0x28, so the fields show whether a task is pending.
func fieldSnapshot(obj uintptr) map[string]string {
	out := map[string]string{}
	for _, off := range []uintptr{0x8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x190, 0x198} {
		if v, ok := readPtr(obj + off); ok {
			out[fmt.Sprintf("0x%x", off)] = hex(v)
		}
	}
	return out
}

// ptrSize is the width of a vtable entry.
var ptrSize = unsafe.Sizeof(uintptr(0))

func emit(rep report, asJSON bool) {
	if asJSON {
		encoded, err := json.Marshal(rep)
		if err != nil {
			fmt.Printf("{\"error\":%q}\n", err.Error())
			return
		}
		os.Stdout.Write(append(encoded, '\n'))
		return
	}
	fmt.Fprintf(os.Stdout, "mode=%s path=%s loaded=%v base=%s obj=%s vtable=%s applet_host=%s verdict=%s error=%s\n",
		rep.Mode, rep.Path, rep.Loaded, rep.ImageBase, rep.Object, rep.VTable, rep.AppletHost, rep.Verdict, rep.Error)
}
