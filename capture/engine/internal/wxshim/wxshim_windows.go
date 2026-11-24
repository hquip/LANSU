//go:build windows

package wxshim

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"lansu/captureengine/internal/wxhost"
)

// slotCount is how many vtable entries to read. The observed table has 11 live
// slots followed by a non-code value, and reading 32 is a cheap upper bound.
const slotCount = 32

// fieldScan is how many qwords of the browsing-service object to report.
const fieldScan = 12

var (
	modkernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procSetDllDirectoryW   = modkernel32.NewProc("SetDllDirectoryW")
	procGetModuleHandleExW = modkernel32.NewProc("GetModuleHandleExW")
	procGetModuleFileNameW = modkernel32.NewProc("GetModuleFileNameW")
)

// getModuleHandleExFlagAddress is GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS (4)
// combined with GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT (2). Using 0x3
// instead makes every lookup fail, which is a mistake worth not repeating.
const getModuleHandleExFlagAddress = 0x00000006

// Inspect loads the shim beside runtimeDir and reports its browsing-service
// object without calling any slot, so it is safe to run inside the daemon.
func Inspect(runtimeDir string) (Probe, error) {
	path := wxhost.FindHostShim(runtimeDir)
	probe := Probe{Path: path}
	if path == "" {
		return probe, fmt.Errorf("运行时目录 %s 里没有 %s", runtimeDir, wxhost.HostShimName)
	}
	// The shim resolves its own dependencies relative to the runtime directory,
	// so point the loader there before touching the file.
	if utf16, err := windows.UTF16PtrFromString(runtimeDir); err == nil {
		procSetDllDirectoryW.Call(uintptr(unsafe.Pointer(utf16)))
	}
	dll, err := windows.LoadLibrary(path)
	if err != nil {
		return probe, fmt.Errorf("LoadLibrary(%s): %w", path, err)
	}
	probe.Loaded = true
	probe.ImageBase = hex(uintptr(dll))
	// A fresh load always shows a zero mojo state word, and that alone is enough
	// to make any launcher call abort, so it belongs in the report.
	if core, coreErr := MojoCoreState(uintptr(dll)); coreErr == nil {
		probe.Mojo = &core
	}

	get, err := windows.GetProcAddress(dll, "GetBrowsingService")
	if err != nil {
		return probe, fmt.Errorf("GetProcAddress(GetBrowsingService): %w", err)
	}
	// GetBrowsingService takes no arguments and returns a pointer. Declaring it
	// as taking arguments is what made earlier rounds believe it faults.
	obj, _, _ := syscall.SyscallN(get)
	probe.Object = hex(obj)
	if obj == 0 {
		probe.Verdict = VerdictNoObject
		probe.Note = "shim 已加载，但 GetBrowsingService 返回空：该单例尚未被 shim 自己的初始化流程建立。"
		return probe, nil
	}
	probe.Verdict = VerdictLoaded

	vtable, ok := readPtr(obj)
	if !ok {
		return probe, fmt.Errorf("读取 vtable 失败 @%s", probe.Object)
	}
	probe.VTable = hex(vtable)
	if uint32(vtable-uintptr(dll)) > 0 {
		probe.VTableRVA = hex(vtable - uintptr(dll))
	}
	for index := 0; index < slotCount; index++ {
		entry, ok := readPtr(vtable + uintptr(index)*uintptr(unsafe.Sizeof(uintptr(0))))
		if !ok {
			break
		}
		if entry == 0 {
			break
		}
		slot := Slot{Index: index, VA: hex(entry)}
		if entry > uintptr(dll) {
			slot.RVA = hex(entry - uintptr(dll))
		}
		slot.Module = moduleOf(entry)
		if slot.Module == "" && index > 0 {
			// The first out-of-module value ends the table.
			break
		}
		probe.Slots = append(probe.Slots, slot)
	}

	probe.Fields = make(map[string]string, fieldScan)
	for index := 0; index < fieldScan; index++ {
		value, ok := readPtr(obj + uintptr(index)*uintptr(unsafe.Sizeof(uintptr(0))))
		if !ok {
			break
		}
		probe.Fields[hex(uintptr(index)*uintptr(unsafe.Sizeof(uintptr(0))))] = hex(value)
	}
	if raw, ok := probe.Fields[hex(fieldAppletHost)]; ok && raw != "0x0" {
		probe.AppletHost = raw
		probe.AppletHostSet = true
		probe.Verdict = VerdictAppletHost
		probe.Note = "browsing-service 对象在 +0x18 上带有 applet host：这是 LaunchAppletStandalone 的合法宿主指针。"
	} else {
		probe.Verdict = VerdictNoAppletHost
		probe.Note = "browsing-service 对象存在但 +0x18 为空：LaunchAppletStandalone 会走 applet host not initialized。"
	}
	return probe, nil
}

// readPtr reads one pointer through ReadProcessMemory. Dereferencing a raw
// address with unsafe.Pointer trips go vet and faults on a bad address, whereas
// this reports the failure.
func readPtr(addr uintptr) (uintptr, bool) {
	var out uintptr
	var read uintptr
	size := unsafe.Sizeof(out)
	err := windows.ReadProcessMemory(windows.CurrentProcess(),
		addr, (*byte)(unsafe.Pointer(&out)), size, &read)
	if err != nil || read != size {
		return 0, false
	}
	return out, true
}

// moduleOf names the module an address belongs to.
func moduleOf(addr uintptr) string {
	var module windows.Handle
	ret, _, _ := procGetModuleHandleExW.Call(
		uintptr(getModuleHandleExFlagAddress),
		addr,
		uintptr(unsafe.Pointer(&module)),
	)
	if ret == 0 || module == 0 {
		return ""
	}
	// GetModuleFileNameW takes the HMODULE directly, so the module name comes
	// back without needing a process handle.
	buf := make([]uint16, windows.MAX_PATH)
	n, _, _ := procGetModuleFileNameW.Call(
		uintptr(module),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if n == 0 {
		return ""
	}
	full := windows.UTF16ToString(buf[:n])
	for i := len(full) - 1; i >= 0; i-- {
		if full[i] == '\\' || full[i] == '/' {
			return full[i+1:]
		}
	}
	return full
}

func hex(v uintptr) string {
	if v == 0 {
		return "0x0"
	}
	return fmt.Sprintf("0x%x", v)
}
