//go:build windows

package wxshim

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// procCreateToolhelp32 and friends walk the module list of another process. The
	// snapshot API is used instead of EnumProcessModulesEx because the latter needs a
	// LIST_MODULES_ALL flag that is easy to get wrong and reports an empty set when
	// the bitness of caller and target differ.
	procCreateToolhelp32 = modkernel32.NewProc("CreateToolhelp32Snapshot")
	procModule32First    = modkernel32.NewProc("Module32FirstW")
	procModule32Next     = modkernel32.NewProc("Module32NextW")
	procCloseHandle      = modkernel32.NewProc("CloseHandle")
	th32csSnapModule     = uintptr(0x00000008)
	th32csSnapModule32   = uintptr(0x00000010)
)

// ReadImageOffset reads one pointer-sized field at image+off in another process.
//
// The manager and its runner live in a process the caller does not own (the live
// client, a browser we spawned, or the throwaway child capx-wxshim runs in), so the
// only way to tell "this host has a manager that can launch" from "this host has one
// that will refuse" is to read the field from outside. ReadProcessMemory is used
// rather than dereferencing an unsafe pointer because a torn-down object must report
// an error, not fault the reader.
func ReadImageOffset(pid uint32, image, off uintptr) (uintptr, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(handle)
	return readFieldAt(handle, image+off)
}

// readFieldAt is the handle-taking half so a caller reading several fields opens the
// process once.
func readFieldAt(handle windows.Handle, addr uintptr) (uintptr, error) {
	var out uintptr
	var got uintptr
	size := unsafe.Sizeof(out)
	if err := windows.ReadProcessMemory(handle, addr,
		(*byte)(unsafe.Pointer(&out)), size, &got); err != nil {
		return 0, err
	}
	if got != size {
		return 0, errors.New("short read")
	}
	return out, nil
}

// AppletManagerState is what a running host looks like from outside.
type AppletManagerState struct {
	// Manager is the resolved IAppletManagerV3 singleton; zero means the service
	// did not hand one out, which is what a host that never ran browsing-core
	// initialisation shows.
	Manager uintptr
	// Runner is manager+0x10. Non-zero means LaunchApplet will post its task
	// instead of logging "task_runner not init!".
	Runner uintptr
	// Host is manager+0x18, the object the posted task launches through.
	Host uintptr
	// Callback and Event are manager+0x50 and manager+0x58, the two handlers
	// slots 5 and 6 install. A launch with neither set has nowhere to report to.
	Callback uintptr
	Event    uintptr
}

// CanLaunch reports whether the runner gate is open.
func (s AppletManagerState) CanLaunch() bool { return s.Runner != 0 }

// ReadAppletManagerState reads the manager fields out of a live process.
//
// image must be the loaded base of wmpf_host_export_x64.dll in that process, which
// ProcessModuleBase supplies. The singleton is the object AT that image offset, not a
// slot holding a pointer to it: shim+0x2411E0 returns `lea rax,[0x5CCF68]` and the
// first field there is the manager's own vtable. Reading the offset as a slot yields
// the vtable address, which is a plausible-looking pointer that hides the mistake -
// the same class of error as reading a vtable at the wrong base.
func ReadAppletManagerState(pid uint32, image uintptr) (AppletManagerState, error) {
	var out AppletManagerState
	handle, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return out, err
	}
	defer windows.CloseHandle(handle)
	out.Manager = image + AppletManagerSingletonOffset
	if _, err := readFieldAt(handle, out.Manager); err != nil {
		// No vtable where the singleton should be: the shim is loaded but browsing
		// initialisation never ran, so there is no manager to report.
		out.Manager = 0
		return out, err
	}
	for _, field := range []struct {
		off uintptr
		dst *uintptr
	}{
		{AppletManagerRunnerField, &out.Runner},
		{AppletManagerHostField, &out.Host},
		{AppletManagerCallbackField, &out.Callback},
		{AppletManagerEventField, &out.Event},
	} {
		value, readErr := readFieldAt(handle, out.Manager+field.off)
		if readErr != nil {
			// A field the object does not carry is not worth failing the whole probe
			// over: the gate is the runner, everything else is report context.
			continue
		}
		*field.dst = value
	}
	return out, nil
}

// WriteImageOffset stores one pointer-sized value at image+off in another process.
//
// Used to open the runner gate on a host that has a manager but no runner wired up,
// which is the state every host we start reaches: the field is only transplanted from
// a live client's TLS by shim+0x241391, and our threads carry no such entry. The page
// is made writable around the store because a failed write is otherwise
// indistinguishable from a refused one.
func WriteImageOffset(pid uint32, image, off uintptr, value uintptr) error {
	handle, err := windows.OpenProcess(
		windows.PROCESS_VM_READ|windows.PROCESS_VM_WRITE|windows.PROCESS_VM_OPERATION,
		false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	addr := image + off
	size := unsafe.Sizeof(value)
	var old uint32
	if err := windows.VirtualProtectEx(handle, addr, size, windows.PAGE_READWRITE, &old); err != nil {
		return err
	}
	defer func() {
		var ignored uint32
		_ = windows.VirtualProtectEx(handle, addr, size, old, &ignored)
	}()
	var written uintptr
	return windows.WriteProcessMemory(handle, addr,
		(*byte)(unsafe.Pointer(&value)), size, &written)
}

// ProcessModuleBase finds the load address of a module in another process.
//
// The shim's offsets are image offsets, so every read above needs the base, and the
// preferred base (0x180000000) is not where Windows maps it. The Toolhelp32 module
// snapshot is used rather than EnumProcessModulesEx because the latter needs a
// LIST_MODULES_ALL flag that is easy to get wrong and reports an empty set when the
// bitness of the caller and target disagree.
func ProcessModuleBase(pid uint32, module string) (uintptr, error) {
	snap, _, _ := procCreateToolhelp32.Call(th32csSnapModule|th32csSnapModule32, uintptr(pid))
	if snap == 0 || snap == uintptr(syscall.InvalidHandle) {
		return 0, syscall.ESRCH
	}
	defer procCloseHandle.Call(snap)
	var entry moduleEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))
	ok, _, _ := procModule32First.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for ok != 0 {
		name := syscall.UTF16ToString(entry.Module[:])
		if strings.EqualFold(name, module) {
			return entry.Base, nil
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
		ok, _, _ = procModule32Next.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	return 0, syscall.ESRCH
}

// moduleEntry32W mirrors MODULEENTRY32W. Only the fields read here are named; the
// rest keep the layout Windows expects.
type moduleEntry32W struct {
	Size         uint32
	ModuleID     uint32
	ProcessID    uint32
	GlobalUsage  uint32
	ProcessUsage uint32
	Base         uintptr
	BaseSize     uint32
	ModuleHandle uintptr
	Module       [256]uint16
	ExePath      [260]uint16
}
