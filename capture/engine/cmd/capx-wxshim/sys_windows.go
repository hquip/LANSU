//go:build windows

package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modkernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procSetDllDirectory  = modkernel32.NewProc("SetDllDirectoryW")
	procCreateToolhelp32 = modkernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32First   = modkernel32.NewProc("Process32FirstW")
	procProcess32Next    = modkernel32.NewProc("Process32NextW")
	procCloseHandle      = modkernel32.NewProc("CloseHandle")
	th32csSnapProcess    = uintptr(0x00000002)
	processEntry32WSize  = uintptr(unsafe.Sizeof(processEntry32W{}))
)

// processEntry32W mirrors PROCESSENTRY32W. Only the fields read here are named;
// the rest keep the struct the size Windows expects.
type processEntry32W struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [windows.MAX_PATH]uint16
}

// readPtr reads one pointer through ReadProcessMemory so a bad address returns
// false instead of faulting the process.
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

// readUint32 reads one 32-bit word safely via ReadProcessMemory.
func readUint32(addr uintptr) (uint32, bool) {
	var out uint32
	var read uintptr
	size := unsafe.Sizeof(out)
	err := windows.ReadProcessMemory(windows.CurrentProcess(),
		addr, (*byte)(unsafe.Pointer(&out)), size, &read)
	if err != nil || read != size {
		return 0, false
	}
	return out, true
}

// readCString copies a NUL-terminated ASCII/UTF-8 string up to maxLen bytes safely.
func readCString(addr uintptr, maxLen int) string {
	if addr < 0x10000 || maxLen <= 0 {
		return ""
	}
	buf := make([]byte, maxLen)
	var got uintptr
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), addr, &buf[0], uintptr(maxLen), &got); err != nil && got == 0 {
		return ""
	}
	n := int(got)
	if n > len(buf) {
		n = len(buf)
	}
	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			return string(buf[:i])
		}
	}
	return string(buf[:n])
}

// attachSelfKillJob places the current process into an anonymous Job Object with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so any WeChatAppEx.exe tree spawned during a
// throwaway run exits cleanly with this process.
func attachSelfKillJob() windows.Handle {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(job)
		return 0
	}
	return job
}

// countDescendants counts all live processes rooted under this PID (including grandchildren
// such as NetworkService and gpu-process under WeChatAppEx.exe).
func countDescendants() int {
	snap, _, _ := procCreateToolhelp32.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == uintptr(syscall.InvalidHandle) {
		return 0
	}
	defer procCloseHandle.Call(snap)
	childrenOf := map[uint32][]uint32{}
	entry := processEntry32W{Size: uint32(processEntry32WSize)}
	ok, _, _ := procProcess32First.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for ok != 0 {
		childrenOf[entry.ParentProcessID] = append(childrenOf[entry.ParentProcessID], entry.ProcessID)
		entry.Size = uint32(processEntry32WSize)
		ok, _, _ = procProcess32Next.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	self := uint32(windows.GetCurrentProcessId())
	queue := append([]uint32(nil), childrenOf[self]...)
	seen := map[uint32]bool{self: true}
	count := 0
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		count++
		queue = append(queue, childrenOf[pid]...)
	}
	return count
}

// countChildren counts processes whose parent is this one, which is how a
// successful launch shows up before the child is reachable any other way.
func countChildren() int {
	snap, _, _ := procCreateToolhelp32.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == uintptr(syscall.InvalidHandle) {
		return 0
	}
	defer procCloseHandle.Call(snap)
	entry := processEntry32W{Size: uint32(processEntry32WSize)}
	self := uint32(windows.GetCurrentProcessId())
	count := 0
	ok, _, _ := procProcess32First.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for ok != 0 {
		if entry.ParentProcessID == self {
			count++
		}
		entry.Size = uint32(processEntry32WSize)
		ok, _, _ = procProcess32Next.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	return count
}

func hex(v uintptr) string {
	if v == 0 {
		return "0x0"
	}
	return "0x" + strconvHex(v)
}

// strconvHex formats without pulling strconv into the hot path.
func strconvHex(v uintptr) string {
	const digits = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v&0xF]
		v >>= 4
	}
	return string(buf[i:])
}
