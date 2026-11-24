package wxshim

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ForceSequenceOwner rewrites the sequence predicate at image+SequenceGateOffset so it
// always answers "the calling thread owns this context's sequence".
//
// This exists because LaunchAppletStandalone is unusable without it from any thread the
// caller starts itself: the predicate is answered by Chromium's TLS executor lookup, and
// a thread that was not created by the browser's task scheduler has no executor to find.
// The fallback that answer selects destroys the launch context mid-call, so the call
// never returns and nothing is launched. See SequenceGateOffset for the full chain.
//
// The rewrite is confined to image+0x386740 and is six bytes long; callers that only
// want to read the image should not call this.
func ForceSequenceOwner(image uintptr) error {
	addr := image + SequenceGateOffset
	const old = windows.PAGE_EXECUTE_READWRITE
	var prev uint32
	if err := windows.VirtualProtect(addr, uintptr(len(SequenceOwnerStub)), old, &prev); err != nil {
		return err
	}
	defer func() {
		var ignored uint32
		_ = windows.VirtualProtect(addr, uintptr(len(SequenceOwnerStub)), prev, &ignored)
	}()
	var written uintptr
	return windows.WriteProcessMemory(windows.CurrentProcess(), addr,
		(*byte)(unsafe.Pointer(&SequenceOwnerStub[0])), uintptr(len(SequenceOwnerStub)), &written)
}

// SequenceOwnerForced reports whether the predicate currently carries the stub.
func SequenceOwnerForced(image uintptr) bool {
	got := make([]byte, len(SequenceOwnerStub))
	if err := readBytes(image+SequenceGateOffset, got); err != nil {
		return false
	}
	for i, b := range SequenceOwnerStub {
		if got[i] != b {
			return false
		}
	}
	return true
}

// RestoreSequenceGate puts the original predicate bytes back.
func RestoreSequenceGate(image uintptr, original []byte) error {
	if len(original) == 0 {
		return syscall.EINVAL
	}
	addr := image + SequenceGateOffset
	var prev uint32
	if err := windows.VirtualProtect(addr, uintptr(len(original)), windows.PAGE_EXECUTE_READWRITE, &prev); err != nil {
		return err
	}
	defer func() {
		var ignored uint32
		_ = windows.VirtualProtect(addr, uintptr(len(original)), prev, &ignored)
	}()
	var written uintptr
	return windows.WriteProcessMemory(windows.CurrentProcess(), addr,
		(*byte)(unsafe.Pointer(&original[0])), uintptr(len(original)), &written)
}
