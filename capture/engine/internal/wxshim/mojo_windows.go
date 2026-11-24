//go:build windows

package wxshim

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// InitMojoCore runs the shim's own embedder initialiser, which is what a real host
// does and the only path that leaves mojo genuinely usable.
//
// Copying the static master block fills the sixteen forwarding pointers, but those
// point at shim-internal functions that immediately reach for a core singleton the
// copy never created, so the first call through a slot still faults. The initialiser
// builds that singleton and then calls the block filler itself:
//
//	mov rax, [rcx+0x20]             ; configuration tail (0x28 bytes total)
//	cmp byte [rcx+1], 1             ; byte 1 == 1 refuses outright
//	je  <int3>
//	...build a core...
//	mov rcx, rax ; call <filler>
//
// The buffer is sized to MojoBrokerConfigSize (0x28 bytes) so 0x2235C2 never reads
// past the allocation. Note that byte 0 == 0 creates a non-broker ipcz node; prefer
// letting GetBrowsingService's task_thread (0x1B1CD0) initialise Mojo as broker, or
// call InitMojoBroker explicitly.
//
// `image` is the module handle returned by LoadLibrary.
func InitMojoCore(image uintptr) (MojoCore, error) {
	var core MojoCore
	if image == 0 {
		return core, fmt.Errorf("shim 未加载")
	}
	size := MojoBrokerConfigSize
	if MojoEmbedderConfigSize > size {
		size = MojoEmbedderConfigSize
	}
	config := make([]byte, size)
	syscall.SyscallN(image+MojoEmbedderInitOffset, uintptr(unsafe.Pointer(&config[0])))
	// Rather than trust the call to have reported anything, read the block back: the
	// readiness dword and the slot count are the two facts a caller depends on.
	return MojoCoreState(image)
}

// InitMojoBroker invokes 0x2235A0 with the exact 0x28-byte broker Configuration that
// WmpfBrowsingService's task_thread (0x1B1CE9..0x1B1D24) passes:
//
//	+0x00: is_broker_process = 1
//	+0x08: 0x000f4240
//	+0x10: 0x08000000
//	+0x18: 0x40000000
func InitMojoBroker(image uintptr) (MojoCore, error) {
	var core MojoCore
	if image == 0 {
		return core, fmt.Errorf("shim 未加载")
	}
	config := make([]byte, MojoBrokerConfigSize)
	config[0] = 1
	binary.LittleEndian.PutUint64(config[0x08:0x10], 0xf4240)
	binary.LittleEndian.PutUint64(config[0x10:0x18], 0x8000000)
	binary.LittleEndian.PutUint64(config[0x18:0x20], 0x40000000)
	syscall.SyscallN(image+MojoEmbedderInitOffset, uintptr(unsafe.Pointer(&config[0])))
	return MojoCoreState(image)
}

// WaitBrokerReady waits for GetBrowsingService's task_thread (0x1B1CD0) to finish
// initialising Mojo as a broker node and installing ScopedIPCSupport at svc+0x30.
func WaitBrokerReady(image, service uintptr, timeout time.Duration) (MojoCore, uint64, error) {
	if image == 0 || service == 0 {
		return MojoCore{}, 0, fmt.Errorf("shim 或 browsing service 为空")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		core, err := MojoCoreState(image)
		ipczNode, _ := readUint64(image + IpczNodeGlobalOffset)
		ipcSupport, _ := readUint64(service + ServiceIPCSupportField)
		if err == nil && core.Usable && ipczNode != 0 && ipcSupport != 0 {
			return core, ipczNode, nil
		}
		if time.Now().After(deadline) {
			return core, ipczNode, fmt.Errorf("等待 task_thread 初始化 broker mojo 超时 (mojo=0x%x slots=%d ipcz=0x%x svc+0x30=0x%x)",
				core.After, core.Slots, ipczNode, ipcSupport)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// FillMojoBlock copies the shim's static master block over the active one.
//
// This is the memcpy the embedder initialiser performs as its last step, exposed on
// its own for diagnosis. It fills the readiness dword and all sixteen forwarding
// pointers, but it does not create the core singleton those pointers reach for, so a
// call through a slot still faults afterwards. Prefer InitMojoCore.
//
// `image` is the module handle returned by LoadLibrary.
func FillMojoBlock(image uintptr) (MojoCore, error) {
	var core MojoCore
	if image == 0 {
		return core, fmt.Errorf("shim 未加载")
	}
	source := image + MojoMasterBlockOffset
	master := make([]byte, MojoBlockSize)
	if err := readBytes(source, master); err != nil {
		return core, fmt.Errorf("读取 mojo 母本 @0x%x: %w", source, err)
	}
	if err := writeBytes(image+MojoCoreStateOffset, master); err != nil {
		return core, fmt.Errorf("写入 mojo 块: %w", err)
	}
	return MojoCoreState(image)
}

// SeedMojoCore makes the shim's mojo thunks forward instead of aborting.
//
// Every thunk in wmpf_host_export_x64.dll begins by loading a dword at
// shim+MojoCoreStateOffset and comparing it against 0x19. Zero reaches a branch
// that logs "Mojo has not been initialized" and executes int3. Nothing in the
// shim's .text ever writes that dword, so a host that only loads the shim can
// never call the launcher. Writing the value the official host carries is
// therefore a prerequisite, not an optimisation: without it the launcher aborts
// before it reads any of its arguments.
//
// The dword alone is not enough to make a call work: the thunks then load a pointer
// from the table beside it and jump through it, so a zero slot turns the abort into an
// indirect jump through null. This function therefore runs the shim's embedder
// initialiser, which fills the whole block and creates the singleton behind it.
//
// `image` is the module handle returned by LoadLibrary.
func SeedMojoCore(image uintptr, force bool) (MojoCore, error) {
	var core MojoCore
	if image == 0 {
		return core, fmt.Errorf("shim 未加载")
	}
	address := image + MojoCoreStateOffset
	core.Address = hex(address)

	before, err := readUint32(address)
	if err != nil {
		return core, fmt.Errorf("读取 mojo 状态字 @%s: %w", core.Address, err)
	}
	core.Before = before
	core.After = before
	core.Ready = before >= MojoCoreFloor
	core.Slots = countThunkSlots(image)
	core.Usable = core.Ready && core.Slots > 0
	if core.Ready && !force {
		core.Note = fmt.Sprintf("mojo 状态字已就绪(0x%x ≥ 0x%x)，thunk 表 %d/%d：%s",
			before, MojoCoreFloor, core.Slots, MojoThunkSlots, usableNote(core))
		return core, nil
	}

	// The embedder initialiser is the supported path: it fills the block from the
	// shim's own master copy and creates the core singleton the slots call into.
	if _, err := InitMojoCore(image); err != nil {
		return core, err
	}
	after, err := readUint32(address)
	if err != nil {
		return core, fmt.Errorf("回读 mojo 状态字 @%s: %w", core.Address, err)
	}
	core.After = after
	core.Ready = after >= MojoCoreFloor
	core.Seeded = after != before
	// Read the table back rather than assuming the initialiser filled it.
	core.Slots = countThunkSlots(image)
	core.Usable = core.Ready && core.Slots > 0
	core.Note = fmt.Sprintf("mojo 初始化 0x%x → 0x%x（调用 shim 自带 embedder 初始化 +0x%x）："+
		"thunk 表 %d/%d，%s", before, after, MojoEmbedderInitOffset,
		core.Slots, MojoThunkSlots, usableNote(core))
	return core, nil
}

// usableNote explains what the measured slot count means for a caller.
func usableNote(core MojoCore) string {
	if core.Usable {
		return "mojo 调用可以真正转发，启动器具备运行条件。"
	}
	return "转发时取槽即跳空指针(0xC00000FF)，说明 embedder 初始化没有生效。"
}

// countThunkSlots counts how many of the sixteen forwarding pointers are filled.
func countThunkSlots(image uintptr) int {
	filled := 0
	for index := 0; index < MojoThunkSlots; index++ {
		value, err := readUint64(image + MojoThunkTableOffset + uintptr(index)*8)
		if err != nil {
			return filled
		}
		if value != 0 {
			filled++
		}
	}
	return filled
}

// MojoCoreState reports the shim's mojo readiness without modifying it.
func MojoCoreState(image uintptr) (MojoCore, error) {
	var core MojoCore
	if image == 0 {
		return core, fmt.Errorf("shim 未加载")
	}
	address := image + MojoCoreStateOffset
	core.Address = hex(address)
	value, err := readUint32(address)
	if err != nil {
		return core, fmt.Errorf("读取 mojo 状态字 @%s: %w", core.Address, err)
	}
	core.Before = value
	core.After = value
	core.Ready = value >= MojoCoreFloor
	core.Slots = countThunkSlots(image)
	core.Usable = core.Ready && core.Slots > 0
	if core.Ready {
		core.Note = fmt.Sprintf("0x%x ≥ 0x%x，thunk 表 %d/%d：%s", value, MojoCoreFloor,
			core.Slots, MojoThunkSlots, usableNote(core))
	} else {
		core.Note = fmt.Sprintf("0x%x < 0x%x：任何启动器调用都会走 "+
			"\"Mojo has not been initialized\" 的 int3。", value, MojoCoreFloor)
	}
	return core, nil
}

// readUint32 reads one dword, reporting a failure instead of faulting, because a
// raw dereference of a stale address takes the whole process down.
func readUint32(addr uintptr) (uint32, error) {
	var out uint32
	var read uintptr
	size := unsafe.Sizeof(out)
	err := windows.ReadProcessMemory(windows.CurrentProcess(),
		addr, (*byte)(unsafe.Pointer(&out)), size, &read)
	if err != nil {
		return 0, err
	}
	if read != size {
		return 0, syscall.EINVAL
	}
	return out, nil
}

// readUint64 reads one qword through the same guarded path as readUint32.
func readUint64(addr uintptr) (uint64, error) {
	var out uint64
	var read uintptr
	size := unsafe.Sizeof(out)
	err := windows.ReadProcessMemory(windows.CurrentProcess(),
		addr, (*byte)(unsafe.Pointer(&out)), size, &read)
	if err != nil {
		return 0, err
	}
	if read != size {
		return 0, syscall.EINVAL
	}
	return out, nil
}

// writeUint32 stores one dword through the same access path as readUint32, so a
// read-only page reports an error instead of faulting the process.
func writeUint32(addr uintptr, value uint32) error {
	var written uintptr
	size := unsafe.Sizeof(value)
	return windows.WriteProcessMemory(windows.CurrentProcess(),
		addr, (*byte)(unsafe.Pointer(&value)), size, &written)
}

// readBytes reads a block through the same guarded path, so a stale base reports an
// error instead of faulting.
func readBytes(addr uintptr, out []byte) error {
	if len(out) == 0 {
		return nil
	}
	var read uintptr
	size := uintptr(len(out))
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), addr, &out[0],
		size, &read); err != nil {
		return err
	}
	if read != size {
		return syscall.EINVAL
	}
	return nil
}

// writeBytes stores a block through the same guarded path.
func writeBytes(addr uintptr, in []byte) error {
	if len(in) == 0 {
		return nil
	}
	var written uintptr
	size := uintptr(len(in))
	if err := windows.WriteProcessMemory(windows.CurrentProcess(), addr, &in[0],
		size, &written); err != nil {
		return err
	}
	if written != size {
		return syscall.EINVAL
	}
	return nil
}
