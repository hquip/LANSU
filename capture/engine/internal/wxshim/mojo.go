package wxshim

import "errors"

// MojoCoreStateOffset is where wmpf_host_export_x64.dll keeps the dword that every
// mojo API thunk in the shim tests before it forwards the call:
//
//	mov eax, dword [shim+0x5ccd78]
//	cmp eax, 0x19
//	jb  <slow path>            ; below the floor
//	jmp <real implementation>  ; at or above it, call straight through
//	...
//	test eax, eax / je <abort> ; zero reaches "Mojo has not been initialized"
//
// The value lives in the zero-filled tail of .data and no instruction in .text
// writes it, so nothing a host can call moves it. A process that merely loads the
// shim therefore always sees zero and the launcher aborts before doing any work.
const MojoCoreStateOffset = 0x5CCD78

// MojoCoreReady is the state word the official host carries. Reading it out of a
// live Weixin.exe gives 0x7801000000000000, i.e. 0x178 in the low dword, which
// clears the 0x19 floor with a wide margin.
const MojoCoreReady uint32 = 0x178

// MojoCoreFloor is the smallest dword that makes the thunks forward instead of
// falling into the initialisation complaint.
const MojoCoreFloor uint32 = 0x19

// MojoThunkTableOffset is the first of sixteen slots that follow the readiness
// dword, each holding a code pointer the thunk loads and jumps through:
//
//	mov rax, qword ptr [shim+0x5ccd90]  ; slot 0
//	jmp <forwarding stub>
//
// A live host has all sixteen filled; a freshly loaded shim has all sixteen zero,
// so writing the readiness dword alone moves the failure from "not initialized" to
// an indirect jump through null. Reading the table is therefore how a caller tells
// a usable core from a merely flagged one.
const MojoThunkTableOffset = 0x5CCD80

// MojoThunkSlots is how many code pointers the table holds.
const MojoThunkSlots = 16

// MojoMasterBlockOffset is the static master copy of the whole block: the same
// 0x178 readiness dword followed by the same sixteen relocated code pointers, all
// already fixed up by the loader in every process that maps the shim. A live host's
// active block is byte-identical to it, which is the evidence that the shim does not
// build the table at run time.
//
// Copying it is not enough on its own: the sixteen slots then hold shim-internal
// functions that immediately reach for a core singleton the copy never created, so
// the first call through a slot faults. The singleton is built by the embedder
// initialiser, which is why MojoEmbedderInitOffset exists.
const MojoMasterBlockOffset = 0x59B4D0

// MojoBlockSize is how many bytes the master copy and the active block share.
const MojoBlockSize = 0x178

// MojoEmbedderInitOffset is the shim's own embedder initialiser. It is the single
// caller of the block filler at +0x20ab50, and it is the supported way to make mojo
// usable:
//
//	mov rax, [rcx+0x20]        ; configuration tail
//	movups [shim+0x59b4a8], [rcx]  ; record the config for later readers
//	cmp byte [rcx+1], 1       ; byte 1 == 1 is an explicit refusal
//	je  <int3>
//	...build a core...
//	mov rcx, rax ; call <filler at 0x20ab50>
//
// The configuration is three bytes. Byte one equal to one refuses outright; byte
// zero selects a mode, and byte two is only read when byte zero is zero. All zero
// therefore means "default mode, not refused", and calling it in a bare process
// leaves the readiness dword at 0x178 with all sixteen slots populated.
const MojoEmbedderInitOffset = 0x2235A0

// MojoEmbedderConfigSize is how many configuration bytes the initialiser reads.
const MojoEmbedderConfigSize = 4

// ErrMojoCoreUnsupported reports that the state word can only be seeded on Windows.
var ErrMojoCoreUnsupported = errors.New("WMPF shim 的 mojo 状态字只能在 Windows 上写入")

// MojoCore is the readiness picture of the shim's mojo core as one process sees it.
type MojoCore struct {
	// Address is the absolute address of the state dword.
	Address string `json:"address"`
	// Before is the dword as found.
	Before uint32 `json:"before"`
	// After is the dword after seeding; equal to Before when no write happened.
	After uint32 `json:"after"`
	// Ready reports whether the dword currently clears the floor.
	Ready bool `json:"ready"`
	// Seeded reports whether this call performed the write.
	Seeded bool `json:"seeded"`
	// Slots is how many of the sixteen thunk pointers are filled. A host with the
	// readiness dword set but no slots still dies on the first mojo call, because
	// the thunk jumps through slot zero.
	Slots int `json:"slots_filled"`
	// Usable reports whether both the readiness dword and the thunk table are in
	// place, i.e. whether mojo calls can actually reach an implementation.
	Usable bool `json:"usable"`
	// Note explains the verdict.
	Note string `json:"note"`
}

// usableNote explains what the measured slot count means for a caller.
func usableNote(core MojoCore) string {
	if core.Usable {
		return "mojo 调用可以真正转发，启动器具备运行条件。"
	}
	return "转发时取槽即跳空指针(0xC00000FF)，说明 embedder 初始化没有生效。"
}
