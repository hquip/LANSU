package wxshim

// LaunchAppletStandalone returns only when the calling thread owns the launch
// context's sequence. The predicate that decides it is SequenceGateOffset:
//
//	mov rcx, [rcx+0x18]      ; the context's sequence object
//	call <is-owner>          ; host+0x18, relative-only
//	test al, al
//	jne  <owned>
//	...                      ; not owned
//	xor  esi, esi            ; -> returns 0
//
// and the caller at SequenceCallerOffset branches on that answer:
//
//	test al, 1
//	jne  <inline branch>     ; 0x377ac0, does the work on this thread
//	mov  rcx, rsi
//	add  rcx, 0x20
//	call <get-endpoint>
//	...
//	call <fallback>          ; 0x377d20 -> posts a task through [[ctx]]
//
// On a browser main thread that does not own the sequence the fallback runs, and it
// ends by dispatching through the context's vtable slot 0. For the launcher context
// that slot is a deleting destructor (the 0x1E8-byte deallocator), so the launch
// context is destroyed inside the call, the task it should have posted never runs,
// and LaunchAppletStandalone never returns. Measured with an external tracer:
//
//	ENTER bind -> ENTER tidy-do -> ENTER post-task -> (never LEAVE bind)
//
// and the visible symptom, sampled every two seconds by the harness, is that the
// iLink container at flue+0xDC62DE8 stays null for the whole run.
//
// Forcing the predicate true selects the inline branch and changes all three
// observations at once: bind returns, post-task returns, and the container becomes
// non-null. That is the strongest evidence available that sequence ownership, not a
// missing object, was what stood in the way.
const SequenceGateOffset = 0x386740

// SequenceCallerOffset is the function that consults SequenceGateOffset on the way to
// the launch context's fallback path.
const SequenceCallerOffset = 0x377740

// SequenceOwnerStub is the byte sequence that makes the predicate answer "owned":
//
//	mov eax, 1
//	ret
//
// The predicate is a plain bool-returning function with no side effects on the way in,
// so replacing its entry is enough; there is no prologue state the caller depends on.
var SequenceOwnerStub = []byte{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3}

// SequenceNote explains what forcing the predicate does and does not accomplish.
const SequenceNote = "序列归属门禁：把 shim+0x386740 强制为 1 后，LaunchAppletStandalone 会返回、" +
	"启动请求真正发出（flue+0xDC62DE8 容器由 null 变为有效指针），但仍不会出现 --wmpf-render-type 子进程。"
