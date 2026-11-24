package wxshim

// The launch send takes four arguments.
//
//	0x1035C0(this, app_id, options, callback_slot)
//
//	this          the command object the applet host keeps at host+0x48
//	app_id        folly::fbstring, appended to the request at 0x103681
//	options       folly::fbstring, appended to the request at 0x1036CF
//	callback_slot storage holding the reply callback, moved out at 0x103718
//
// Both strings go through the same helper (0xFDD40), which is just "append a
// folly::fbstring to an assembled mojo message":
//
//	0xfdd6a cmp byte [rcx+0x17],0 / js 0xfdd83   ; the +0x17 category byte
//
// 0x35D9A0 (LaunchAppletStandalone) is one of only two callers of the send; it
// forwards its own r8 untouched as options, and the manager's task body
// (0x2415B0) calls 0x35D9A0 without setting r8 at all:
//
//	0x2415cc mov rcx,[rcx+0x18]   ; manager+0x18 = applet host
//	0x2415e9 mov rdx,rdi          ; app_id
//	0x2415ec call 0x35d9a0        ; r8 and the rest are inherited
//
// so a task body invoked with r8 = 0 hands 0xFDD40 a null fbstring pointer and
// faults at 0xFDD6A with rcx = 0. That reads as "the shim is broken" but is
// really "the caller passed no options"; an empty fbstring is the honest value
// and moves the execution well past that point.
//
// The fourth argument is not a mojo remote. It is a base::OnceCallback, i.e.
// {+0 = BindState carrier, +8 = polymorphic invoke thunk}, which the send wraps
// in the 0x10 holder it allocates and hands to the dispatcher as the reply
// handler:
//
//	0x103710 mov ecx,0x10 / call 0x46f040        ; new(0x10)
//	0x103718 mov rax,[rsi] / mov qword [rsi],0   ; move the callback out
//	0x103722 lea rcx,[0x4defb0] / mov [rbx],rcx  ; holder vtable
//	0x10372c mov [rbx+8],rax                     ; holder+8 = the callback
//	0x103748 mov rcx,[rdi+8]                     ; the receiver
//	0x103759 call 0x203090                       ; dispatcher
//	0x103761 call 0x2048b0
//	0x103766 mov rcx,rsi / call 0x1efba0         ; release the callback slot
//	0x103785 add rsp,0xd0 / pop x7 / ret         ; the send ends at 0x103797
//
// When the reply arrives the dispatcher runs holder vtable slot 2, which is
// 0x103830 -- the ordinary OnceCallback::Run shape, so rcx carries the callback
// back out and the args follow it:
//
//	0x103830 mov rdi,rdx / mov rsi,rcx / call 0x205750   ; unpack the reply
//	0x10390a mov rcx,[rsi+8] / test rcx,rcx / je 0x103943
//	0x103925 mov rax,[rcx+8]                     ; the invoke thunk
//	0x103933 call qword ptr [shim+0x58a5a8]      ; MSVC CFG indirect dispatch
//
// so [callback+8] has to be a real code address. Passing the 0x1F8 remote bound
// at host+0x28 cannot work on any process: it is an ordinary mojo remote whose
// +8 is empty (measured 0 on Weixin.exe 16484), so the reply path loads 0 and
// jumps to 0. Measured: with that remote in the slot the send returned and the
// process died at pc=0x0 with rax=0 in the reply frame; with a callback whose +8
// is a stub the whole chain returns normally and remote-write reports ret=0x1.
const LaunchSendNote = "0x1035C0(this, app_id, options, callback_slot) is the launch send. " +
	"Both strings are appended to the request by 0xFDD40, which reads the folly::fbstring " +
	"category byte at +0x17 (0xFDD6A), so a null string pointer faults there with rcx=0. " +
	"0x35D9A0 forwards its own r8 as options and 0x2415B0 never sets it, which is how a " +
	"caller ends up passing null; an empty fbstring is the honest value. The fourth argument " +
	"is a base::OnceCallback ({+0 = BindState, +8 = invoke thunk}), not a mojo remote: the " +
	"send moves it into a 0x10 holder (vtable shim+0x4DEFB0, [holder+8] = the callback) at " +
	"0x103722, hands message plus holder to 0x203090, and returns at 0x103797. The reply " +
	"side 0x103830 -- holder vtable slot 2 -- then does 0x103925 mov rax,[rcx+8] and 0x103933 " +
	"call [shim+0x58a5a8], so [callback+8] must be code. The 0x1F8 remote bound at host+0x28 " +
	"is not: on Weixin.exe 16484 its [remote+0x08] is 0. Measured with a callback whose +8 is " +
	"a stub, the chain returns with remote-write ret=0x1; measured with that remote in the " +
	"slot, the send returned and the reply frame jumped to 0. What the send cannot do is decide " +
	"which pipe it writes on: it reads the receiver from [host+0x48 + 8] and passes it straight " +
	"to 0x203090, so the channel is whatever that receiver carries at +0xC8. Swapping the receiver " +
	"for the endpoint InitCore's channel uses at svc38+0x88 was tried and is fatal rather than " +
	"wrong: 0x373C40 begins with `add rcx,0x1d0; call 0x24D920`, a sequence guard that expects a " +
	"lock at +0x1D0 and a recorded thread id at +0x1E0. The 0x1F8 remote at host+0x28 has that " +
	"shape and a mojo Report endpoint does not, so the run printed the swap and then died inside " +
	"native code with no FAULT line to show for it. Only the channel inside the receiver is a " +
	"candidate, and that object belongs to a class the launch channel does not."

const (
	// LaunchSendOffset is the four-argument launch send.
	LaunchSendOffset = 0x1035C0
	// LaunchSendAppendAppOffset appends the app id fbstring.
	LaunchSendAppendAppOffset = 0x103681
	// LaunchSendAppendOptionsOffset appends the options fbstring.
	LaunchSendAppendOptionsOffset = 0x1036CF
	// LaunchSendHolderNewOffset allocates the 0x10 reply-callback holder.
	LaunchSendHolderNewOffset = 0x103710
	// LaunchSendHolderVTableOffset is the holder's vtable slot value. Its slot 2
	// is the reply entry, LaunchReplyDispatchOffset.
	LaunchSendHolderVTableOffset = 0x4DEFB0
	// LaunchSendHolderRemoteField is where the moved callback is stored.
	LaunchSendHolderRemoteField = 0x008
	// LaunchSendDispatchOffset is the dispatcher the holder is handed to.
	LaunchSendDispatchOffset = 0x203090
	// LaunchSendDispatchCallOffset is the `call 0x203090` inside the send; the
	// callee lives earlier in the image, so ordering has to be read from the call
	// site and not from the target.
	LaunchSendDispatchCallOffset = 0x103759
	// LaunchSendReturnOffset is where the send restores the stack and returns;
	// nothing after it belongs to this function.
	LaunchSendReturnOffset = 0x103797
	// LaunchReplyDispatchOffset is holder vtable slot 2: the OnceCallback::Run
	// shape that dispatches through the callback's +8.
	LaunchReplyDispatchOffset = 0x103830
	// LaunchReplyCallbackSlot is the callback retrieved from the holder.
	LaunchReplyCallbackSlot = 0x008
	// LaunchReplyTargetField is the field the reply side loads before the CFG
	// call, so it has to hold a code address.
	LaunchReplyTargetField = 0x008
	// LaunchReplyTargetLoadOffset is `mov rax,[rcx+8]` on the reply side.
	LaunchReplyTargetLoadOffset = 0x103925
	// LaunchReplyCfgCallOffset is `call qword ptr [shim+0x58a5a8]`.
	LaunchReplyCfgCallOffset = 0x103933
	// LaunchStandaloneOffset is the caller that forwards r8 as options.
	LaunchStandaloneOffset = 0x35D9A0
	// LaunchStandaloneOpenGuardOffset is `cmp qword [rcx+0x30],0`, the first of
	// the two guards. Either this field or the remote field must be non-null, so
	// a host that has just bound its channel takes this branch and skips the
	// bind below.
	LaunchStandaloneOpenGuardOffset = 0x35D9D0
	// LaunchStandaloneRemoteGuardOffset is `cmp qword [rbx+0x28],0`, the second
	// guard. Both empty is the "remote is invalid" refusal at 0x35DB76.
	LaunchStandaloneRemoteGuardOffset = 0x35D9D7
	// LaunchStandaloneBindOffset fills host+0x48 before the send.
	LaunchStandaloneBindOffset = 0x35D9E6
	// LaunchStandaloneSendOffset is the call into the send.
	LaunchStandaloneSendOffset = 0x35DA0F
	// LaunchProcessAppletSendOffset is the second caller of the send.
	LaunchProcessAppletSendOffset = 0x35E373
	// LaunchOptionsNullFaultOffset is where a null options string faults.
	LaunchOptionsNullFaultOffset = 0xFDD6A
	// AppletHostRemoteField is the bound 0x1F8 remote. It is a mojo remote, so it
	// is not a valid reply callback.
	AppletHostRemoteField = 0x28
)
