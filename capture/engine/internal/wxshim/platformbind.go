package wxshim

// PlatformBindingNote records what four measurements settled about handing the browser a channel
// whose other end the host owns. The short version: the wrap step accepts a cross-process handle,
// the bind step does not, and the factory that bring-up uses cannot produce a transport at all.
//
// # wrap takes a raw handle, bind does not
//
// 0x35E940 is the real entry bring-up uses; it calls 0x24C560 (wrap) and then 0x35EA50 (bind)
// back to back. Called separately against a handle whose far end sits in the browser's process,
// wrap succeeds outright: host+0x30 receives the handle value and host+0x38 receives the runtime
// context that 0x376DD0 falls back to from TLS. Bring-up then skips its own work, because
// 0x35D5DB returns early as soon as host+0x30 is non-null, so the CreateMessagePipe pair at
// 0x35D61D is never built. No fault, and the manager task body still runs.
//
// bind on the same handle faults inside 0x24C600 at the inbound-dispatch site, with the register
// that holds the prospective target equal to zero (rdi=0, "inbound target has no impl"). The value
// it faults on is the handle value itself: 0x12523C is `mov rax,[rdi]; mov rax,[rax]`, i.e. it
// treats holder+0x10 as a C++ object and calls its vtable slot 0. A Win32 HANDLE is not that
// object, so every earlier bind crash was a type error, not a wrong channel, a sequence owner, or
// a timing problem.
//
// # the factory produces no transport
//
// 0x2098A0 is what 0x35D540 calls to make a pair. It does not return handles: each output cell
// receives a heap object whose vtable is shim+0x4E4778 (constructor 0x149510). Feeding one of those
// objects to wrap+bind instead of a bare handle makes bind return normally for the first time -
// host+0x20, +0x28 and +0x48 all come back populated and the task body still fires. But sweeping
// that whole object for a value that answers GetFileType with FILE_TYPE_PIPE finds none, and
// writing a real pipe handle into its slot 0x10 - the slot 0x149537 clears - deadlocks inside
// mutex.cc. So the pair 0x2098A0 builds is an in-process mojo MessagePipe with no OS handle behind
// it, and bring-up cannot be pointed at the browser by giving it different arguments.
//
// # the handle is not in the object graph at all
//
// The shipped client does hold the shared channel: in one session object 131781 has holders
// {Weixin.exe, browser}, handle 0x9C8 on the client side. A breadth-first sweep from the manager,
// browsing service, applet host, remote, command and receiver objects to depth three - over three
// thousand objects, each checked as qword and as dword - never reaches that value. Neither does the
// mojo core: shim+0x5CCD58 is null in the shipped client and in the host alike. Scanning all 693 MB
// of the client's committed memory for the value instead finds 23 qwords, of which 12 are code
// constants inside KERNELBASE, two inside PROPSYS, one inside iertutil, and eight on private pages -
// and those eight are handle-bookkeeping arrays (each surrounded by other small handle values and
// owner pointers), none of them an object whose first field is a vtable. So no Channel or PlatformHandle
// object reachable this way holds it either. The handle therefore lives in mojo's own structures,
// which the WMPF object graph does not expose, so a channel to the browser has to come through the
// invitation path rather than from rewriting a pointer on host+0x20.
const PlatformBindingNote = "Platform binding, measured rather than assumed. " +
	"0x24C560 (wrap) accepts a handle whose far end is in the browser process: host+0x30 takes " +
	"the handle, host+0x38 takes the runtime context, and 0x35D5DB then returns early so the " +
	"CreateMessagePipe pair at 0x35D61D is never built. " +
	"0x35EA50 (bind) faults on the same handle inside 0x24C600, with the target register zero; " +
	"0x12523C is `mov rax,[rdi]; mov rax,[rax]`, so bind treats holder+0x10 as a C++ object and " +
	"calls its vtable slot 0, which makes every earlier bind crash a type error rather than a " +
	"wrong channel or a sequence-owner problem. " +
	"0x2098A0 does not hand out handles: each output cell receives a heap object with vtable " +
	"shim+0x4E4778 (constructor 0x149510), and feeding that object to wrap+bind makes bind " +
	"return normally for the first time, with host+0x20, host+0x28 and host+0x48 all populated. " +
	"But sweeping that object for a FILE_TYPE_PIPE value finds none, and putting a real pipe " +
	"handle into its slot 0x10 - the slot 0x149537 clears - deadlocks inside mutex.cc, so what " +
	"0x2098A0 builds carries no OS transport and bring-up cannot be redirected by changing " +
	"arguments. " +
	"The shipped client does hold the shared channel - one session shows object 131781 held by " +
	"both Weixin.exe and its browser - yet a breadth-first sweep from the manager, service, " +
	"applet host, remote, command and receiver objects to depth three, checking every object as " +
	"qword and as dword, never reaches that handle value, and mojo's core pointer at " +
	"shim+0x5CCD58 is null in the shipped client just as it is in ours. " +
	"Scanning all 693 MB of committed memory for the value finds 23 qwords: 12 are code constants " +
	"in KERNELBASE, two in PROPSYS, one in iertutil, and eight sit on private pages as " +
	"handle-bookkeeping arrays surrounded by other small handle values, none of them an object " +
	"whose first field is a vtable. " +
	"The handle therefore lives in mojo's own structures, which this object graph does not " +
	"expose, so a channel to the browser has to come through the invitation path rather than " +
	"from rewriting a pointer on host+0x20."
