// Package wxshim loads the WMPF host shim (wmpf_host_export_x64.dll) inside a
// process we control and reports what its browsing-service object looks like.
//
// The shim is the piece the browser cannot replace: static analysis showed it
// owns InitilizeBrowsingCore, InitilizeAppletCore and LaunchProcessAndApplet,
// i.e. it is the code that creates a browser process and hands it a mojo
// channel. Weixin.exe is the only process observed to load it, which is exactly
// why a self-hosted runtime has no applet today.
//
// Runtime evidence for that boundary, taken from a live official tree:
//   - every applet renderer (--wmpf-render-type=5/6/7) has the browser as its
//     parent, never Weixin.exe;
//   - the browser itself loads only ilink_wrapper.dll and ilink2.dll and does
//     not load this shim at all;
//   - a self-hosted browser that fabricates the launch request itself (see
//     internal/wxhost/ilink.js) gets the request accepted and its dispatch slot
//     consumed, but its completion callback never runs, because the peer that
//     would answer lives in the shim's process and not in the browser.
//
// So the remaining work is not another patch of the browser's command path: it
// is giving the shim a live message loop to own, which is what the slot calls
// below are for.
//
// Before any slot call can do work, one more gate has to be opened. Every mojo
// API thunk in the shim loads a dword at shim+MojoCoreStateOffset and compares it
// against 0x19; zero reaches an int3 that logs "Mojo has not been initialized".
// No instruction in the shim writes that dword, and it sits in the zero-filled
// tail of .data, so a host that only loads the shim always sees zero. A live
// official Weixin.exe carries 0x178 there instead. SeedMojoCore writes that value;
// with it in place the launcher runs into its argument contract rather than the
// mojo abort, which is the first point where its parameters can be studied at all.
//
// The dword is only a fast-path flag, not the core itself. Sixteen slots follow it
// at shim+0x5ccd80, each holding a code pointer that the thunks load and jump
// through; in a live host all sixteen are filled and point into the shim, while a
// freshly loaded shim has all sixteen zero. The block is a lazy singleton guarded
// at shim+0x5ccd60 whose initialiser allocates 0x40 bytes and publishes the result
// at shim+0x5ccd58; it lives in the function at rva 0x202430, which has 126
// callers and is the shim's own GetCore. Calling that getter directly in a bare
// process faults on the not-yet-built singleton, so seeding the flag lets the
// launcher reach its arguments but does nothing for the call path behind them.
// Populating the slots therefore requires running the shim's real embedder
// initialisation, which is what mojo::core::Init does in a host that owns a
// message loop.
//
// The launch container is the applet host, not the browsing service. The manager
// singleton at shim+0x5ccf68 keeps it at manager+0x18, and the only builder
// (shim+0x241323) refuses to create it unless shim+0x5cc738's +0x38 field is
// non-null, because that object becomes the host's +8. Browsing service +0x38 is
// written by the browsing-core task shim+0x1b8370, which the two init slots post
// onto the browser's task runner: calling slot 5 and slot 6 from inside a live
// browser is what finally produced both the +0x38 object and the applet host, and
// it is also what moved LaunchAppletStandalone from "kills the process" to
// "returns a value".
//
// The host still needs its own post-construction init, shim+0x35d540, whose single
// caller is the builder itself. It is a straight line and each step is a separate
// decision:
//
//	0x2098a0(0, &h1, &h2)        create a mojo message pipe
//	0x204610(&h1, &h2, 0)        fold h2 into h1's slot, leaving h2 empty
//	0x35e940(host+0x20, &h1, 0)  wrap the handle, then bind the event interface
//
// 0x35e940 is the real entry, not 0x24c560 or 0x35ea50 on their own: it takes the
// wrap path only when the slot it is handed is non-null, and its two branches are
// a wrap plus bind or an unwind. The wrap (0x24c560) stores the handle at
// holder+0x10 = host+0x30 and, crucially, installs the reference-counted context
// derived from its third argument at holder+0x18; passing null there is what
// faulted the first replay attempt. The bind (0x35ea50) returns early when
// host+0x48 is already set and otherwise hands holder+0x10 to 0x24c600, which is
// why host+0x30 has to exist first and why the two fields look mutually
// dependent. The two writes are easy to swap and the difference matters:
//
//	0x24c600 ends with `mov [rsi+8], rbx` where rsi is holder = host+0x20,
//	         so the 0x1F8-byte remote it builds lands at host+0x28;
//	0x35ea50 ends with `mov [rsi+0x28], rbx`, i.e. a 0x10-byte wrapper around
//	         host+8 lands at host+0x48.
//
// LaunchAppletStandalone accepts either field as the remote:
//
//	cmp qword [rcx+0x30],0 / jne proceed
//	cmp qword [rcx+0x28],0 / je  <"remote is invalid">
//
// The official host ends up with +0x30 null and +0x28 non-null, so the bind is the
// step that matters and host+0x30 is only the intermediate the wrap leaves behind.
//
// What host+0x28 must contain is not "a vtable and zeros". Dumping the live
// official remote in full (D:\bwork\hostobj.py reads 0x1F8 bytes) shows a built
// object: +0xd8 a second vtable (shim+0x4e0ea0), +0xe0/+0x188/+0x1a8/+0x1f0 self
// references, +0x160 = 1, +0x1a0 = shim+0x4e4f90, and at +0x1b8/+0x1c0/+0x1c8
// exactly the three code pointers 0x35ea50 passes as stack arguments to
// 0x24c600 -- shim+0x4e9210 / shim+0x102300 / shim+0xfad10, the bound
// AppletEventInterface. A hand-built remote that only carries a vtable has no
// interface to send through, which is why every seeded attempt still ended in
// 0xC00000FF regardless of which fields around it were padded.
//
// What finally closed this off is that the launch request never leaves the shim at
// all, and not because a container field is empty. A native replay of the whole
// bring-up, with a vectored handler installed so the abort could be named, faults at
// shim+0x1D4246 inside a helper at 0x1D4220:
//
//	mov  eax,[rip+idx]          ; 0x5ad0a0, the Chromium TLS slot index
//	mov  rcx,gs:[0x58]
//	mov  rax,[rcx+rax*8]
//	mov  rax,[rax+0x160]        ; the calling thread's task runner
//	test rax,rax / je int3
//	cmp  qword [rax],0 / je int3
//
// That is a Chromium DCHECK wrapper, and it fires because a hand-driven thread owns
// no task runner. Stubbing it just moves the failure to 0x1D44A0, the same template
// against slot +0x168, and there are 84 such helpers across the image. So the shim's
// launch path requires a thread created by Chromium's own threading machinery, which
// only the browser process has.
//
// The shim does start the root browser, and the earlier reading that called it "a
// Mojo parent and nothing more" was wrong on that point. Its import table has two
// process-creation slots -- KERNEL32!CreateProcessW at shim+0x58B660 and
// SHELL32!ShellExecuteExW at shim+0x58BD30 -- and each has exactly one call site:
// shim+0x1C2079 inside the function at 0x1C1B20..0x1C21CC, and shim+0x1C06DA
// elsewhere. The same function carries Chromium's base/process/launch_win.cc file
// path and an "UpdateProcThreadAttribute failed" message, i.e. it is the standard
// Chromium ProcessLauncher, and the shim holds "WeChatAppEx.exe" as UTF-16 at file
// offset 0x4FF440. So the official topology is explained: Weixin.exe loads this shim,
// the shim creates the platform channel and spawns the browser through the inherited
// handle, and only then does the browser own its own ProcessLauncher for children.
//
// Two facts keep the shim from being usable as-is as a self-hosted launcher. Its
// CreateProcessW call site passes lpApplicationName = null and reads the command line
// from a stack slot built earlier in the same function, so it launches whatever
// argument its caller supplied; and that caller is not statically reachable
// (callers.py finds zero E8 callers for 0x1C1B20, so it is reached through a function
// pointer). The function that builds the shim's two endpoint objects (0x11FCA0) stays
// a plain constructor: vtable 0x4E1CB8 at +0, 0x4DEFD0 at +0x10, then an argument
// copy. Handing it a channel yields two valid heap endpoints and zero child
// processes.
//
// The renderer, though, is not the shim's doing: its command line is assembled and
// spawned by the browser from flue.dll's own switch table (see the launcher note
// below). A self-hosted browser is therefore the only possible launcher for applet
// renderers, and what it needs is not the shim but whatever makes its own
// ProcessLauncher accept the request.
//
// Hooking CreateProcessW settles that half of the question, and it corrects the
// reading above in one respect: the self-hosted browser does spawn children, and it
// does so with the full switch set. Right after emit is accepted it launches
//
//	WeChatAppEx.exe --type=utility --utility-sub-type=flue.mojom.ILinkServiceHost
//	  --lang=zh-CN --service-sandbox-type=none --enable-crash-reporter
//	  --wmpf_root_dir=<root> --instance-index=0 --flue-runtime-dir=<runtime>
//	  --product-id=1002 --disable-mojo-broker --field-trial-handle=... --log-level=2
//	  --mojo-platform-channel-handle=<n> /prefetch:14
//
// exactly as the official tree does. A second utility appears because emit asks for
// one, and a control run with emit skipped produces no second utility at all, so the
// request is genuinely being processed. Every child also loads ilink_wrapper.dll and
// ilink2.dll.
//
// What those children never do is talk to the network. Hooking connect, WSAConnect
// and getaddrinfo inside the iLink utilities yields zero calls over a twelve-second
// window, and a full TCP table scan of the tree shows no established connection at
// all -- not even from the network service. Their IlinkContextNoPB is a genuine
// object (vtable at ilink2+0x7ca1e0b8, the IlInkContextDispatcher name string is
// right there at +0x18) but calling Config or GetCloudSession on it never returns,
// which is what an unconfigured context does rather than what a configured one does.
//
// Supplying credentials on disk does not change any of that. A root that is a
// junction onto the live radium tree (so radium\ilink\<hash>\wechat\cloud_account.txt
// with its non-expiring session, psk.key, host, kvcomm, netbridge and tdi are all
// visible under --wmpf_root_dir) produces exactly the same tree as an empty root: two
// iLink utilities, no renderer, no network. So the utility does not provision itself
// from the profile directory; the session has to be pushed into it by an outside
// driver, and inside the utility it can in fact be configured:
// IlinkContextNoPB::Init (65-byte StartConfig), Config, CloudSessionNoPB::Config with
// the 37-byte blob decoded from kTdiKeyCloudSession, then LockToUseCustomAuth, which
// returns a 36-byte custom auth key. The one detail that makes the difference is that
// std::shared_ptr, as these exports return it, holds the object at +0 and the control
// block at +8 -- passing +8 as `this` is what made every earlier attempt block forever.
//
// Pushing that session into the utilities is necessary but not sufficient. The other
// half is thread sequence ownership. shim+0x386740 answers "is this thread the one that
// owns the context's sequence", and the launcher reaches it through
// shim+0x377740 -> 0x36C780. When it answers no, the fallback branch runs, and that
// branch ends by dispatching through the context's vtable slot 0 -- shim+0x4E5590[0]
// is shim+0x222C20, the 0x1E8-byte deleting destructor -- so the launch context is
// destroyed mid-call and LaunchAppletStandalone never returns. Forcing that predicate to
// true selects the inline branch (shim+0x377AC0) instead, and then the same call returns
// its pointer and the iLink container at flue+0xDC62DE8 finally becomes non-null. That
// container being null was the visible symptom of every failed launch so far.
//
// With the sequence forced, the browser does spawn the iLink utilities and the launch
// request does leave, but still no --wmpf-render-type child appears, so the remaining gap
// is downstream of the send and not in the shim's own bring-up.
//
// The last step of that trace is measurable and it is where things actually break. Every
// mojo platform channel Chromium opens is named \Device\NamedPipe\LOCAL\mojo.<pid>.<n>.<r>,
// so hooking NtWriteFile in the browser and asking NtQueryObject for the target name turns
// "did the invitation leave?" into a yes/no. In our host the answer is: it leaves and it
// fails. Each bootstrap frame is 80 bytes and returns 0xC00000B1
// (STATUS_PIPE_DISCONNECTED); in the official browser the same hook sees 112-byte frames
// returning 0. The 80 vs 112 difference is the tell: 112 = 0x70 is the framed message
// header declaring a 0x70-byte payload, and our frames carry the same header with a
// 0x50 payload, i.e. a truncated or different handshake - and the peer is already gone by
// the time it is written. Every failing frame lands within 3 ms of a failed
// CreateProcessW of "{}\runtime\WeChatAppEx.exe" with --product-id=1000: the browser
// expands that path from a product directory it does not have here, so the spawn fails,
// while the channel for it was already created and is written to anyway, which is exactly
// a disconnected pipe. The successful CreateProcessW calls in the same window - the
// network service and the ILinkServiceHost utility - never receive a write at all.
//
// That product-directory reading did not survive a direct test: adding --product-dir, and
// then rewriting both the command line and lpCurrentDirectory of the "{}\runtime" spawn,
// makes those six spawns succeed (and the 0xC00000B1 frames disappear with them), yet no
// renderer appears. The failing frames were never the bootstrap handshake - they were the
// restart path's own invitations going into a channel whose peer had just failed to start.
//
// Two later measurements replaced it, and they are the current boundary:
//
// The channel form decides whether the bootstrap completes at all. flue+0xF0E4A0 wraps the
// parsed platform channel and bails out silently at 0xF0E4EA when [r14+4] is zero, i.e. when
// it was not handed a real message-mode pipe; the mojo endpoint call at 0xF0E544 then never
// happens and the process reaches int 29h (0xC00000FF). An anonymous CreatePipe is exactly
// that case, which is why every run built on one looked like "0x35E940 never returns". With
// the harness's real form - CreateNamedPipeW(ns, 0x40080003 /* MESSAGE|READMODE_MESSAGE|
// WAIT|REJECT_REMOTE */, 0x0E, 1, ...) plus an overlapped CreateFileW client end - the
// sequence getstr -> parse -> mkep -> handoff all return, the host writes its 80-byte
// bootstrap, and answering with the 112-byte invitation is read back (NtReadFile status=0,
// got=112). The browser then stays alive and keeps a full child tree.
//
// With the handshake complete the remaining gap is that nothing ever asks for a renderer.
// Hooking every launch entry in flue.dll shows the browser enters its ProcessLauncher
// (flue+0x2633E90, the formatter that emits both --utility-sub-type= and
// --wmpf-render-type=) exactly twice, for the network service and the ILinkServiceHost
// utility, and never again; the local emitters (0x35D9A0, 0x35DD00, 0x1035C0, 0x203090) are
// never entered at all, so a launch driven from inside the browser is a no-op by
// construction. Meanwhile every child of our tree exits cleanly at t+15.0s with code 0 and
// is respawned, and a per-role TCP scan shows the network service holding zero connections
// in every sample - where the official tree's network service holds established ones. An
// iLink context that never reaches Tencent never learns that an applet may start, which
// accounts for both the utility's clean timeout and the absence of the renderer. Hooking
// getaddrinfo, GetAddrInfoW, WSASocketW, connect, WSAConnect and send inside our network
// service records nothing at all over a 12-second window - not even a socket creation - so
// that idleness is "never asked to connect" rather than "asked and failed".
//
// Later measurement moved the boundary upstream and retired two earlier readings:
//
//   - The gate's return value is not a verdict. flue+0x264E0E0 has exactly one ret, at
//     0x264E47C, immediately after `call 0x3D43580` (operator delete), and the only
//     semantics-bearing slot [rsp+0x68] is written just twice: 0 on the "no login status,
//     dropped" path at 0x264E396 and 0xFF at 0x264E42D. So the observed rv=0x1C is leftover
//     register content from the deallocation. The gate is fire-and-forget: move the request
//     into the sink, dispatch method 0x65 through the container vtable slot 2, unwind.
//
//   - That dispatch reaches a real ILinkService instance, not a fast-fail stub. Reading the
//     container at the dispatch site gives vtable flue+0xBE87400 with slot 2 resolving to
//     flue+0x2C6A730, and the container's +8 and +0x28 are both populated (+0x18 is the
//     0x1BADBAD00 sentinel meaning "unused"). The request therefore does leave.
//
// What the child-process launcher shows is the tightest statement available. flue+0x2633E90
// is the single formatter of both --wmpf-render-type= and --utility-sub-type=, i.e.
// BrowserChildProcessHost's launcher. In our tree it is entered exactly twice, with its
// fourth argument (kept in ebp) equal to 5 and then 6, and returns 0 both times; those two
// calls are the network service and the ILinkServiceHost utility. No CreateProcessW in the
// whole run ever carries --wmpf-render-type=. In the official browser, observed while three
// renderers were alive, the launcher is entered zero times in the same window -- its
// renderers were created earlier, so the function is simply not on that path any more.
// flue+0x28A3620, which the launcher calls with ebp, returns -1 for every input from 0 to
// 15, so it is not a type mapper: the launcher classifies the child by comparing the type
// string against the literal "renderer" at 0x263410E / 0x2634130. Conclusion: our browser
// never asks for a renderer at all. Nothing fails to spawn it; the request is never made.
//
// The requester is the applet host, and the applet host lives only in Weixin.exe. Reading the
// live client (pid 16020) gives manager+0x18 = the host, host+0x28 = the 0x1F8 remote,
// host+0x48 = its wrapper, and host+0x30 = 0; the official browser (pid 22940) has not loaded
// wmpf_host_export_x64.dll at all. The shim is a mojo parent that exists in the client, and
// the browser is only a renderer host it drives.
//
// Making the shim work inside our own browser does reach the state the launcher requires,
// as long as the default wrap+bind path is used. Reading the fields from outside the browser
// after a run gives host+0x28 = the 0x1F8 remote, host+0x48 = its wrapper, host+0x30 = 0 and
// flue+0xDC62DE8 non-null -- the same shape the live client shows. bind is entered once and
// returns, wrap48 (0x102780) is entered and returns, and the wrapper's +8 points back at the
// remote. Earlier "wrap never returns" measurements came from the VIASHIM probe, which called
// 0x35E940 directly instead of letting the normal path run; that variant is the one that
// hangs, and it should not be used as evidence about the normal path.
//
// With the fields in place the sender still sends nothing. shim+0x35D9A0 checks host+0x30 and
// host+0x28, calls bind, loads host+0x48 as the receiver, moves the remote out of the fourth
// argument and tail-calls 0x1035C0; 0x35DD00 is the same shape and tail-jumps to 0x102930,
// which builds a mojo message under interface hash 0x6FB14838 and dispatches on [host+0x48 + 8].
// In our browser the sender is never entered at all: sendprobe sees bind and wrap48 run (so
// the fields do get filled) but 0x35DD00, 0x102930 and 0x202F70 record zero entries. The launch
// therefore completes as a local no-op -- which is consistent with the earlier finding that
// calling the local LaunchProcessAndApplet path in an official browser produces no renderer
// either: the local path is not the way an applet is started.
//
// Seeding the thread TLS slot is still worth doing and is what made VIASHIM stop storming: the
// slot that 0x1D44A0 reads is block+0x168, reachable from the calling thread by reading the TEB
// with a `mov rax, gs:[0x30]; ret` trampoline (NtQueryInformationThread with
// ThreadBasicInformation returns 0xC0000004 here regardless of buffer size). But it is a
// precondition for the direct-call variant, not the missing piece of the normal path.
//
// Loading the shim is safe; *calling* its init slots is not, so a caller that
// wants to try a slot has to do it in a separate process (cmd/capx-wxshim). This
// package keeps the read-only inspection the daemon can run in-process.
//
// The parent side is where the host finally assembles. Every earlier attempt loaded the
// shim *inside* the browser, so both ends of the platform channel lived in the same
// process and the browsing-core task had no live peer. Two standalone scripts settle it:
//
//  1. A plain parent process builds the channel the same way this package does
//     (CreateNamedPipeW with 0x40080003 plus an overlapped CreateFileW client), spawns
//     WeChatAppEx.exe and never injects anything. It receives the browser's 80-byte
//     bootstrap frame and answers with the 112-byte invitation, after which
//     network.mojom.NetworkService and gpu-process run under that parent. So the handshake
//     needs no Frida at all -- the parent is simply playing Weixin.exe's role.
//
//  2. Loading the shim in that same parent and calling the two browsing-service init slots
//     (5 = InitilizeBrowsingCore, 6 = InitilizeAppletCore, and 0x1B8370 behind them) and then
//     pumping messages finally makes [svc+0x38] non-null; on that same run
//     shim+0x241323 constructs the applet host, AppletManager+0x18 becomes non-null, and
//     host+8 equals exactly the [svc+0x38] object. That is the shipped client's layout:
//     host+8 = svc+0x38, host+0x10 = shim+0x5CCF70, host+0x18 = svc+0x28. The field that
//     gates the whole launch path is therefore reachable from a standalone host.
//
// What is still open is host post-init (shim+0x35D540). Run stepwise, 0x2098A0 (create
// channel) and 0x204610 (fold handles) both return cleanly, but 0x35E940 (wrap + bind)
// faults reading address 0x4. A vectored handler puts the faulting instruction exactly:
//
//	shim+0x393F85   mov esi, dword ptr [rcx + 4]
//
// inside shim+0x393DD0..0x3942F1, reached from shim+0x386740 via `mov rcx,[rcx+0x18]`. So
// the sequence-ownership predicate runs with its sequence node null and dereferences
// offset 4 of a null pointer. 0x376DD0 tolerates a null context by falling back to
// 0x1D44A0, and 0x1D44A0 walks TLS index [shim+0x5AD0A0] into block+0x168, so that slot has
// to hold a real node rather than a stand-in: a hand-allocated 0x40-byte object survives
// 0x376DD0 and then faults later inside 0x24C600. The shim installs real nodes from two
// sanctioned places -- 0x1D4500 (reached from 0x385F82 under 0x386620) and 0x1D4540 (inside
// the node constructor 0x1D4280, which also links the node into block+0x160) -- and
// reaching one of those is the next step, not fabricating the node.
//
// Forcing the predicate instead (SequenceOwnerStub) does not get past it either: with
// 0x386740 answering 1 the inline branch at 0x3777B9 runs and execution lands on the
// int3 padding at shim+0x373B8A, i.e. a virtual call through a slot that is still unset.
// The predicate was reporting the truth; the object graph is what is incomplete.
//
// Reading the faulting register file instead of guessing settles what the node must be.
// At the 0x393F85 fault rcx is null even though the TLS context is a real, readable object,
// so the null field is [ctx+0x18] -- the sequence token -- not the context itself. 0x393F70
// uses only two dwords of that token:
//
//	mov esi,[rcx+4]   ; claimed sequence
//	mov edi,[rcx+8]   ; guard flag
//	call 0x1BD4B0     ; current sequence, from TLS via [shim+0x58B780]
//	cmp eax,esi ; sete dl ; and dl,cl ; cmp dl,1 ; je 0x393FDF   ; int3
//
// so the crash branch needs current == claimed AND guard != 0, and the honest answer is
// current == claimed. A token whose claimed sequence cannot be current and whose guard is
// clear therefore makes the predicate answer "not owned" truthfully -- which is the correct
// answer for a parent-side host whose objects were built on the calling thread. With that
// token in place 0x393F85 stops faulting and the tidy path takes its sequence-foreign
// fallback at 0x3777C3 instead of dying.
//
// That fallback needs one more field. 0x1D3FA0 moves the task out of its cell, then does
// [ctx] -> vtable[0] and hands that slot to the mojo forward at [shim+0x58A5A8]; a context
// without a vtable dies on address 0. Seeding shim+0x4E5590 (the vtable the shim's own
// 0x1E8-byte sequencing context carries) moves the fault from 0x1D3FCA to 0x2720D0, i.e.
// the slot is now reached but is not the right callable for this dispatch. So the context's
// vtable is the next field to match against the shipped client rather than to invent.
//
// Two limits are recorded rather than papered over. host+0x28 gets written before bind
// completes, so a failed bring-up leaves host+0x28 non-null while host+0x30 and host+0x48
// stay null -- an intermediate state the shim never produces on its own, and the shipped
// idle client keeps all three null. And the send path 0x1035C0 reached from a launch attempt
// faults at 0x103748 with rcx null, because it expects the remote that only a completed bind
// installs. The predicates and fallbacks on the way to bind are now understood end to end;
// what is missing is the peer that completes bind, not another fabricated field.
//
// Three later probes narrowed that "peer" question without resolving it.
//
// First, the guard's gate variable [shim+0x5AB134] is not broken. It holds -1 as the "key never
// allocated" sentinel, and shim+0x37B100 publishes a real index through
// `lock cmpxchg [0x5AB134],ecx`; the two helper slots it consults are kernel32!TlsGetValue
// ([shim+0x58BB40]) and kernel32!GetCurrentThreadId ([shim+0x58B780]), so the guard reads thread
// state, not any host field. Calling shim+0x24D920 on a zeroed lock with the constructor's own
// argument shape (`guard(lock, NULL)`) returns true, so a zero during bring-up means the lock
// already carries another thread's sequence -- not that the guard cannot ever pass.
//
// Second, skipping only the guard branch at shim+0x373646 (six bytes, `0F 84 89 01 00 00` -> NOPs)
// lets the 0x1F8 remote constructor finish and host+0x28 gets written, which confirms the
// constructor was the abort point. The next fault moves to shim+0x1D44C6 when TLS holds no node
// and to shim+0x1D3FCA when it does: 0x1D3FA0 reads [ctx] as a vtable and jumps slot 0, so the
// TLS context must be a Chromium SequencedTaskRunner rather than an inert struct. Seeding the
// shim's own 0x4E5590 vtable then lands on shim+0x2720D0, a two-byte `mov byte [rcx],1 ; ret`
// stub that treats rcx=4 as an output byte -- so the slot is reached but is not this dispatch's
// callable.
//
// Third, the shim's own installer for that context is 0x3919D0(this, &slot): it takes the current
// thread's task runner from 0x3CF2C0, stores it at [this+0x210] and [this+0x1D8], locks
// [this+0x1D0], and only then calls 0x391B40, which allocates a 0x20-byte node and links it via
// 0x1D4280 so block+0x168 holds the node and block+0x160 the header. Driving it on a zeroed
// scratch object faults at 0x393F00 writing [rcx+0xC], i.e. [this+8] must already be a live shim
// object. The installer is therefore reachable only from inside a fully built browsing object,
// which is why fabricating the TLS context is the wrong direction: the peer that runs the
// installer is the same peer that completes bind.
//
// The fourth probe is the one that moved the needle. Making the token claim the current
// sequence -- the value 0x1BD4B0 answers, i.e. GetCurrentThreadId -- instead of an impossible one
// makes the ownership predicate answer "owned" honestly, on the data side, with no code patched.
// With that, WmpfRuntimeProxy::InitCore (shim+0x21E720) returns instead of aborting, and the proxy
// it takes comes back populated: +0x30, +0x38, +0x40 and +0xa8 all hold real heap pointers where
// the failed runs left them null. So InitCore does build its own platform channel and spawn the
// browser process; what it needed was for the calling thread to be the sequence owner, which is
// exactly the state a real embedder is in.
//
// Two effects follow from that, both measured. The guard branch at shim+0x373646 still has to be
// skipped for the same run to survive its later tidy tasks: without GUARDSKIP the abort returns at
// shim+0x3737D5 even though InitCore already returned, so the guard is on a different object than
// the proxy's. And one more tidy still faults at shim+0x1D3FCA after InitCore returns, with
// [rcx] == 0: our TLS context points at the token (+0x18) but not at an object, and 0x1D3FA0
// needs [ctx] to be an object whose slot 0 it can load before forwarding over mojo
// ([shim+0x58A5A8]). That remaining field is the last thing between this host and a live applet
// launch, and it is a runner object, not a vtable we can pick from the shim at random.
//
// The fifth probe names that runner instead of guessing at it. Reading the shipped client's own
// threads settles the shape: every one of them carries the same binding
//
//	block+0x168 -> holder -> ctx,  ctx[0] = shim+0x4E4C58,  ctx[0][0] = shim+0x386090
//
// measured on five threads of Weixin.exe (TLS index 43), with ctx+0x10 and ctx+0x18 holding two
// refcounted objects and a flag byte at ctx+0x20. 0x386FE0 is what writes that binding: it
// allocates 0x28, runs the base init at 0x1D41D0 (which stamps the shared vtable shim+0x4E4C38 and
// zeroes +8), overrides ctx[0] with shim+0x4E4C58, stores the two refcounted objects at +0x10/+0x18,
// stores the flag at +0x20, bumps the refcount at +8 and returns itself. So the context is a
// "post this task to that runner" binding, and slot 0 is 0x386090 -- a post entry taking
// (rcx=ctx, rdx=?, r8=task slot, r9=?) that moves the task out of r8 and forwards it. Using the
// svc+0x38 vtable (shim+0x4E5590) there was wrong: its slot 0 is a deleting destructor, which is
// why the earlier attempt faulted inside a two-byte "store 1" stub.
//
// Where the runner comes from is the part that cannot be fabricated. 0x386FE0 has exactly one
// caller, 0x3867D0, which is the 0x1F8 runner constructor; that has exactly one caller, 0x25FC90,
// which allocates the 0x1F8, calls the constructor, then inserts the result into a tree at
// this+0x268 and bumps this+0x270; and that has exactly one caller, 0x263A80, which is a thin
// wrapper over it, called once from 0x21D1D0 -- the sequence-manager path that also builds a
// run-loop task runner at this+0x10 and asks 0x387090 for the bound interface afterwards. The
// chain starts at a real SequenceManager, which a bare host does not have: with the vtable filled
// in by hand the next fault is 0x3CEE5D doing `lock xadd dword ptr [rcx], eax` with rcx == 8,
// because the runner's +0x240 sequence table was never populated. Fabricating the binding is
// therefore the same dead end as fabricating the context was, and the honest way through the
// ownership predicate -- the token claiming the current sequence -- is what makes the shim's own
// sequence-manager path reachable at all.
package wxshim

import "errors"

// ErrUnsupported reports that the shim can only be loaded on Windows.
var ErrUnsupported = errors.New("WMPF 宿主 shim 只能在 Windows 上加载")

// Slot is one vtable entry.
type Slot struct {
	Index  int    `json:"index"`
	VA     string `json:"va"`
	RVA    string `json:"rva"`
	Module string `json:"module,omitempty"`
}

// Probe is the read-only picture of a loaded shim.
type Probe struct {
	Path          string            `json:"path"`
	Loaded        bool              `json:"loaded"`
	ImageBase     string            `json:"image_base"`
	Object        string            `json:"browsing_service"`
	VTable        string            `json:"vtable"`
	VTableRVA     string            `json:"vtable_rva"`
	Slots         []Slot            `json:"slots"`
	Fields        map[string]string `json:"fields"`
	AppletHost    string            `json:"applet_host,omitempty"`
	AppletHostSet bool              `json:"applet_host_present"`
	Mojo          *MojoCore         `json:"mojo,omitempty"`
	Verdict       string            `json:"verdict"`
	Note          string            `json:"note"`
}

// fieldAppletHost is the offset inside the browsing-service object that the
// "applet host not initialized" path tests before it calls LaunchAppletStandalone.
const fieldAppletHost = 0x18

// verdicts a caller can branch on.
const (
	// VerdictLoaded means the shim loaded and GetBrowsingService returned an object.
	VerdictLoaded = "browsing-service-available"
	// VerdictNoObject means the shim loaded but the singleton getter returned null.
	VerdictNoObject = "browsing-service-null"
	// VerdictNoAppletHost means the object exists but its applet host slot is null.
	VerdictNoAppletHost = "applet-host-null"
	// VerdictAppletHost means the object carries an applet host worth calling.
	VerdictAppletHost = "applet-host-present"
)
