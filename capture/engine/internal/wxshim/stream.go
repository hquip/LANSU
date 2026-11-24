package wxshim

// The shipped client's outbound command stream, measured rather than inferred.
//
// commands.go lists every id the applet command object *can* send (35 live slots of the 39-slot
// vtable at shim+0x4DEE00). Knowing what it can send does not say what it does send, and the
// difference turned out to be the whole remaining gap: our host had only ever sent slot 10.
//
// cmdstream.py hooks the single assembler every sender funnels through (shim+0x204E00, id already
// in edx) inside Weixin.exe and records the stream while the client rebuilds its browser after a
// kill. The command object contributes three messages, in this order:
//
//	4.8s  0x5A03EDBA 0x1A7C12A1 x6 0x4E438468 0x70FB7894      (other senders, pre-browser)
//	5.9s  0x1D967E29                                          <- slot 19, once
//	5.9s  0x0F0D07A3 0x5FCBFB22 x3                           <- slot 27
//	10.0s 0x159A4300 x48 -> x121                              <- slot 29, JS delivery
//
// Slot 29 is the JS delivery that makes RenderProcessHostImpl::Init (flue+0x29D3700) run; slot 19
// precedes it and is the only candidate for "create the webview that delivery addresses". Sending
// slot 29 alone is what the harness has been doing, and it reports success while the browser never
// sees the id -- because the webview id it targets does not exist in our browser yet.
//
// Two traps found while measuring:
//   - Slot 19 does not take four arguments. Its caller 0x368C28 sets edx, r8d, r9 plus three stack
//     slots ([rsp+0x20] from a caller field, [rsp+0x28]=r13, [rsp+0x30]=edi), and the callee reads
//     [rsp+0x150]/[rsp+0x158] for a pointer and an int. Calling it with four arguments never
//     returns: it walks into 0xFDD40 with a zeroed fbstring whose category byte 0 means "inline
//     string" with a garbage length.
//   - The ids also appear in the shim's *receive* dispatch (0x1048F7 / 0x1049E5 sit in `cmp eax,
//     imm32` sequences with no .pdata owner), so attributing an id to a sender by scanning
//     `mov edx, imm32` alone conflates the two directions.
const CommandStreamNote = "measured outbound command stream (cmdstream.py, shim+0x204E00): the applet " +
	"command object sends slot 19 (0x1D967E29) once and then slot 29 (0x159A4300) 121 times when " +
	"the client rebuilds its browser, plus slot 27 (0x0F0D07A3) and slot 30 (0x5FCBFB22) three " +
	"times. Our host has only ever sent slot 10 (0x4AB78011), whose handler replies with a fixed " +
	"code and does nothing else. Slot 19 must precede slot 29 because 29 addresses a webview id: " +
	"delivering JS to a webview that does not exist reports success and changes nothing, which is " +
	"indistinguishable from a dead transport. Slot 19 also does not take four arguments -- its " +
	"caller 0x368C28 passes three stack slots and the callee reads a pointer at [rsp+0x150] and an " +
	"int at [rsp+0x158], so a four-argument call into 0xFDD40 with a zeroed fbstring never returns. " +
	"CORRECTION from bisect29.py, which hooks the whole chain and was first validated against the " +
	"shipped client: there, inbound work reaching the command object shows assemble=1 and send=1 " +
	"while its own 0x105F00 entry counter stays 0. So 0x105F00 is not the sender the shipped " +
	"client uses -- 0x159A4300 arrives at assembly 0x204E00 and leaves through 0x202F70 along some " +
	"other path, and calling 0x105F00 by hand exercises a function the real host never enters. " +
	"Counting a slot's own entry point therefore cannot establish that a frame was produced; only " +
	"assemble/send can. On our host all four counters read zero even for the hand-made call, which " +
	"means the earlier reading of 'slot 29 succeeded, transport swallowed it' was never measured " +
	"at the sending layers at all."

// CommandStreamID pairs a message id the shipped client actually emitted with the slot that owns it
// and the number of times it appeared in one browser-rebuild window.
type CommandStreamID struct {
	MsgID uint32
	Slot  int
	Count int
}

// CommandStream is the measured stream from one rebuild, gaps in time collapsed. Slots are filled
// from CommandTable, not guessed: every id here also appears there.
var CommandStream = []CommandStreamID{
	{MsgID: 0x1D967E29, Slot: 19, Count: 1},
	{MsgID: 0x0F0D07A3, Slot: 27, Count: 2},
	{MsgID: 0x5FCBFB22, Slot: 0, Count: 3}, // no table slot: sent by a caller outside the command object
	{MsgID: 0x159A4300, Slot: 29, Count: 121},
}
