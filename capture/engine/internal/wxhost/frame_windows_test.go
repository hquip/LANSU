//go:build windows

package wxhost

import (
	"encoding/hex"
	"strings"
	"testing"
)

// officialInvitationHex is the frame a real WMPF parent writes into a freshly created
// platform channel, captured from Weixin.exe. Its header declares 112 bytes and it carries
// 112; keeping those two numbers equal is exactly what validateFrame enforces.
//
// It is called an invitation because that is what the shipped parent is doing at that moment,
// not because the bytes say so. The same layout is what this browser emits for ordinary
// interface traffic as well (see TestShapeDoesNotSeparateInvitationsFromMessages), so nothing
// below may treat "matches this layout" as "is an invitation".
var officialInvitationHex = strings.Join([]string{
	"10000000700000007f9060bd6100000018001400000000005d03000000000000",
	"000000000000000048000000000000000d00000000000000e800000000000000",
	"00000000010000000000000000000000007a0100000100000000000000000000",
	"00000000000000000000000000000000",
}, "")

func decodeInvitation(t *testing.T) []byte {
	t.Helper()
	raw, err := hex.DecodeString(officialInvitationHex)
	if err != nil {
		t.Fatalf("decode official invitation: %v", err)
	}
	return raw
}

func TestOfficialInvitationShape(t *testing.T) {
	raw := decodeInvitation(t)
	if len(raw) != 112 {
		t.Fatalf("official invitation should be 112 bytes, got %d", len(raw))
	}
	if len(officialInvitationHex) != 224 {
		t.Fatalf("hex literal should be 224 characters, got %d", len(officialInvitationHex))
	}
	if got := int(raw[4]) | int(raw[5])<<8; got != 112 {
		t.Fatalf("declared total should be 112, got %d", got)
	}
}

func TestValidateFrameAcceptsOfficialInvitation(t *testing.T) {
	if err := validateFrame(decodeInvitation(t)); err != nil {
		t.Fatalf("validateFrame rejected the official invitation: %v", err)
	}
}

// A one-byte truncation is the failure that cost real time: the frame still starts with the
// right header words, the length in the header still says 112, and the receiver drops it
// without reporting anything back to the writer.
func TestValidateFrameRejectsTruncatedInvitation(t *testing.T) {
	raw := decodeInvitation(t)
	err := validateFrame(raw[:len(raw)-1])
	if err == nil {
		t.Fatal("validateFrame accepted a truncated invitation")
	}
	if !strings.Contains(err.Error(), "declares 112") {
		t.Fatalf("error should name the declared length, got %q", err)
	}
}

func TestValidateFrameRejectsOverlong(t *testing.T) {
	raw := append(decodeInvitation(t), 0x00)
	if err := validateFrame(raw); err == nil {
		t.Fatal("validateFrame accepted a frame longer than its declared length")
	}
}

func TestValidateFrameRejectsShortFrame(t *testing.T) {
	if err := validateFrame([]byte{0x10, 0x00, 0x00}); err == nil {
		t.Fatal("validateFrame accepted a 3-byte frame")
	}
}

func TestValidateFrameRejectsWrongHeaderSize(t *testing.T) {
	bad := decodeInvitation(t)
	bad[0] = 0x20
	if err := validateFrame(bad); err == nil {
		t.Fatal("validateFrame accepted a frame with the wrong header size")
	}
}

// liveParentFrameHex is a real bootstrap frame captured from the WMPF parent in Weixin.exe
// (NtWriteFile on a handle whose NtQueryObject name is
// \Device\NamedPipe\LOCAL\mojo.<pid>.<n>.<r>). It is kept beside the harness frame above
// precisely because the two differ: comparing them is what shows the format is right and the
// remaining differences are per-run instance values.
var liveParentFrameHex = strings.Join([]string{
	"10000000700000007c754a58090000001800140000000000b30b000000000000",
	"000000000000000048000000000000000d000000000000004a01000000000000",
	"00000000010000000000000000000000007e0100000100000000000000000000",
	"00000000000000000000000000000000",
}, "")

// The frame layout is the thing that has to be right; the values inside it are per-process.
// These byte ranges were identical across the live capture and the harness capture, so a
// change in any of them is a regression in how the frame is built rather than in what it
// happens to carry.
func TestInvitationFixedRegionsMatchLiveCapture(t *testing.T) {
	ours := decodeInvitation(t)
	live, err := hex.DecodeString(liveParentFrameHex)
	if err != nil {
		t.Fatalf("decode live capture: %v", err)
	}
	if len(live) != len(ours) {
		t.Fatalf("frame length differs: ours %d, live %d", len(ours), len(live))
	}

	regions := []struct {
		start int
		end   int
		label string
	}{
		{0x00, 0x08, "header size and declared total"},
		{0x10, 0x18, "flags area"},
		{0x20, 0x28, "zero padding"},
		{0x28, 0x30, "payload size"},
		{0x30, 0x38, "payload type"},
		{0x40, 0x48, "flag word"},
		{0x58, 0x70, "tail"},
	}
	for _, r := range regions {
		for i := r.start; i < r.end; i++ {
			if ours[i] != live[i] {
				t.Fatalf("%s differs at offset 0x%02x: ours 0x%02x, live 0x%02x",
					r.label, i, ours[i], live[i])
			}
		}
	}
}

// The differing bytes are all handle values and the channel name hash, both of which change
// per run. Asserting that pins the interpretation: if a future change starts writing some
// other field differently this test stops being satisfied by "it is just handles".
func TestInvitationDiffersOnlyInInstanceValues(t *testing.T) {
	ours := decodeInvitation(t)
	live, err := hex.DecodeString(liveParentFrameHex)
	if err != nil {
		t.Fatalf("decode live capture: %v", err)
	}
	var diff []int
	for i := range ours {
		if ours[i] != live[i] {
			diff = append(diff, i)
		}
	}
	allowed := map[int]bool{
		0x08: true, 0x09: true, 0x0a: true, 0x0b: true, 0x0c: true, // name hash
		0x18: true, 0x19: true, // first duplicated handle
		0x38: true, 0x39: true, // second duplicated handle
		0x50: true, 0x51: true, 0x52: true, 0x54: true, 0x55: true, // trailing id
	}
	for _, i := range diff {
		if !allowed[i] {
			t.Fatalf("unexpected difference at offset 0x%02x: ours 0x%02x, live 0x%02x",
				i, ours[i], live[i])
		}
	}
	if len(diff) == 0 {
		t.Fatal("captures are identical, which cannot happen for per-run handle values")
	}
}

// TestShapeDoesNotSeparateInvitationsFromMessages pins the finding that cost several rounds:
// frame shape carries no semantic claim.
//
// Recording every pipe write of a browser with the launch gate patched produced 65 frames. Their
// lengths were 64, 80, 88, 112, 128, 192, 200, 312 ... and on every one of them offset 0x10 held
// 0x0018 followed by a counter walking 1, 3, 20, 22, 33, offset 0x18 was a per-channel sequence
// and 0x28 / 0x30 were free-varying small counts. The shipped client's own 112-byte invitation
// agrees with this browser's ordinary 64-byte messages on every one of those words. So no
// classifier built here may treat "112 bytes and 18 00 14 00" as "this is the applet request":
// validateFrame checks layout, describeFrame reports numbers, and neither may name a kind.
func TestShapeDoesNotSeparateInvitationsFromMessages(t *testing.T) {
	// A plausible ordinary 64-byte frame using the observed head words only.
	msg := make([]byte, 64)
	msg[0], msg[1], msg[2], msg[3] = 0x10, 0x00, 0x00, 0x00
	msg[4], msg[5], msg[6], msg[7] = 0x40, 0x00, 0x00, 0x00
	msg[0x10], msg[0x11] = 0x18, 0x00 // block length 24, exactly like the invitation
	msg[0x12], msg[0x13] = 0x16, 0x00 // counter, the field that "discriminated" and did not
	msg[0x18] = 0x3a                  // per-channel sequence

	if err := validateFrame(msg); err != nil {
		t.Fatalf("validateFrame rejected a well-formed ordinary frame: %v", err)
	}
	desc := describeFrame(msg)
	for _, forbidden := range []string{"invitation", "request", "kind", "launch"} {
		if strings.Contains(desc, forbidden) {
			t.Fatalf("describeFrame claims a role (%q) that the bytes cannot support: %q", forbidden, desc)
		}
	}
	// The two frames must be indistinguishable by the words a classifier would reach for.
	inv := decodeInvitation(t)
	if msg[0x10] != inv[0x10] || msg[0x11] != inv[0x11] {
		t.Fatal("the block-length word differs, which would make shape a valid discriminator; the recorded data says it is not")
	}
}
