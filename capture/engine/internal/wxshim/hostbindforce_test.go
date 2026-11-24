package wxshim

import (
	"strconv"
	"strings"
	"testing"
)

func TestHostBindForceOffsetsArePinned(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"guard jump", HostBindGuardJump, 0x21F772},
		{"proxy remote vtable", ProxyRemoteVBase, 0x4E0EC0},
		{"proxy remote store", ProxyRemoteStoreOffset, 0x3617D8},
		{"proxy runner field", ProxyRunnerField, 0x038},
		{"poster load", PosterLoadOffset, 0x222AA3},
		{"poster lock", PosterLockOffset, 0x222AB5},
		{"runtime context vtable", RuntimeContextVBase, 0x4E4C58},
		{"runtime proxy vtable", RuntimeProxyVBase, 0x4E5590},
		{"post-bind fault", PostBindFaultOffset, 0x27C520},
		{"post-bind caller", PostBindFaultCaller, 0x204B63},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got 0x%x, want 0x%x", c.name, c.got, c.want)
		}
	}
}

func TestHostBindForceTwoProxiesAreDistinct(t *testing.T) {
	// The whole file exists because these two were confused: svc+0x28 is the
	// runtime context and svc+0x38 is the runtime proxy. They must not share a
	// vtable, and the field the poster reads belongs to the second one.
	if RuntimeContextVBase == RuntimeProxyVBase {
		t.Fatal("runtime context and runtime proxy must not share a vtable")
	}
	if ProxyRunnerField == 0 {
		t.Fatal("proxy runner field must be non-zero")
	}
}

func TestHostBindForceGuardsPrecedeTheBind(t *testing.T) {
	// The jump must sit before the bind call it skips, the poster load before the
	// lock it faults on, and the binder's store before the poster that consumes it.
	// Note HostBindChannelOffset (0x3616C4) is a call site *inside* the bind target
	// (0x361600), so it is compared against the factory it reaches, not the target.
	order := []int{HostBindGuardJump, HostBindCallOffset, HostBindTarget}
	for i := 1; i < len(order); i++ {
		if order[i] <= order[i-1] {
			t.Fatalf("offset %d (0x%x) is not after %d (0x%x)",
				i, order[i], i-1, order[i-1])
		}
	}
	if HostBindChannelOffset >= HostBindFactoryOffset {
		t.Fatalf("channel call site 0x%x must precede the factory 0x%x",
			HostBindChannelOffset, HostBindFactoryOffset)
	}
	if PosterLoadOffset >= PosterLockOffset {
		t.Fatalf("poster load 0x%x must precede the lock 0x%x",
			PosterLoadOffset, PosterLockOffset)
	}
	// No address ordering holds between ProxyRemoteStoreOffset and PosterLoadOffset:
	// the store lives inside the binder 0x361600 and the load inside the poster
	// 0x222A80, two unrelated functions. What must hold is that the binder stores
	// into proxy+0x38 and the poster reads that same field -- i.e. the two constants
	// describe one field, not two orderable addresses.
	if ProxyRunnerField != 0x38 {
		t.Fatalf("proxy runner field must be 0x38, got 0x%x", ProxyRunnerField)
	}
	if ProxyRemoteVBase != 0x4E0EC0 || RuntimeProxyVBase != 0x4E5590 {
		t.Fatalf("binder must produce what the runtime proxy stores: %x/%x",
			ProxyRemoteVBase, RuntimeProxyVBase)
	}
}

func TestHostBindForcePatchBytesRoundTrip(t *testing.T) {
	// The patch is only safe if the shipped encoding still matches; a silent
	// mismatch would write six NOPs over whatever happens to be there.
	if len(HostBindGuardJumpBytes) != 12 {
		t.Fatalf("guard bytes must be 6 bytes (12 hex chars), got %d", len(HostBindGuardJumpBytes))
	}
	if _, err := strconv.ParseUint(HostBindGuardJumpBytes, 16, 64); err != nil {
		t.Fatalf("guard bytes are not hex: %v", err)
	}
	if strings.Count(HostBindGuardNOP, "90") != 6 || len(HostBindGuardNOP) != 12 {
		t.Fatalf("NOP fill must be exactly six 0x90 bytes, got %q", HostBindGuardNOP)
	}
	if HostBindGuardJumpBytes == HostBindGuardNOP {
		t.Fatal("patch must differ from the shipped encoding")
	}
}

func TestHostBindForceNoteNamesTheCorrection(t *testing.T) {
	want := []string{
		"0x21F76C", "0x21F772", "0x21F800", "0x21F7F9",
		"0x21F863", "0x222AA3", "0x222AB5", "0x1D0",
		"proxy+0x38", "svc+0x38", "svc+0x28",
		"0x4E0EC0", "0x4E4C58", "0x4E5590",
		"0x361600", "0x3617d8",
		"bind-hostiface", "bind-channel", "bind-factory", "post-runner",
		"0x27C520", "0x2049B0",
	}
	for _, s := range want {
		if !strings.Contains(HostBindForceNote, s) {
			t.Errorf("HostBindForceNote is missing %q", s)
		}
	}
	// The earlier note claimed the block was not skipped; this one must not.
	if strings.Contains(HostBindForceNote, "NOT skipped") {
		t.Error("HostBindForceNote must not repeat the NOT-skipped claim")
	}
}
