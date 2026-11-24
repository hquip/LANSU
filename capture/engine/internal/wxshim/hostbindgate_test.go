package wxshim

import (
	"strings"
	"testing"
)

func TestHostBindGateAnchorsArePinned(t *testing.T) {
	anchors := []struct {
		name string
		off  int
	}{
		{"gate", HostBindGateOffset},
		{"jump", HostBindGateJumpOffset},
		{"skip-target", HostBindGateSkipTarget},
		{"pack", HostBindPackOffset},
		{"pack-helper", HostBindPackHelper},
		{"empty-slot", HostBindEmptySlotOffset},
		{"empty-slot-helper", HostBindEmptySlotHelper},
		{"move", HostBindMoveOffset},
		{"move-helper", HostBindMoveHelper},
		{"call", HostBindCallOffset},
		{"bind", HostBindTarget},
		{"channel", HostBindChannelOffset},
		{"channel-helper", HostBindChannelHelper},
		{"factory-call", HostBindFactoryOffset},
		{"factory", HostBindFactory},
		{"iface-name", HostBindInterfaceNameOffset},
	}
	for _, a := range anchors {
		if a.off < 0x1000 || a.off >= 0x610000 {
			t.Fatalf("%s (0x%x) is outside the shim image", a.name, a.off)
		}
	}
}

func TestHostBindGateOrderingMatchesTheTrace(t *testing.T) {
	// pack -> move -> gate -> call, and the skip target sits past the bind block.
	order := []struct {
		name string
		off  int
	}{
		{"pack", HostBindPackOffset},
		{"move", HostBindMoveOffset},
		{"gate", HostBindGateOffset},
		{"call", HostBindCallOffset},
	}
	for i := 1; i < len(order); i++ {
		if order[i-1].off >= order[i].off {
			t.Fatalf("%s (0x%x) should come before %s (0x%x)",
				order[i-1].name, order[i-1].off, order[i].name, order[i].off)
		}
	}
	if HostBindGateSkipTarget <= HostBindCallOffset {
		t.Fatalf("the skip target 0x%x must sit past the bind call 0x%x",
			HostBindGateSkipTarget, HostBindCallOffset)
	}
	if HostBindGateJumpOffset <= HostBindGateOffset {
		t.Fatalf("the je at 0x%x must sit after the compare at 0x%x",
			HostBindGateJumpOffset, HostBindGateOffset)
	}
	if HostBindGateInputField != 0x78 {
		t.Fatalf("the guard reads [rsp+0x78], got 0x%x", HostBindGateInputField)
	}
	if HostBindOutField != 0x50 {
		t.Fatalf("the bind writes into host+0x50, got 0x%x", HostBindOutField)
	}
}

func TestHostBindGateEqualsThePairBConnectorField(t *testing.T) {
	// The out parameter of the bind is the same slot the pair dump calls the
	// pair-B connector, so the two files must not drift apart.
	if HostBindOutField != HostPairBConnectorField {
		t.Fatalf("bind out field 0x%x != pair B connector field 0x%x",
			HostBindOutField, HostPairBConnectorField)
	}
	if HostBindProxyHandleField != 0xA8 {
		t.Fatalf("the wrapped invitation is parked at proxy+0xA8, got 0x%x",
			HostBindProxyHandleField)
	}
}

func TestHostBindGateNoteNamesTheSkippedBlockAndTheUpstream(t *testing.T) {
	want := []string{
		"0x21F76C",
		"0x21F772",
		"0x21F800",
		"0x360A80",
		"0x21F714",
		"0x2046E0",
		"0x21F75A",
		"0x21F7F9",
		"0x3616C4",
		"0x36C71E",
		"host+0x50",
		"host+0x58",
		"installed after InitCore",
		"0x21F868",
		"0x360AC6",
		"0x222A80",
		"0x1D0",
		"0x21EE93",
		"0x21EF1E",
		"0x21EED7",
		"proxy+0x38",
	}
	for _, needle := range want {
		if !strings.Contains(HostBindGateNote, needle) {
			t.Fatalf("HostBindGateNote is missing %q", needle)
		}
	}
	// The note exists to stop two specific misreadings.
	if !strings.Contains(HostBindGateNote, "NOT skipped") {
		t.Fatal("HostBindGateNote must say the bind block does run")
	}
	if !strings.Contains(HostBindGateNote, "not the bind and not pair A") {
		t.Fatal("HostBindGateNote must say the fix is not in the bind nor in pair A")
	}
	// The old wording claimed the guard answered zero; that reading was a
	// tooling artefact, so the string must not come back.
	if strings.Contains(HostBindGateNote, "answering honestly") {
		t.Fatal("HostBindGateNote must not repeat 'answering honestly': the guard took the non-zero arm")
	}
}
