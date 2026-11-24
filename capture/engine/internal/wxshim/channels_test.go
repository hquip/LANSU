package wxshim

import (
	"strings"
	"testing"
)

// The four channel families are easy to confuse because three of them accept the launch send and
// report success. Their vtables are what distinguishes them, so pin the values that were measured
// in one live host: any accidental edit that collapses two constants onto the same address would
// silently turn "I compared the classes" into "I compared a value with itself".
func TestChannelVTableOffsetsStayDistinct(t *testing.T) {
	vals := map[string]uint32{
		"LaunchChannelVTable":       LaunchChannelVTable,
		"LaunchEndpointVTable":      LaunchEndpointVTable,
		"InitCoreConnectorVTable":   InitCoreConnectorVTable,
		"DispatcherSenderVTable":    DispatcherSenderVTable,
		"BrowserRemoteVTable":       BrowserRemoteVTable,
		"HostInterfaceHolderVTable": HostInterfaceHolderVTable,
	}
	seen := map[uint32]string{}
	for name, v := range vals {
		if prev, dup := seen[v]; dup {
			t.Errorf("%s and %s share vtable 0x%x; the probe could no longer tell them apart",
				prev, name, v)
		}
		seen[v] = name
	}
	if got, want := len(seen), len(vals); got != want {
		t.Errorf("distinct vtables = %d, want %d", got, want)
	}
}

// Slots are the second half of the identification: the launch send chain reaches 0x374270 as its
// third hop, and only BrowserRemoteVTable carries that address in that position.
func TestLaunchChainHopsAreDistinct(t *testing.T) {
	chain := map[string]uint32{
		"launcher":   LaunchChannelSendOffset,
		"endpoint":   LaunchEndpointSendOffset,
		"predicate":  DeliveryPredicateOffset,
		"mojo send":  MojoSendOffset,
		"dispatcher": DispatcherSendOffset,
	}
	seen := map[uint32]string{}
	for name, v := range chain {
		if prev, dup := seen[v]; dup {
			t.Errorf("%s and %s share offset 0x%x", prev, name, v)
		}
		seen[v] = name
	}
}

// Two flags sit one byte apart inside the endpoint and mean different things: +0xF8 drops
// immediately, +0xF9 is the sticky result of an earlier 9/0x10. Collapsing them would make the
// probe read the wrong byte.
func TestDeliveryFlagsAreAdjacentButSeparate(t *testing.T) {
	if DeliveryStickyFlagOffset != DeliveryDropFlagOffset+1 {
		t.Fatalf("sticky flag 0x%x is not immediately after drop flag 0x%x",
			DeliveryStickyFlagOffset, DeliveryDropFlagOffset)
	}
}

// The whole point of the note is the trap, so assert it names the trap.
func TestChannelNoteNamesTheTrap(t *testing.T) {
	for _, want := range []string{
		"0x2098A0", "0x4E0E70", "0x4E0F10", "0x4E0DE0", "0x4E0EC0", "result=1", "0x209970",
	} {
		if !strings.Contains(ChannelNote, want) {
			t.Errorf("ChannelNote does not mention %q", want)
		}
	}
}

// Hand-binding the platform channel splits at wrap, and losing that half of the note sends the
// next reader looking for a handle problem that does not exist.
func TestChannelNoteSeparatesWrapFromBind(t *testing.T) {
	for _, want := range []string{
		"0x24C560", "0x35EA50", "0x24C600", "0x24C686", "0x36C5B0", "0x36C870", "0x377400",
		"0x125EC8", "0x12523C", "0x2F8", "0x308", "0x24C78D", "0x374D20", "0x20342E",
		"holder+0x10", "host+0x30", "整段跳过", "零 fault", "句柄不是问题",
	} {
		if !strings.Contains(ChannelNote, want) {
			t.Errorf("ChannelNote does not mention %q", want)
		}
	}
	// The failure mode that makes one fault look like two: bind empties holder+0x10 before it
	// dies, so 0x35D540 rebuilds its own pair on top of the channel the experiment installed.
	for _, want := range []string{"同时为 0", "自建一对", "盖掉", "重做一次 wrap"} {
		if !strings.Contains(ChannelNote, want) {
			t.Errorf("ChannelNote does not warn about the reset with %q", want)
		}
	}
}

func TestChannelOffsetsAreInImage(t *testing.T) {
	// .text ends at 0x4E0000 and .data at 0x5E0000 in the shipped wmpf_host_export_x64.dll;
	// anything outside that range is a typo rather than an offset.
	for name, v := range map[string]uint32{
		"LaunchChannelVTable":       LaunchChannelVTable,
		"LaunchEndpointVTable":      LaunchEndpointVTable,
		"InitCoreConnectorVTable":   InitCoreConnectorVTable,
		"DispatcherSenderVTable":    DispatcherSenderVTable,
		"BrowserRemoteVTable":       BrowserRemoteVTable,
		"HostInterfaceHolderVTable": HostInterfaceHolderVTable,
		"LaunchChannelSendOffset":   LaunchChannelSendOffset,
		"LaunchEndpointSendOffset":  LaunchEndpointSendOffset,
		"DeliveryPredicateOffset":   DeliveryPredicateOffset,
		"MojoSendOffset":            MojoSendOffset,
	} {
		if v == 0 || v >= 0x5E0000 {
			t.Errorf("%s = 0x%x is outside the shim image", name, v)
		}
	}
}
