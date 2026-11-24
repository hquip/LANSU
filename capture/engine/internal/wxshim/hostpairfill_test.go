package wxshim

import (
	"strings"
	"testing"
)

func TestHostPairFillAnchorsArePinned(t *testing.T) {
	anchors := []struct {
		name string
		off  int
	}{
		{"fill", HostPairFillOffset},
		{"sibling", HostPairFillSiblingOffset},
		{"router", HostPairRouterOffset},
		{"record", HostPairRecordOffset},
		{"fill-table", HostPairFillTable},
		{"bind", HostPairBindOffset},
		{"install", HostPairInstallOffset},
	}
	for _, anchor := range anchors {
		if anchor.off < 0x1000 || anchor.off >= 0x610000 {
			t.Fatalf("%s (0x%x) is outside the shim image", anchor.name, anchor.off)
		}
	}
	if HostPairFillOffset-HostPairFillSiblingOffset != 0x10 {
		t.Fatalf("slots 7 and 8 sit 0x10 apart, got 0x%x",
			HostPairFillOffset-HostPairFillSiblingOffset)
	}
}

func TestHostPairFillOrderingMatchesTheTrace(t *testing.T) {
	// The record is stored on the way out of the filler, so the router call site
	// inside the filler must come before the record builder's own address range.
	if HostPairRouterOffset >= HostPairRecordOffset {
		t.Fatalf("router 0x%x should sit before record builder 0x%x",
			HostPairRouterOffset, HostPairRecordOffset)
	}
	// The router id field lives past the object header the router dereferences.
	if HostPairRouterIdOffset != 0x0C {
		t.Fatalf("the router reads the id at +0xC, got 0x%x", HostPairRouterIdOffset)
	}
	if HostPairFillNeedsField != 0x08 {
		t.Fatalf("the filler's precondition is [rcx+8], got 0x%x",
			HostPairFillNeedsField)
	}
}

func TestHostPairRouterIDsAreDistinct(t *testing.T) {
	if len(HostPairRouterIDs) != 3 {
		t.Fatalf("the router recognises three ids, got %d", len(HostPairRouterIDs))
	}
	seen := map[uint32]bool{}
	for _, id := range HostPairRouterIDs {
		if seen[id] {
			t.Fatalf("duplicate router id 0x%x", id)
		}
		seen[id] = true
	}
}

func TestHostPairFillNoteNamesTheChainAndTheConclusion(t *testing.T) {
	want := []string{
		"0x223310", // the filler
		"0x4E4EC8", // its table
		"0x3E24B0", // the binder
		"0x46CAD0", // the installer
		"0x100B50", // the router
		"0x376860", // the record builder
		"0x27670",
		"0x5D3E285",
		"0x1AF0FC0C",
		"shim+0x4E0EE0",
		"wechat_",
		"host+0x50 and host+0x58 read zero",
		"no static caller",
	}
	for _, needle := range want {
		if !strings.Contains(HostPairFillNote, needle) {
			t.Fatalf("HostPairFillNote is missing %q", needle)
		}
	}
	// The whole point of the note is that pair A was never the problem.
	if !strings.Contains(HostPairFillNote, "repairing pair A could never have produced a renderer") {
		t.Fatal("HostPairFillNote must state that pair A was not the gap")
	}
	if !strings.Contains(HostPairFillNote, "inbound") {
		t.Fatal("HostPairFillNote must say pair B is the inbound side")
	}
}
