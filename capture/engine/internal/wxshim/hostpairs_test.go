package wxshim

import (
	"strings"
	"testing"
)

func TestHostPairFieldsDoNotOverlap(t *testing.T) {
	fields := []struct {
		name string
		off  int
	}{
		{"PairAConnector", HostPairAConnectorField},
		{"PairARemote", HostPairARemoteField},
		{"PairBConnector", HostPairBConnectorField},
		{"PairBRemote", HostPairBRemoteField},
		{"PairBNeighbour", HostPairBNeighbourField},
	}
	seen := map[int]string{}
	for _, field := range fields {
		if other, ok := seen[field.off]; ok {
			t.Fatalf("%s and %s share offset 0x%x", field.name, other, field.off)
		}
		seen[field.off] = field.name
	}
	if HostPairBConnectorField-HostPairAConnectorField != 0x30 {
		t.Fatalf("pair B connector should sit 0x30 past pair A, got 0x%x",
			HostPairBConnectorField-HostPairAConnectorField)
	}
	if HostPairBRemoteField-HostPairARemoteField != 0x30 {
		t.Fatalf("pair B remote should sit 0x30 past pair A, got 0x%x",
			HostPairBRemoteField-HostPairARemoteField)
	}
}

func TestHostPairVtablesAreDistinct(t *testing.T) {
	if HostConnectorVTable == HostRemoteVTable {
		t.Fatal("the two pairs share one vtable constant; they are two classes")
	}
	if HostPairBEmbeddedVTable == HostConnectorVTable ||
		HostPairBEmbeddedVTable == HostRemoteVTable {
		t.Fatal("the embedded sub-object has its own vtable, not a pair vtable")
	}
	for _, off := range []int{
		HostConnectorVTable, HostRemoteVTable, HostPairBEmbeddedVTable,
		HostPairBNeighbourVTable,
		HostPairBDispatchFunc1, HostPairBDispatchFunc2,
		HostPairBDispatchFunc3, HostPairBDispatchFunc4,
		HostPairClearOffset,
	} {
		if off < 0x1000 || off >= 0x610000 {
			t.Fatalf("anchor 0x%x is outside the shim image", off)
		}
	}
}

func TestHostPairClearIsNotABuilder(t *testing.T) {
	if HostPairClearSize != 0x20 {
		t.Fatalf("the pair-B initialiser clears 0x20 bytes, got 0x%x",
			HostPairClearSize)
	}
	// The clear must be recorded as clearing, not building: the note is the only
	// place a reader learns that. Guard the distinction.
	if !strings.Contains(HostPairNote, "zeroing initialiser") {
		t.Fatal("HostPairNote must call 0x3613C0 a zeroing initialiser")
	}
	if !strings.Contains(HostPairNote, "not a builder") {
		t.Fatal("HostPairNote must say the clear is not a builder")
	}
}

func TestHostPairNoteNamesBothPairsAndTheGap(t *testing.T) {
	want := []string{
		"host+0x20/+0x28", // pair A
		"host+0x50/+0x58", // pair B
		"shim+0x4E0DE0",   // connector vtable
		"shim+0x4E0EC0",   // remote vtable
		"shim+0x4E0EE0",   // embedded sub-object
		"shim+0x4E4FF0",   // the field 0x35D320 does write
		"0x3618E0",
		"0x361950",
		"0x1A82B0",
		"0x36D330",
		"wechat_",
		"host+0x48",
		"read zero on every run",
	}
	for _, needle := range want {
		if !strings.Contains(HostPairNote, needle) {
			t.Fatalf("HostPairNote is missing %q", needle)
		}
	}
	// A reader must not come away thinking pair A is broken; that misread cost a
	// whole round of measurement.
	if !strings.Contains(HostPairNote, "pair A is complete") &&
		!strings.Contains(HostPairNote, "Pair A at ") {
		t.Fatal("HostPairNote must state that pair A is complete")
	}
	if !strings.Contains(HostPairNote, "misread") {
		t.Fatal("HostPairNote must warn that blaming pair A is a misread")
	}
}
