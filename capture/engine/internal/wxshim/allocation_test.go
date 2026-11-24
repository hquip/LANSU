package wxshim

import (
	"strings"
	"testing"
)

func TestAllocationOffsetsAreDistinct(t *testing.T) {
	seen := map[uint64]string{
		ShimOperatorNewOffset:         "operator new",
		PartitionAllocPoolTableOffset: "pool table",
		PartitionAllocSlotSpanOffset:  "slot span",
	}
	if len(seen) != 3 {
		t.Fatalf("allocation offsets collide: %v", seen)
	}
}

func TestAllocationOffsetsAreInImage(t *testing.T) {
	const textEnd = 0x4E0000
	const dataEnd = 0x5E0000
	cases := []struct {
		name string
		off  uint64
		lim  uint64
	}{
		{"ShimOperatorNewOffset", ShimOperatorNewOffset, textEnd},
		{"PartitionAllocSlotSpanOffset", PartitionAllocSlotSpanOffset, textEnd},
		{"PartitionAllocPoolTableOffset", PartitionAllocPoolTableOffset, dataEnd},
	}
	for _, c := range cases {
		if c.off >= c.lim {
			t.Fatalf("%s = 0x%x is outside its section limit 0x%x", c.name, c.off, c.lim)
		}
	}
}

func TestPartitionAllocPoolZeroRootIsRecorded(t *testing.T) {
	if !PartitionAllocPoolZeroRoot {
		t.Fatal("pool 0 was observed as an uninitialised root in this process; the flag must stay true")
	}
}

func TestAllocationNoteNamesTheTraps(t *testing.T) {
	for _, want := range []string{
		"0x46F040",
		"PartitionAlloc",
		"0x3AFDD0",
		"0x5CCD08",
		"0x3AFE22",
		"0x1B8517",
		"svc+0x48",
		"VirtualAlloc",
	} {
		if !strings.Contains(AllocationNote, want) {
			t.Fatalf("AllocationNote is missing %q", want)
		}
	}
}
