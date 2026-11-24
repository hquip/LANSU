package wxshim

import (
	"strings"
	"testing"
)

func TestTlsSlotConstants(t *testing.T) {
	// The guard reads the key and the reader reads the index; in every build measured so
	// far the allocator hands back the same number the index already holds, but nothing
	// guarantees it, so both offsets have to stay addressable separately.
	if SequenceKeyOffset == TlsIndexOffset {
		t.Fatalf("key and index offsets collided: 0x%x", SequenceKeyOffset)
	}
	if TlsGuardOffset == SequenceReaderOffset {
		t.Fatalf("guard and reader offsets collided: 0x%x", TlsGuardOffset)
	}
	for _, off := range []int{TlsGuardOffset, SequenceReaderOffset, SequenceKeyAllocOffset} {
		if off <= 0 || off >= 0x4E0000 {
			t.Errorf("offset 0x%x is outside the shim's text", off)
		}
	}
	for _, off := range []int{SequenceKeyOffset, TlsIndexOffset} {
		if off < 0x4E0000 || off >= 0x5E0000 {
			t.Errorf("offset 0x%x is not in the shim's data section", off)
		}
	}
	if TlsSlotsOffset%8 != 0 {
		t.Errorf("TlsSlotsOffset 0x%x is not qword aligned", TlsSlotsOffset)
	}
	if ThreadSequenceOffset%4 != 0 {
		t.Errorf("ThreadSequenceOffset 0x%x is not dword aligned", ThreadSequenceOffset)
	}
}

func TestTlsSlotNoteNamesBothReaders(t *testing.T) {
	for _, want := range []string{"0x37AF40", "0x37AB50", "teb", "0x1480", "0x240"} {
		if !strings.Contains(TlsSlotNote, want) {
			t.Errorf("TlsSlotNote does not mention %q", want)
		}
	}
}
