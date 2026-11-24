package wxshim

import (
	"strings"
	"testing"
)

// The bind crash was a type error, so these addresses are the evidence for it. If the offsets drift
// the note describing the type error stops being about this binary.
const (
	platformWrapOffset        = 0x24C560
	platformBindOffset        = 0x35EA50
	platformBindEntryOffset   = 0x35E940
	platformBindDispatchOff   = 0x24C600
	platformFactoryOffset     = 0x2098A0
	platformWrapperVTableOff  = 0x4E4778
	platformWrapperCtorOffset = 0x149510
	platformSlotClearOffset   = 0x149537
	platformObjectCallOffset  = 0x12523C
	platformHolderHandleField = 0x010
	platformCoreSlotOffset    = 0x5CCD58
)

func TestPlatformBindingAnchorsArePinned(t *testing.T) {
	for name, off := range map[string]uint64{
		"wrap":          platformWrapOffset,
		"bind":          platformBindOffset,
		"bind entry":    platformBindEntryOffset,
		"bind dispatch": platformBindDispatchOff,
		"factory":       platformFactoryOffset,
		"wrapper vt":    platformWrapperVTableOff,
		"wrapper ctor":  platformWrapperCtorOffset,
		"slot clear":    platformSlotClearOffset,
		"object call":   platformObjectCallOffset,
		"core slot":     platformCoreSlotOffset,
	} {
		if off < 0x1000 || off >= 0x610000 {
			t.Fatalf("%s offset 0x%x is outside the image", name, off)
		}
	}
	// holder+0x10 is the field both steps read, and they read it differently: wrap stores a value,
	// bind treats it as an object. Pinning them apart keeps the note honest.
	if platformHolderHandleField != 0x10 {
		t.Fatalf("holder handle field is 0x%x, want 0x10", platformHolderHandleField)
	}
	if platformWrapOffset == platformBindOffset {
		t.Fatal("wrap and bind must not be the same function")
	}
	if platformObjectCallOffset >= platformSlotClearOffset {
		t.Fatal("the slot-clear must precede the object call in the wrapper constructor")
	}
}

func TestPlatformBindingNoteNamesTheTypeError(t *testing.T) {
	for _, want := range []string{
		"0x24C560",
		"0x35EA50",
		"0x35D5DB",
		"0x35D61D",
		"0x12523C",
		"mov rax,[rdi]; mov rax,[rax]",
		"type error",
		"0x2098A0",
		"shim+0x4E4778",
		"0x149510",
		"FILE_TYPE_PIPE",
		"0x149537",
		"mutex.cc",
		"131781",
		"shim+0x5CCD58",
		"693 MB",
		"KERNELBASE",
		"handle-bookkeeping arrays",
		"invitation path",
	} {
		if !strings.Contains(PlatformBindingNote, want) {
			t.Fatalf("PlatformBindingNote is missing %q", want)
		}
	}
	// These are the readings this note replaced; keeping them would describe a host that has a
	// channel it does not have.
	for _, bad := range []string{
		"the channel selection was wrong",
		"the sequence guard rejected the bind",
		"0x2098A0 returns handles",
	} {
		if strings.Contains(PlatformBindingNote, bad) {
			t.Fatalf("PlatformBindingNote still claims %q", bad)
		}
	}
}
