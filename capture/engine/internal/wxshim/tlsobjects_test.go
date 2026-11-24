package wxshim

import (
	"strings"
	"testing"
)

func TestTlsObjectOffsetsStayDistinct(t *testing.T) {
	// Offsets are scoped per object: the block and the token are different allocations, so
	// their fields legitimately repeat numbers.
	objects := map[string]map[string]int{
		"block": {
			"holder":     TlsHolderOffset,
			"registry":   TlsRegistryOffset,
			"generation": TlsGenerationOffset,
			"sequence":   ThreadSequenceOffset,
		},
		"context": {
			"slot":     ContextSlotOffset,
			"refcount": ContextRefCountOffset,
			"runner":   ContextRunnerOffset,
			"token":    ContextTokenOffset,
		},
		"token": {
			"claimed": TokenClaimedOffset,
			"guard":   TokenGuardOffset,
		},
	}
	for object, offsets := range objects {
		seen := map[int]string{}
		for name, off := range offsets {
			if off < 0 || off > 0x400 {
				t.Fatalf("%s.%s offset %#x is outside the object", object, name, off)
			}
			if other, dup := seen[off]; dup {
				t.Fatalf("%s: %s and %s both claim offset %#x", object, name, other, off)
			}
			seen[off] = name
		}
	}
}

// The registry and the holder are neighbours in the same block and were conflated once:
// the ownership token was parked at block+0x170, which 0x1DC680 treats as a container.
func TestTlsRegistryIsNotTheTokenSlot(t *testing.T) {
	if TlsRegistryOffset == TlsHolderOffset {
		t.Fatal("registry and holder must be different fields")
	}
	if TlsRegistryOffset != 0x170 || TlsHolderOffset != 0x168 {
		t.Fatalf("registry/holder moved: %#x/%#x", TlsRegistryOffset, TlsHolderOffset)
	}
	if ContextTokenOffset != 0x18 {
		t.Fatalf("the ownership token must stay at ctx+0x18, got %#x", ContextTokenOffset)
	}
}

func TestTlsObjectOffsetsAreInImage(t *testing.T) {
	pairs := map[string][2]int{
		"ownership predicate": {OwnershipPredicateOffset, 0x4E0000},
		"sequence compare":    {SequenceCompareOffset, 0x4E0000},
		"fallback post":       {FallbackPostOffset, 0x4E0000},
		"thread post addref":  {ThreadPostAddRefOffset, 0x4E0000},
		"runner post":         {RunnerPostOffset, 0x4E0000},
		"registry destroy":    {RegistryDestroyOffset, 0x4E0000},
		"fallback thunk slot": {FallbackThunkSlot, 0x5E0000},
		"runner vtable":       {RunnerBindingVTableOffset, 0x5E0000},
		"registry vtable":     {RegistryVTableOffset, 0x5E0000},
	}
	for name, pair := range pairs {
		if pair[0] <= 0 || pair[0] >= pair[1] {
			t.Fatalf("%s offset %#x is not inside the image", name, pair[0])
		}
	}
}

func TestTlsObjectNoteNamesTheTrap(t *testing.T) {
	for _, want := range []string{"0x168", "0x170", "0x4E5480", "0x1DC680", "0x3CEE5D"} {
		if !strings.Contains(TlsObjectNote, want) {
			t.Fatalf("note does not mention %s", want)
		}
	}
}
