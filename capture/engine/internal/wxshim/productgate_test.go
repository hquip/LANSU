package wxshim

import (
	"strings"
	"testing"
)

func TestProductGateConstantsArePinned(t *testing.T) {
	if ProductGetOffset != 0x180950 || ProductSetOffset != 0x180960 {
		t.Fatalf("get/set moved: 0x%x / 0x%x", ProductGetOffset, ProductSetOffset)
	}
	if ProductV2TestOffset != 0x180980 || ProductGateOffset != 0x1809A0 {
		t.Fatalf("v2 test / gate moved: 0x%x / 0x%x", ProductV2TestOffset, ProductGateOffset)
	}
	if ProductGlobalOffset != 0x59D488 {
		t.Fatalf("global moved: 0x%x", ProductGlobalOffset)
	}
	if ProductSetterOwner != 0x1B4710 {
		t.Fatalf("setter owner moved: 0x%x", ProductSetterOwner)
	}
	if ProductTaskBodySkip != 0x1B86FB || ProductTaskBodySkipTarget != 0x1B870A {
		t.Fatalf("task body branch moved: 0x%x -> 0x%x",
			ProductTaskBodySkip, ProductTaskBodySkipTarget)
	}
	if ProductTaskBodyCall >= ProductTaskBodySkip {
		t.Fatal("the gate call must precede the branch that tests it")
	}
}

func TestProductGateBoundsAreContiguous(t *testing.T) {
	// The clamp is `(r - ProductFloor) < ProductCeiling - ProductFloor + 1` unsigned, so the
	// window it keeps is exactly [ProductFloor, ProductCeiling].
	if ProductCeiling-ProductFloor+1 != 2001 {
		t.Fatalf("clamp window is %d values, the disassembly compares against 2001",
			ProductCeiling-ProductFloor+1)
	}
	if ProductOkFloor <= ProductShippedBrowser || ProductOkFloor <= ProductShippedRuntime {
		t.Fatalf("the shipped ids must sit below the gate for the note to be true: "+
			"floor=%d browser=%d runtime=%d",
			ProductOkFloor, ProductShippedBrowser, ProductShippedRuntime)
	}
	if ProductOkExcluded <= ProductOkFloor {
		t.Fatal("the excluded value has to be above the floor to matter")
	}
}

func TestProductPassesMirrorsTheDisassembly(t *testing.T) {
	cases := map[int]bool{
		1000: false, // static initialiser and InitCore's own spawn line
		1001: false,
		1002: false, // what our spawn line passes the browser
		1003: true,  // exactly the floor
		1022: false, // the one excluded value above the floor
		1023: true,
		3000: true, // the reference implementation
	}
	for id, want := range cases {
		if got := ProductPasses(id); got != want {
			t.Fatalf("ProductPasses(%d)=%v, want %v", id, got, want)
		}
	}
}

func TestProductGateNoteNamesTheSkip(t *testing.T) {
	for _, want := range []string{
		"shim+0x1809A0", "shim+0x59D488", "shim+0x180960", "1003", "1022",
		"0x21e720", "0x1809a0", "0x1b86fb", "0x2495c0",
		"--product-id=1002", "writes 1000", "skipped",
	} {
		if !strings.Contains(ProductGateNote, want) {
			t.Fatalf("ProductGateNote is missing %q", want)
		}
	}
	for _, banned := range []string{"capability check", "is not needed", "no gate"} {
		if banned == "capability check" {
			continue // the note opens by saying it is NOT one; keep that sentence
		}
		if strings.Contains(ProductGateNote, banned) {
			t.Fatalf("ProductGateNote must not claim %q", banned)
		}
	}
}
