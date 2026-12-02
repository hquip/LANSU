//go:build windows

package wxshim

import (
	"strings"
	"testing"
)

// TestAppletManagerLaunchSlotIsPinned keeps the three numbers that decide whether a
// manager launch is correct: the vtable, the slot index, and the slot's target.
//
// The slot index alone is not enough - the reference implementation's mvt[3] is also
// LaunchApplet, but its mvt[5]/mvt[6] install the callbacks where ours installs them
// from slots 5 and 6 of a different table at different numbers. Pinning the target RVA
// is what makes the pairing checkable against a disassembly instead of against a
// recollection of the reference.
func TestAppletManagerLaunchSlotIsPinned(t *testing.T) {
	if AppletManagerVTableOffset != 0x4E06F0 {
		t.Fatalf("manager vtable is 0x%x, want 0x4E06F0", AppletManagerVTableOffset)
	}
	if AppletManagerLaunchSlot != 3 {
		t.Fatalf("launch slot is %d, want 3", AppletManagerLaunchSlot)
	}
	if AppletManagerLaunchOffset != 0x2434D0 {
		t.Fatalf("launch target is 0x%x, want 0x2434D0", AppletManagerLaunchOffset)
	}
	if AppletManagerTaskOffset != 0x2415B0 {
		t.Fatalf("posted task is 0x%x, want 0x2415B0", AppletManagerTaskOffset)
	}
}

// TestAppletManagerFieldsDoNotCollide guards the four manager fields against a
// copy-paste that would make two of them the same offset. The runner field is the
// gate, so silently reading the host's pointer as the runner would report every host
// as launchable.
func TestAppletManagerFieldsDoNotCollide(t *testing.T) {
	fields := map[string]uintptr{
		"runner":   AppletManagerRunnerField,
		"host":     AppletManagerHostField,
		"callback": AppletManagerCallbackField,
		"event":    AppletManagerEventField,
	}
	seen := map[uintptr]string{}
	for name, off := range fields {
		if other, dup := seen[off]; dup {
			t.Fatalf("%s and %s share offset 0x%x", name, other, off)
		}
		seen[off] = name
	}
	if AppletManagerRunnerField != 0x10 {
		t.Fatalf("runner field is 0x%x, want 0x10", AppletManagerRunnerField)
	}
	if AppletManagerHostField != 0x18 {
		t.Fatalf("host field is 0x%x, want 0x18", AppletManagerHostField)
	}
	if AppletManagerHostField != fieldAppletHost {
		t.Fatalf("host field 0x%x disagrees with the browsing-service layout 0x%x",
			AppletManagerHostField, fieldAppletHost)
	}
}

// TestAppletManagerNoteNamesTheGate keeps the note tied to the two facts a future
// reader has to be able to check: the refusal string and the field it is keyed on.
func TestAppletManagerNoteNamesTheGate(t *testing.T) {
	for _, want := range []string{
		"manager+0x10",
		"task_runner not init!",
		"0x243999",
		"shim+0x2415B0",
		"shim+0x35D9A0",
		"memcpy",
		"0x2436BC",
	} {
		if !strings.Contains(AppletManagerNote, want) {
			t.Errorf("AppletManagerNote does not mention %q", want)
		}
	}
	// The note must not claim the reference's five arguments carry over: in this
	// build the callback fields are written by slots 5 and 6, and a reader who
	// believes the fifth argument is a callback will pass one and see it ignored.
	if strings.Contains(AppletManagerNote, "第五参是回调") {
		t.Error("AppletManagerNote still claims the fifth argument is the callback")
	}
}

// TestCanLaunchReadsTheRunnerGate pins the predicate to the runner field. A host with
// a manager but no runner is the exact state our own hosts reach, and reporting it as
// launchable is what sends a caller into a call that only logs and refuses.
func TestCanLaunchReadsTheRunnerGate(t *testing.T) {
	if (AppletManagerState{Manager: 0x1000}).CanLaunch() {
		t.Fatal("a manager with no runner reported launchable")
	}
	if !(AppletManagerState{Manager: 0x1000, Runner: 0x2000}).CanLaunch() {
		t.Fatal("a manager with a runner reported unlaunchable")
	}
}

// TestAppletManagerCfgLimitMatchesThePrologue keeps the inline threshold honest: the
// prologue compares the length against 0x16 and copies inline at or below it, so a
// caller that builds a longer cfg has to expect a heap allocation inside the callee.
func TestAppletManagerCfgLimitMatchesThePrologue(t *testing.T) {
	if AppletManagerCfgInlineLimit != 0x16 {
		t.Fatalf("cfg inline limit is 0x%x, want 0x16", AppletManagerCfgInlineLimit)
	}
}
