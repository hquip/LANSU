package wxshim

import (
	"fmt"
	"strings"
	"testing"
)

// TestTaskBodyOffsetsAreOrdered pins the network ordering the body performs. The dispatch call
// must sit between the bind and InitCore: a host built without it has a sender whose peer does
// not exist, which is exactly how the earlier hand-replayed bring-up failed.
func TestTaskBodyOffsetsAreOrdered(t *testing.T) {
	chain := []struct {
		name string
		off  int
	}{
		{"pipe", TaskBodyPipeCallOffset},
		{"bind", TaskBodyBindCallOffset},
		{"dispatch", TaskBodyDispatchCallOffset},
		{"initcore", TaskBodyInitCoreCallOffset},
		{"buildhost", TaskBodyBuildHostCallOffset},
	}
	for i := 1; i < len(chain); i++ {
		if chain[i-1].off >= chain[i].off {
			t.Fatalf("%s (0x%x) must precede %s (0x%x)",
				chain[i-1].name, chain[i-1].off, chain[i].name, chain[i].off)
		}
	}
	if TaskBodyOffset >= TaskBodyPipeCallOffset {
		t.Fatalf("body entry 0x%x must precede its first call 0x%x",
			TaskBodyOffset, TaskBodyPipeCallOffset)
	}
}

// TestTaskBodyFieldsDoNotCollide checks the two svc-side fields the body writes stay separate:
// confusing the launcher-context slot with the runtime-path slot would mean seeding one and
// reading the other.
func TestTaskBodyFieldsDoNotCollide(t *testing.T) {
	if TaskBodyLauncherContextOffset == TaskBodyRuntimePathOffset {
		t.Fatalf("svc+0x%x cannot hold both the launcher context and the runtime path",
			TaskBodyLauncherContextOffset)
	}
	if TaskBodyRuntimePathOffset != 0x48 {
		t.Fatalf("runtime path offset changed to 0x%x; the body reads [rdi+0x48]",
			TaskBodyRuntimePathOffset)
	}
	if TaskBodyRuntimePathTail != 0x158 {
		t.Fatalf("context tail changed to 0x%x; the body adds 0x158 to svc+0x38",
			TaskBodyRuntimePathTail)
	}
}

// TestTaskRunnerChainGuardsAreSeparate keeps the runner chain distinct from the holder and the
// per-thread registry: three different readers dereference three neighbouring TLS fields, and
// parking one object in the wrong slot fails inside that other reader.
func TestTaskRunnerChainGuardsAreSeparate(t *testing.T) {
	seen := map[int]string{}
	fields := map[string]int{
		"runner chain": TaskRunnerChainOffset,
		"holder":       TlsHolderOffset,
		"registry":     TlsRegistryOffset,
	}
	for name, off := range fields {
		if other, ok := seen[off]; ok {
			t.Fatalf("%s and %s share TLS offset 0x%x", name, other, off)
		}
		seen[off] = name
	}
}

// TestTaskBodyGuardLandsOnItsFailure keeps the DCHECK and its fast-fail paired: the recovery in
// the harness keys off the faulting address, so this constant has to stay the int3 site.
func TestTaskBodyGuardLandsOnItsFailure(t *testing.T) {
	if TaskGuardOffset >= TaskGuardFailOffset {
		t.Fatalf("guard 0x%x must precede its failure site 0x%x",
			TaskGuardOffset, TaskGuardFailOffset)
	}
	if TaskGuardFailOffset-TaskGuardOffset > 0x40 {
		t.Fatalf("guard and failure site drifted apart: 0x%x vs 0x%x",
			TaskGuardOffset, TaskGuardFailOffset)
	}
}

// TestTaskBodyOffsetsAreInImage keeps every new constant inside the shim image.
func TestTaskBodyOffsetsAreInImage(t *testing.T) {
	const textLimit = 0x4E0000
	const dataLimit = 0x5E0000
	for name, off := range map[string]int{
		"TaskBodyOffset":              TaskBodyOffset,
		"TaskGuardOffset":             TaskGuardOffset,
		"TaskGuardFailOffset":         TaskGuardFailOffset,
		"TaskRunnerInstallOffset":     TaskRunnerInstallOffset,
		"TaskBodyPipeCallOffset":      TaskBodyPipeCallOffset,
		"TaskBodyBindCallOffset":      TaskBodyBindCallOffset,
		"TaskBodyDispatchCallOffset":  TaskBodyDispatchCallOffset,
		"TaskBodyInitCoreCallOffset":  TaskBodyInitCoreCallOffset,
		"TaskBodyBuildHostCallOffset": TaskBodyBuildHostCallOffset,
	} {
		if off <= 0 || off >= textLimit {
			t.Fatalf("%s = 0x%x is outside the text section", name, off)
		}
	}
	for name, off := range map[string]int{
		"TaskBodyLauncherContextOffset": TaskBodyLauncherContextOffset,
		"TaskBodyRuntimePathOffset":     TaskBodyRuntimePathOffset,
		"TaskBodyRuntimePathTail":       TaskBodyRuntimePathTail,
		"TaskRunnerChainOffset":         TaskRunnerChainOffset,
	} {
		if off < 0 || off >= dataLimit {
			t.Fatalf("%s = 0x%x looks like data but is out of range", name, off)
		}
	}
}

// TestTaskBodyNoteNamesTheTraps keeps the note actionable: it has to name the wide-string rule and
// the runner DCHECK, because those are the two things a reader would otherwise rediscover by
// crashing.
func TestTaskBodyNoteNamesTheTraps(t *testing.T) {
	for _, want := range []string{"0x1b8370", "0x1b86b9", "0x1D4246", "宽字符", "runtime"} {
		if !strings.Contains(TaskBodyNote, want) {
			t.Fatalf("TaskBodyNote must mention %q", want)
		}
	}
	if len(TaskBodyNote) < 200 {
		t.Fatalf("TaskBodyNote is too short to carry the evidence: %d chars", len(TaskBodyNote))
	}
	if fmt.Sprintf("%x", TaskBodyDispatchCallOffset) != "1b86b9" {
		t.Fatalf("dispatch call drifted to %x", TaskBodyDispatchCallOffset)
	}
}
