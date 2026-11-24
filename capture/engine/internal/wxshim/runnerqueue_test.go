package wxshim

import (
	"strings"
	"testing"
)

func TestRunnerQueueGroupsDoNotShareFields(t *testing.T) {
	ring := map[string]uint32{
		"bucketBegin": RunnerBucketBeginField,
		"bucketRead":  RunnerBucketReadField,
		"bucketWrite": RunnerBucketWriteField,
		"bucketCap":   RunnerBucketCapField,
		"headOffset":  RunnerHeadOffsetField,
		"liveCount":   RunnerLiveCountField,
	}
	ready := map[string]uint32{
		"sideQueueA":   RunnerSideQueueAField,
		"sideQueueB":   RunnerSideQueueBField,
		"readyContain": RunnerReadyContainerField,
		"readyBegin":   RunnerReadyBeginField,
		"readyEnd":     RunnerReadyEndField,
		"readyCap":     RunnerReadyCapField,
	}
	seen := map[uint32]string{}
	for name, off := range ring {
		seen[off] = "ring." + name
	}
	for name, off := range ready {
		if other, dup := seen[off]; dup {
			t.Fatalf("ready.%s reuses offset 0x%x already owned by %s", name, off, other)
		}
		seen[off] = "ready." + name
	}
	// The two groups must stay disjoint: sharing an offset is exactly the mistake that made a
	// fabricated runner accept a task into a ring no consumer ever reads.
	for off, owner := range seen {
		if strings.HasPrefix(owner, "ring.") && off >= RunnerSideQueueAField {
			t.Fatalf("%s sits at 0x%x, inside the ready group", owner, off)
		}
	}
}

func TestRunnerBucketArithmeticMatchesTheEnqueue(t *testing.T) {
	if RunnerBucketSize != 0xFC0 {
		t.Fatalf("bucket size = 0x%x, want 0xfc0 (0x18 slots of 0xa8)", RunnerBucketSize)
	}
	if RunnerSlotSize*RunnerBucketSlots != RunnerBucketSize {
		t.Fatalf("slot stride and slot count disagree with the bucket size")
	}
	// 0x38770B divides the ticket with `mul 0xAAAAAAAAAAAAAAAB / shr rdx,4`, which is a division
	// by 0x18; the remainder indexes the slot inside the bucket.
	for _, ticket := range []uint64{0, 1, 0x17, 0x18, 0x19, 0x22, 0x23} {
		bucket := ticket / RunnerBucketSlots
		slot := ticket % RunnerBucketSlots
		if bucket*RunnerBucketSlots+slot != ticket {
			t.Fatalf("ticket %d does not decompose", ticket)
		}
	}
	// The shipped client sits at ticket 0x23 with two buckets, i.e. bucket 1 slot 0xB.
	if 0x23/RunnerBucketSlots != 1 || 0x23%RunnerBucketSlots != 0xB {
		t.Fatalf("ticket 0x23 should land in bucket 1 slot 0xb")
	}
}

func TestRunnerQueueTargetsArePinned(t *testing.T) {
	pins := map[string][2]uint32{
		"enqueue":    {RunnerEnqueueOffset, 0x3875C0},
		"dequeue":    {RunnerDequeueOffset, 0x3890D0},
		"empty":      {RunnerQueueEmptyOffset, 0x388E90},
		"pump":       {RunnerPumpOffset, 0x387C50},
		"readyMove":  {RunnerReadyMoveOffset, 0x390740},
		"drain":      {RunnerDrainOffset, 0x387D70},
		"promote":    {RunnerPromoteOffset, 0x38E700},
		"featureBlk": {RunnerFeatureBlockOffset, 0x5CC770},
	}
	for name, pin := range pins {
		if pin[0] != pin[1] {
			t.Fatalf("%s = 0x%x, want 0x%x", name, pin[0], pin[1])
		}
	}
	if RunnerPromoteGateByte != 0xEA || RunnerDrainGateByte != 0xF9 {
		t.Fatalf("gate bytes = 0x%x/0x%x, want 0xea/0xf9", RunnerPromoteGateByte, RunnerDrainGateByte)
	}
}

func TestRunnerQueueNoteNamesBothGroupsAndTheGates(t *testing.T) {
	want := []string{
		"0x3875C0",
		"+0x30",
		"0x18 slots of 0xA8",
		"+0xA8",
		"+0xB0",
		"+0xB8",
		"+0xC0",
		"0x3890D0",
		"0x5CC770",
		"0xEA",
		"0xF9",
		"0x387C50",
		"0x2415B0",
	}
	for _, needle := range want {
		if !strings.Contains(RunnerQueueNote, needle) {
			t.Fatalf("RunnerQueueNote must mention %q", needle)
		}
	}
	bad := []string{"+0x30 is the ready queue", "the drain wakes the runner"}
	for _, needle := range bad {
		if strings.Contains(RunnerQueueNote, needle) {
			t.Fatalf("RunnerQueueNote must not claim %q", needle)
		}
	}
}
