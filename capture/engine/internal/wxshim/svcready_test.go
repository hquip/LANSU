package wxshim

import (
	"strings"
	"testing"
)

func TestServiceReadyOffsetsArePinned(t *testing.T) {
	cases := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"vtable", ServiceVTableOffset, 0x4E0010},
		{"init", ServiceInitOffset, 0x1B4710},
		{"wrapper", ServiceInitWrapperOffset, 0x1B8F50},
		{"ready store", ServiceReadyStoreOffset, 0x1B477B},
		{"ready compare", ServiceReadyCompareOffset, 0x118CDB},
		{"refusal", ServiceReadyRefusalOffset, 0x118D4C},
		{"status query", ServiceStatusQueryOffset, 0x118C30},
		{"product key", ServiceProductKeyOffset, 0x4EEF02},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Fatalf("%s offset = %#x, want %#x", c.name, c.got, c.want)
		}
	}
}

func TestServiceReadyFieldLayout(t *testing.T) {
	if ServiceReadyField != 0x10 {
		t.Fatalf("ready field = %#x, want 0x10", ServiceReadyField)
	}
	if ServiceReadyValue != 1 {
		t.Fatalf("ready value = %#x, want 1", ServiceReadyValue)
	}
	if ServiceRefusalCode != 0x14 {
		t.Fatalf("refusal code = %#x, want 0x14", ServiceRefusalCode)
	}
	// The three state bytes/words the query touches must be distinct fields; collapsing them
	// would make the note describe a different gate than the disassembly does.
	if ServiceReadyField == ServiceEnabledByte || ServiceReadyField == ServiceV3Byte ||
		ServiceEnabledByte == ServiceV3Byte {
		t.Fatalf("state fields collide: ready=%#x enabled=%#x v3=%#x",
			ServiceReadyField, ServiceEnabledByte, ServiceV3Byte)
	}
	if ServiceProxyField == ServiceReadyField {
		t.Fatalf("proxy gate and ready gate share an offset")
	}
}

func TestServiceReadyOrderingMatchesTheTrace(t *testing.T) {
	// The query compares the ready field before it can ever set the v3 byte, and the refusal
	// arm sits between them. Getting this order wrong would describe a gate that opens without
	// the ready byte.
	if !(ServiceReadyCompareOffset < ServiceReadyRefusalOffset &&
		ServiceReadyRefusalOffset < 0x118D5E) {
		t.Fatalf("gate order broken: compare=%#x refusal=%#x readyArm=%#x",
			ServiceReadyCompareOffset, ServiceReadyRefusalOffset, 0x118D5E)
	}
	// The initializer's single ready store must live inside the initializer proper.
	if !(ServiceInitOffset < ServiceReadyStoreOffset && ServiceReadyStoreOffset < 0x1B4EA3) {
		t.Fatalf("ready store %#x is outside the initializer 0x1B4710..0x1B4EA3",
			ServiceReadyStoreOffset)
	}
	// The wrapper must be a separate function that the initializer is not nested in.
	if ServiceInitWrapperOffset <= ServiceInitOffset {
		t.Fatalf("wrapper %#x should sit after the initializer %#x",
			ServiceInitWrapperOffset, ServiceInitOffset)
	}
}

func TestServiceProductDefaultsFeedTheGate(t *testing.T) {
	// The initializer's product default is below the product gate on purpose; this test exists so
	// that a future edit cannot quietly raise it and make the two notes contradict each other.
	if ServiceProductDefault != ProductDefault {
		t.Fatalf("service default %d != product default %d", ServiceProductDefault, ProductDefault)
	}
	if ProductPasses(ServiceProductDefault) {
		t.Fatalf("service default %d unexpectedly passes the product gate", ServiceProductDefault)
	}
	if ServiceVTableOffset <= ServiceStatusQueryOffset {
		t.Fatalf("vtable %#x should live above the query %#x",
			ServiceVTableOffset, ServiceStatusQueryOffset)
	}
}

func TestServiceReadyNoteNamesTheTrap(t *testing.T) {
	for _, want := range []string{
		"svc+0x10", "0x118C30", "svc+0x28", "svc+0x92", "0x118D5E", "0x14",
		"0x1B477B", "0x1B4710", "0x4EEF02", "0x180960", "0x1B2C4A", "0x1B8F50",
		"+0x10=1", "+0x10=0", "never starts", "without emitting any error",
	} {
		if !strings.Contains(ServiceReadyNote, want) {
			t.Fatalf("ServiceReadyNote is missing %q", want)
		}
	}
	for _, bad := range []string{
		"the ready byte is cosmetic",
		"any nonzero value opens the gate",
	} {
		if strings.Contains(ServiceReadyNote, bad) {
			t.Fatalf("ServiceReadyNote must not claim %q", bad)
		}
	}
}
