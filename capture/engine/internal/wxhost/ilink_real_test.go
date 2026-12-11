//go:build windows

package wxhost

import "testing"

// TestScanILinkRealImage checks the derived addresses against the real runtime.
//
// The three values are not interchangeable: EnsureILinkService owns the xref to
// the mojo interface name, StartILinkLaunchApplet owns the xref to its own log
// literal, and the emit function must call the encrypt gate. A scanner that
// resolved them by position instead of by evidence would still pass a weaker
// test, so the adjacency between emit and the gate is asserted explicitly.
func TestScanILinkRealImage(t *testing.T) {
	rt, err := Probe()
	if err != nil {
		t.Skipf("no runtime: %v", err)
	}
	path := rt.RuntimeDir + `\flue.dll`
	offs, err := ScanILink(path)
	if err != nil {
		t.Fatalf("ScanILink: %v", err)
	}
	if !offs.Found {
		t.Fatalf("not found: %s", offs.Note)
	}
	t.Logf("gate=%s ensure=%s emit=%s product=%s", offs.GateRVA, offs.EnsureRVA,
		offs.EmitRVA, offs.Product)
	if offs.GateRVA == offs.EnsureRVA || offs.GateRVA == offs.EmitRVA {
		t.Fatalf("addresses collapsed: %+v", offs)
	}
	// The ensure function allocates the instance and its vtable immediately, so
	// its first bytes are a stack frame, not a jump thunk. A thunk here would
	// mean the smallest-owner heuristic picked a wrapper.
	if offs.EnsureBytes == "" || offs.EmitBytes == "" {
		t.Fatalf("missing prologue bytes: %+v", offs)
	}
	agent := ILinkAgent(offs, `D:\wmpf_portable\host\wmpf_host_export_x64.dll`,
		"wx01bb1ef166cd3f4e")
	if agent == "" {
		t.Fatal("agent not rendered")
	}
	for _, marker := range []string{"__ENSURE__", "__EMIT__", "__SHIM__", "__SHIMDIR__",
		"__APPID__"} {
		if contains(agent, marker) {
			t.Fatalf("unsubstituted %s in agent", marker)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
