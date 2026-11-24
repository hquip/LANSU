package wxshim

import (
	"strings"
	"testing"
)

func TestAppletInterfaceTableCoversEveryName(t *testing.T) {
	want := []string{
		"applet.mojom.HostInterface",
		"applet.mojom.JSApiInterface",
		"applet.mojom.AppletEventInterface",
		"applet.mojom.PlayableBrowserInterface",
		"applet.mojom.PlayableHostInterface",
		"applet.mojom.WebviewManagerInterface",
		"applet.mojom.OSRInputInterface",
		"applet.mojom.WebviewEventObserver",
		"applet.mojom.OSRPaintObserver",
		"applet.mojom.WeChatBrowser",
		"applet.mojom.WeChatBrowserHost",
		"flue.mojom.Report",
	}
	got := AppletInterfaces()
	if len(got) != len(want) {
		t.Fatalf("interface count = %d, want %d (%v)", len(got), len(want), got)
	}
	for i, name := range want {
		if got[i] != name {
			t.Fatalf("interface[%d] = %q, want %q", i, got[i], name)
		}
	}
}

func TestEveryInterfaceHasAtLeastOneBinding(t *testing.T) {
	for _, name := range AppletInterfaces() {
		if len(BindingsFor(name)) == 0 {
			t.Fatalf("interface %q has no binding sites", name)
		}
	}
}

// The name RVAs are the measured .rdata addresses; a typo here would silently make the
// table describe strings that are not interface names.
func TestInterfaceNameRVAsArePinned(t *testing.T) {
	cases := map[string]uint32{
		"applet.mojom.HostInterface":           0x4E8FE7,
		"applet.mojom.JSApiInterface":          0x4E9160,
		"applet.mojom.AppletEventInterface":    0x4E9210,
		"applet.mojom.WebviewManagerInterface": 0x4E9418,
		"flue.mojom.Report":                    0x4EF89B,
	}
	for name, want := range cases {
		got := BindingsFor(name)
		if len(got) == 0 {
			t.Fatalf("no bindings for %q", name)
		}
		for _, b := range got {
			if b.NameRVA != want {
				t.Fatalf("%q name rva = 0x%X, want 0x%X", name, b.NameRVA, want)
			}
		}
	}
}

// Every owner and site has to be a distinct, plausible code address; an accidental copy
// of the same pair twice would make the table look bigger than the measurement.
func TestBindingSitesAreInCode(t *testing.T) {
	const textLo, textHi = 0x1000, 0x5DA000
	seen := make(map[[2]uint32]bool, len(AppletInterfaceBindings))
	for _, b := range AppletInterfaceBindings {
		if b.Owner < textLo || b.Owner >= textHi {
			t.Fatalf("owner 0x%X for %q is outside .text", b.Owner, b.Interface)
		}
		if b.Site < b.Owner {
			t.Fatalf("site 0x%X for %q lies before its owner 0x%X", b.Site, b.Interface, b.Owner)
		}
		key := [2]uint32{b.Owner, b.Site}
		if seen[key] {
			t.Fatalf("duplicate binding owner=0x%X site=0x%X", b.Owner, b.Site)
		}
		seen[key] = true
	}
}

func TestAppletInterfaceNoteKeepsTheSearchCorrection(t *testing.T) {
	note := AppletInterfaceNote
	for _, want := range []string{
		"lea references",
		"0x21F7E7",
		"0x1B8370",
		"the dword form simply does not exist in the image",
		"reads exactly like",
	} {
		if !strings.Contains(note, want) {
			t.Fatalf("note does not contain %q", want)
		}
	}
	for _, bad := range []string{
		"the shim does not know these interfaces",
	} {
		if strings.Contains(note, bad) && !strings.Contains(note, "\""+bad+"\"") {
			t.Fatalf("note repeats the retired claim %q", bad)
		}
	}
}
