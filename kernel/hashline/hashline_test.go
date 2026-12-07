package hashline

import (
	"strings"
	"testing"
)

func TestHashLineFormatAndApply(t *testing.T) {
	src := "package main\n\nfunc add(a, b int) int {\n\treturn a - b\n}\n"
	annotated := FormatRange(src, 1, 0)
	lines := strings.Split(strings.TrimSuffix(annotated, "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 annotated lines, got %d:\n%s", len(lines), annotated)
	}
	anchor4 := Anchor(4, "\treturn a - b")
	if !strings.HasPrefix(lines[3], anchor4+"|") {
		t.Fatalf("line 4 mismatch: got %q want prefix %q", lines[3], anchor4+"|")
	}

	res, err := Apply(src, []Edit{
		{
			Op:      "replace",
			Anchor:  anchor4 + "|\treturn a - b", // model copied display suffix too
			Content: "\treturn a + b",
		},
		{
			Op:      "insert_after",
			Anchor:  Anchor(1, "package main"),
			Content: "// patched via hashline",
		},
	}, FileHash(src))
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	want := "package main\n// patched via hashline\n\nfunc add(a, b int) int {\n\treturn a + b\n}\n"
	if res.Content != want {
		t.Fatalf("content mismatch:\ngot:\n%q\nwant:\n%q", res.Content, want)
	}
	if !res.Changed || res.AppliedEdits != 2 || res.LineCount != 6 {
		t.Fatalf("unexpected result metadata: %+v", res)
	}
}

func TestHashLineStaleAnchorIncludesNearbyHint(t *testing.T) {
	orig := "line1\nline2\ntarget line\nline4\n"
	oldAnchor := Anchor(3, "target line")
	shifted := "header\n" + orig
	_, err := Apply(shifted, []Edit{{Anchor: oldAnchor, Content: "new"}}, "")
	if err == nil {
		t.Fatal("expected stale anchor error")
	}
	if !strings.Contains(err.Error(), "stale anchor") || !strings.Contains(err.Error(), "currently appears at line 4") {
		t.Fatalf("expected actionable shifted-line hint, got: %v", err)
	}
}

func TestHashLineRangeDeleteAndCRLF(t *testing.T) {
	src := "a\r\nb\r\nc\r\nd\r\n"
	res, err := Apply(src, []Edit{
		{
			Op:          "delete",
			StartAnchor: Anchor(2, "b"),
			EndAnchor:   Anchor(3, "c"),
		},
		{
			Op:      "insert_before",
			Anchor:  Anchor(1, "a"),
			Content: "zero",
		},
	}, "")
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	want := "zero\r\na\r\nd\r\n"
	if res.Content != want {
		t.Fatalf("CRLF mismatch: got %q want %q", res.Content, want)
	}
}

func TestHashLineRejectsOverlappingEdits(t *testing.T) {
	src := "one\ntwo\nthree\n"
	_, err := Apply(src, []Edit{
		{StartAnchor: Anchor(1, "one"), EndAnchor: Anchor(2, "two"), Content: "x"},
		{StartAnchor: Anchor(2, "two"), EndAnchor: Anchor(3, "three"), Content: "y"},
	}, "")
	if err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("expected overlap rejection, got: %v", err)
	}
}

func TestHashLineFileHashMismatch(t *testing.T) {
	src := "alpha\nbeta\n"
	_, err := Apply(src, []Edit{{Anchor: Anchor(1, "alpha"), Content: "ALPHA"}}, "deadbeef")
	if err == nil || !strings.Contains(err.Error(), "file hash mismatch") {
		t.Fatalf("expected file hash mismatch, got: %v", err)
	}
}
