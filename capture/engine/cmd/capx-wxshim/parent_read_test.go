//go:build windows

package main

import "testing"

// The -reply literal is how a frame reaches the browser byte for byte, so the parser has to be exact
// about both the bytes and the two length fields: a frame whose header disagrees with its size is
// dropped by the receiver without an error, which is indistinguishable from a refusal.

func TestParseHexFrameAcceptsSeparators(t *testing.T) {
	frame := make([]byte, 24)
	frame[0] = 16
	frame[4] = 24
	text := "10000000-18000000:0000000000000000 0000000000000000"

	got, err := parseHexFrame(text)
	if err != nil {
		t.Fatalf("parseHexFrame: %v", err)
	}
	if len(got) != len(frame) {
		t.Fatalf("got %d bytes, want %d", len(got), len(frame))
	}
	if got[0] != 16 || got[4] != 24 {
		t.Fatalf("length fields came out as %d/%d", got[0], got[4])
	}
}

func TestParseHexFrameRejectsOddLength(t *testing.T) {
	if _, err := parseHexFrame("1000000"); err == nil {
		t.Fatal("an odd number of hex digits was accepted")
	}
}

func TestParseHexFrameRejectsNonHex(t *testing.T) {
	if _, err := parseHexFrame("10zz"); err == nil {
		t.Fatal("a non-hex character was accepted")
	}
}
