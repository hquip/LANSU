//go:build windows

package wxhook

import (
	"os"
	"testing"
)

func TestDetectWMPFVersionPortablePE(t *testing.T) {
	if got := detectWMPFVersion(`C:\Users\x\RadiumWMPF\25819\extracted\runtime\WeChatAppEx.exe`); got != 25819 {
		t.Fatalf("path version = %d, want 25819", got)
	}
	const portable = `D:\wmpf_portable\runtime\WeChatAppEx.exe`
	if _, err := os.Stat(portable); err != nil {
		t.Skipf("portable runtime not present at %s", portable)
	}
	if got := detectWMPFVersion(portable); got != 25819 {
		t.Fatalf("portable PE version = %d, want 25819", got)
	}
}
