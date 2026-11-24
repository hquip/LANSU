//go:build windows

package wxhost

import (
	"slices"
	"testing"
)

func TestBrokerArgsFormatting(t *testing.T) {
	args := brokerArgs(BrokerOptions{
		RuntimeDir: `D:\wmpf_portable\runtime`,
		RootDir:    `D:\Temp\broker-test`,
		ProductID:  1002,
		LoginUin:   "10001",
		LoginUser:  "wxid_capx",
	})
	for _, want := range []string{
		"-runtime-dir", `D:\wmpf_portable\runtime`,
		"-mode", "broker-serve",
		"-product-id", "1002",
		"-root-dir", `D:\Temp\broker-test`,
		"-login-uin", "10001",
		"-login-user", "wxid_capx",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("brokerArgs missing %q in %v", want, args)
		}
	}
}

func TestSanitizeID(t *testing.T) {
	if got := sanitizeID("inst/1: test!"); got != "inst1test" {
		t.Errorf("sanitizeID = %q, want inst1test", got)
	}
	if got := sanitizeID("!!!"); got != "default" {
		t.Errorf("sanitizeID fallback = %q, want default", got)
	}
}
