//go:build windows && windivert

package inline

import (
	"testing"
	"unsafe"
)

func TestWinDivertAddressMatchesPublic22ABI(t *testing.T) {
	var address wdAddress
	if unsafe.Sizeof(address) != 80 || unsafe.Alignof(address) != 8 || unsafe.Offsetof(address.Data) != 16 {
		t.Fatal("WINDIVERT_ADDRESS must match the native 80-byte ABI")
	}
	address.Flags = 7 | (9 << 8) | (1 << 18)
	address.setOutbound(true)
	if !address.outbound() || address.Flags&0xffff != 7|(9<<8) || address.Flags&(1<<18) == 0 {
		t.Fatal("outbound flag corrupted unrelated address fields")
	}
	address.setOutbound(false)
	if address.outbound() || address.Flags&(1<<18) == 0 {
		t.Fatal("outbound clear corrupted unrelated flags")
	}
}
