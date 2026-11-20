//go:build pcap && windows

package pcapbridge

import (
	"encoding/binary"
	"golang.org/x/sys/windows"
	"net"
	"testing"
	"unsafe"
)

func TestNpcapWindowsABIAndAddressCopies(t *testing.T) {
	var header nativeHeader
	if unsafe.Sizeof(header) != 16 || unsafe.Offsetof(header.CaptureLength) != 8 || unsafe.Offsetof(header.Length) != 12 {
		t.Fatal("Npcap pcap_pkthdr Windows ABI mismatch")
	}
	var entry nativeInterface
	word := unsafe.Sizeof(uintptr(0))
	if unsafe.Offsetof(entry.Flags) != 4*word {
		t.Fatal("Npcap pcap_if_t ABI mismatch")
	}
	var address [32]byte
	binary.LittleEndian.PutUint16(address[:2], windows.AF_INET)
	copy(address[4:8], []byte{127, 0, 0, 1})
	ip := addressAt(uintptr(unsafe.Pointer(&address[0])))
	address[4] = 99
	if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("Npcap IPv4 address was not copied before freeing native memory")
	}
	binary.LittleEndian.PutUint16(address[:2], windows.AF_INET6)
	copy(address[8:24], net.ParseIP("2001:db8::1").To16())
	if ip := addressAt(uintptr(unsafe.Pointer(&address[0]))); !ip.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatal("Npcap IPv6 sockaddr layout mismatch")
	}
}
