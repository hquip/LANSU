//go:build windows

package wxhost

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TCPPeerPID(peer, server netip.AddrPort) uint32 {
	if !peer.Addr().IsLoopback() || !server.Addr().IsLoopback() {
		return 0
	}
	const ownerPIDConnections = 4
	const established = 5
	var size uint32
	status, _, _ := procGetExtendedTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, ownerPIDConnections, 0)
	if windows.Errno(status) != errInsufficientBuffer || size < 4 || size > 16<<20 {
		return 0
	}
	buf := make([]byte, size)
	status, _, _ = procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, ownerPIDConnections, 0)
	if status != 0 {
		return 0
	}
	count := binary.LittleEndian.Uint32(buf)
	if count > uint32((len(buf)-4)/24) {
		return 0
	}
	var pid uint32
	for i := uint32(0); i < count; i++ {
		row := buf[4+i*24:][:24]
		addr := func(b []byte) netip.AddrPort {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[:4])), binary.BigEndian.Uint16(b[4:6]))
		}
		if binary.LittleEndian.Uint32(row) == established && addr(row[4:12]) == peer && addr(row[12:20]) == server {
			owner := binary.LittleEndian.Uint32(row[20:])
			if pid != 0 && pid != owner {
				return 0
			}
			pid = owner
		}
	}
	return pid
}
