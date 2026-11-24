//go:build windows

package wxhost

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Listener is one TCP socket in the LISTEN state, as reported by the kernel.
type Listener struct {
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	PID     uint32 `json:"pid"`
}

// TCP_TABLE_OWNER_PID_LISTENER from iphlpapi.h. The owner-pid tables are the only
// ones that attribute a socket to a process, which is what lets us spot the
// devtools listener a host instance opens for itself.
const tcpTableOwnerPIDListener = 3

// mibTCPRowOwnerPID mirrors MIB_TCPROW_OWNER_PID (24 bytes). Ports arrive in
// network byte order inside the low 16 bits of their DWORD, so on a little-endian
// machine the two bytes to swap are the first two of the field, not the last two.
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	errInsufficientBuffer   = windows.Errno(122)
)

// Listeners enumerates every TCP socket in the LISTEN state on this machine.
func Listeners() ([]Listener, error) {
	var size uint32
	// First call sizes the buffer; ERROR_INSUFFICIENT_BUFFER is the expected reply.
	ret, _, _ := procGetExtendedTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0,
		uintptr(windows.AF_INET), uintptr(tcpTableOwnerPIDListener), 0)
	if windows.Errno(ret) != errInsufficientBuffer && windows.Errno(ret) != windows.ERROR_SUCCESS {
		return nil, fmt.Errorf("GetExtendedTcpTable size: %w", windows.Errno(ret))
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	ret, _, _ = procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)), 0, uintptr(windows.AF_INET),
		uintptr(tcpTableOwnerPIDListener), 0)
	if windows.Errno(ret) != windows.ERROR_SUCCESS {
		return nil, fmt.Errorf("GetExtendedTcpTable: %w", windows.Errno(ret))
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if rowSize == 0 {
		return nil, nil
	}
	need := 4 + int(count)*rowSize
	if need > len(buf) {
		return nil, fmt.Errorf("tcp table truncated: need %d have %d", need, len(buf))
	}
	out := make([]Listener, 0, count)
	for i := 0; i < int(count); i++ {
		start := 4 + i*rowSize
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[start]))
		port := binary.BigEndian.Uint16((*[4]byte)(unsafe.Pointer(&row.LocalPort))[:2])
		addr := make(net.IP, 4)
		binary.LittleEndian.PutUint32(addr, row.LocalAddr)
		out = append(out, Listener{Address: addr.String(), Port: port, PID: row.OwningPID})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].PID < out[j].PID
	})
	return out, nil
}

// ListenersFor keeps only the sockets owned by one of the given processes, which
// is how a host instance's own listeners are separated from the rest of the box.
func ListenersFor(pids map[uint32]bool) []Listener {
	if len(pids) == 0 {
		return nil
	}
	all, err := Listeners()
	if err != nil {
		return nil
	}
	var out []Listener
	for _, listener := range all {
		if pids[listener.PID] {
			out = append(out, listener)
		}
	}
	return out
}

// loopbackListeners narrows a listener set to the ones a caller can reach on this
// machine, which is every address WMPF currently binds.
func loopbackListeners(in []Listener) []Listener {
	var out []Listener
	for _, listener := range in {
		ip := net.ParseIP(listener.Address)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			out = append(out, listener)
		}
	}
	return out
}
