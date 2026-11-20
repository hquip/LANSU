//go:build pcap && windows

// Package pcapbridge uses Npcap's documented WinPcap C ABI without CGO.
// https://npcap.com/guide/wpcap/pcap.html
package pcapbridge

import (
	"errors"
	"fmt"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/windows"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type Address struct{ IP net.IP }
type Device struct {
	Name, Description string
	Addresses         []Address
}
type library struct {
	handle     windows.Handle
	procedures map[string]uintptr
}

var libraryMu sync.Mutex
var loaded *library

func load() (*library, error) {
	libraryMu.Lock()
	defer libraryMu.Unlock()
	if loaded != nil {
		return loaded, nil
	}
	path := os.Getenv("CAPX_PCAP_DLL")
	if path == "" {
		dir, err := windows.GetSystemDirectory()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "Npcap", "wpcap.dll")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("CAPX_PCAP_DLL must be an absolute trusted library path")
	}
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("Npcap unavailable (%s): %w; install the official Npcap runtime", path, err)
	}
	lib := &library{handle: h, procedures: map[string]uintptr{}}
	for _, name := range []string{"pcap_findalldevs", "pcap_freealldevs", "pcap_open_live", "pcap_close", "pcap_next_ex", "pcap_datalink", "pcap_compile", "pcap_setfilter", "pcap_freecode", "pcap_geterr", "pcap_setnonblock"} {
		proc, err := windows.GetProcAddress(h, name)
		if err != nil {
			windows.FreeLibrary(h)
			return nil, fmt.Errorf("Npcap export %s: %w", name, err)
		}
		lib.procedures[name] = proc
	}
	if initialize, err := windows.GetProcAddress(h, "pcap_init"); err == nil {
		var message [256]byte
		code, _, _ := syscall.SyscallN(initialize, 1, uintptr(unsafe.Pointer(&message[0])))
		if int32(code) != 0 {
			windows.FreeLibrary(h)
			return nil, fmt.Errorf("Npcap UTF-8 initialization: %s", windows.ByteSliceToString(message[:]))
		}
	}
	loaded = lib
	return lib, nil
}
func (l *library) call(name string, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(l.procedures[name], args...)
	return r
}

type nativeInterface struct {
	Next, Name, Description, Addresses uintptr
	Flags                              uint32
}
type nativeAddress struct{ Next, Address, Netmask, Broadcast, Destination uintptr }

// Windows timeval uses two 32-bit longs, on both 32- and 64-bit Windows.
type nativeHeader struct {
	Seconds, Microseconds int32
	CaptureLength, Length uint32
}
type nativeProgram struct {
	Length       uint32
	Instructions uintptr
}

func textAt(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	return windows.BytePtrToString((*byte)(unsafe.Pointer(ptr)))
}
func addressAt(ptr uintptr) net.IP {
	if ptr == 0 {
		return nil
	}
	family := *(*uint16)(unsafe.Pointer(ptr))
	switch family {
	case windows.AF_INET:
		return append(net.IP(nil), unsafe.Slice((*byte)(unsafe.Pointer(ptr+4)), 4)...)
	case windows.AF_INET6:
		return append(net.IP(nil), unsafe.Slice((*byte)(unsafe.Pointer(ptr+8)), 16)...)
	}
	return nil
}
func FindAllDevs() ([]Device, error) {
	lib, err := load()
	if err != nil {
		return nil, err
	}
	var head uintptr
	var buffer [256]byte
	if int32(lib.call("pcap_findalldevs", uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&buffer[0])))) < 0 {
		return nil, fmt.Errorf("Npcap enumerate: %s", windows.ByteSliceToString(buffer[:]))
	}
	defer lib.call("pcap_freealldevs", head)
	out := []Device{}
	count := 0
	for item := head; item != 0; {
		count++
		if count > 4096 {
			return nil, errors.New("invalid Npcap interface chain")
		}
		node := (*nativeInterface)(unsafe.Pointer(item))
		d := Device{Name: textAt(node.Name), Description: textAt(node.Description)}
		addressCount := 0
		for address := node.Addresses; address != 0; {
			addressCount++
			if addressCount > 1024 {
				return nil, errors.New("invalid Npcap address chain")
			}
			a := (*nativeAddress)(unsafe.Pointer(address))
			if ip := addressAt(a.Address); ip != nil {
				d.Addresses = append(d.Addresses, Address{IP: ip})
			}
			address = a.Next
		}
		out = append(out, d)
		item = node.Next
	}
	return out, nil
}

type Handle struct {
	mu      sync.Mutex
	lib     *library
	pointer uintptr
	link    layers.LinkType
}

func OpenLive(name string, snap int32, promisc bool, timeout time.Duration) (*Handle, error) {
	if snap < 1 || snap > 16<<20 {
		return nil, errors.New("invalid Npcap snap length")
	}
	lib, err := load()
	if err != nil {
		return nil, err
	}
	cName, err := windows.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	var buffer [256]byte
	var mode uintptr
	if promisc {
		mode = 1
	}
	milliseconds := max(1, min(timeout.Milliseconds(), 1000))
	ptr := lib.call("pcap_open_live", uintptr(unsafe.Pointer(cName)), uintptr(snap), mode, uintptr(milliseconds), uintptr(unsafe.Pointer(&buffer[0])))
	if ptr == 0 {
		return nil, fmt.Errorf("Npcap open: %s", windows.ByteSliceToString(buffer[:]))
	}
	if int32(lib.call("pcap_setnonblock", ptr, 1, uintptr(unsafe.Pointer(&buffer[0])))) < 0 {
		lib.call("pcap_close", ptr)
		return nil, fmt.Errorf("Npcap nonblocking mode: %s", windows.ByteSliceToString(buffer[:]))
	}
	link := int32(lib.call("pcap_datalink", ptr))
	if link < 0 || link > 255 {
		lib.call("pcap_close", ptr)
		return nil, fmt.Errorf("unsupported Npcap datalink %d", link)
	}
	return &Handle{lib: lib, pointer: ptr, link: layers.LinkType(link)}, nil
}
func (h *Handle) LinkType() layers.LinkType { return h.link }
func (h *Handle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pointer != 0 {
		h.lib.call("pcap_close", h.pointer)
		h.pointer = 0
	}
}
func (h *Handle) SetBPFFilter(filter string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pointer == 0 {
		return io.EOF
	}
	value, err := windows.BytePtrFromString(filter)
	if err != nil {
		return err
	}
	var program nativeProgram
	if int32(h.lib.call("pcap_compile", h.pointer, uintptr(unsafe.Pointer(&program)), uintptr(unsafe.Pointer(value)), 1, 0xffffffff)) < 0 {
		return fmt.Errorf("Npcap compile filter: %s", textAt(h.lib.call("pcap_geterr", h.pointer)))
	}
	defer h.lib.call("pcap_freecode", uintptr(unsafe.Pointer(&program)))
	if int32(h.lib.call("pcap_setfilter", h.pointer, uintptr(unsafe.Pointer(&program)))) < 0 {
		return fmt.Errorf("Npcap set filter: %s", textAt(h.lib.call("pcap_geterr", h.pointer)))
	}
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "Npcap read timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (h *Handle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pointer == 0 {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	var header, data uintptr
	code := int32(h.lib.call("pcap_next_ex", h.pointer, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data))))
	switch code {
	case 0:
		time.Sleep(5 * time.Millisecond)
		return nil, gopacket.CaptureInfo{}, timeoutError{}
	case -2:
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	if code != 1 || header == 0 || data == 0 {
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("Npcap read: %s", textAt(h.lib.call("pcap_geterr", h.pointer)))
	}
	meta := *(*nativeHeader)(unsafe.Pointer(header))
	if meta.CaptureLength > 16<<20 || meta.Length < meta.CaptureLength {
		return nil, gopacket.CaptureInfo{}, errors.New("invalid Npcap packet length")
	}
	body := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(data)), int(meta.CaptureLength))...)
	return body, gopacket.CaptureInfo{Timestamp: time.Unix(int64(meta.Seconds), int64(meta.Microseconds)*1000), CaptureLength: int(meta.CaptureLength), Length: int(meta.Length)}, nil
}
