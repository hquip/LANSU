//go:build windows && windivert

// WinDivert backend (M6). Requires the WinDivert driver + DLL (WinDivert.dll /
// WinDivert64.sys) present and capx running elevated. Build with:
//
//	go build -tags "windivert" ./cmd/captured
//
// The actual match/replace decision is made by the platform-independent Engine
// (engine.go); this file is only the kernel I/O plumbing: it diverts packets
// at the NETWORK layer, hands each packet to the engine, drops or rewrites it,
// recomputes checksums via WinDivertHelperCalcChecksums, and re-injects.
package inline

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/store"
)

// WinDivert 2.2's public ABI is 80 bytes: 16-byte header + 64-byte union.
// Keep 8-byte alignment for the native timestamp and preserve the full union.
// https://github.com/basil00/WinDivert/blob/v2.2.2/include/windivert.h
type wdAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved  uint32
	Data      [64]byte
}

const wdAddrSize = 80

func (a *wdAddress) outbound() bool { return a.Flags&(1<<17) != 0 }
func (a *wdAddress) setOutbound(value bool) {
	if value {
		a.Flags |= 1 << 17
	} else {
		a.Flags &^= 1 << 17
	}
}

type windivertBackend struct {
	dll      *windows.LazyDLL
	pOpen    *windows.LazyProc
	pRecv    *windows.LazyProc
	pSend    *windows.LazyProc
	pClose   *windows.LazyProc
	pCalcSum *windows.LazyProc

	mu     sync.Mutex
	handle windows.Handle
}

func newBackend() backend {
	filename := os.Getenv("CAPX_WINDIVERT_DLL")
	if filename != "" && !filepath.IsAbs(filename) {
		filename = ""
	}
	if filename == "" {
		executable, _ := os.Executable()
		base := filepath.Dir(executable)
		filename = filepath.Join(base, "runtime", "windivert", "WinDivert.dll")
		if _, err := os.Stat(filename); err != nil {
			filename = filepath.Join(base, "WinDivert.dll")
		}
	}
	dll := windows.NewLazyDLL(filename)
	b := &windivertBackend{
		dll:      dll,
		pOpen:    dll.NewProc("WinDivertOpen"),
		pRecv:    dll.NewProc("WinDivertRecv"),
		pSend:    dll.NewProc("WinDivertSend"),
		pClose:   dll.NewProc("WinDivertClose"),
		pCalcSum: dll.NewProc("WinDivertHelperCalcChecksums"),
		handle:   windows.InvalidHandle,
	}
	return b
}

func (b *windivertBackend) name() string { return "windivert" }

// available reports whether WinDivert.dll could be loaded.
func (b *windivertBackend) available() bool {
	if err := b.dll.Load(); err != nil {
		return false
	}
	for _, proc := range []*windows.LazyProc{b.pOpen, b.pRecv, b.pSend, b.pClose, b.pCalcSum} {
		if proc.Find() != nil {
			return false
		}
	}
	return true
}

func (b *windivertBackend) open(filter string, flags ...uint64) (windows.Handle, error) {
	if filter == "" {
		filter = "tcp or udp"
	}
	cfilter, err := windows.BytePtrFromString(filter)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var mode uintptr
	if len(flags) > 0 {
		mode = uintptr(flags[0])
	}
	// WinDivertOpen(filter, layer=0 NETWORK, priority=0, flags)
	r, _, e := b.pOpen.Call(
		uintptr(unsafe.Pointer(cfilter)),
		0, 0, mode,
	)
	h := windows.Handle(r)
	if h == windows.InvalidHandle {
		return h, fmt.Errorf("WinDivertOpen failed: %v", e)
	}
	return h, nil
}

func (b *windivertBackend) run(ctx context.Context, filter string, eng *Engine, st *store.Store) error {
	h, err := b.open(filter)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.handle = h
	b.mu.Unlock()

	finish := b.watchHandle(ctx, h)
	defer finish()

	packet := make([]byte, 65575)
	var addr wdAddress
	var recvLen uint32

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r, _, receiveError := b.pRecv.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&packet[0])),
			uintptr(len(packet)),
			uintptr(unsafe.Pointer(&recvLen)),
			uintptr(unsafe.Pointer(&addr)),
		)
		if r == 0 {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("WinDivertRecv failed: %v", receiveError)
		}
		if recvLen == 0 {
			continue
		}
		if recvLen > uint32(len(packet)) {
			return fmt.Errorf("WinDivert returned an invalid packet length")
		}
		pkt := packet[:recvLen]
		proto, sport, dport := parseL4(pkt)

		out, drop, hit, modified := eng.Apply(pkt, proto, sport, dport)
		if drop {
			if hit {
				st.Publish(model.Event{Source: model.SourceProxy, Kind: "inline_drop",
					Data: map[string]string{"proto": proto, "len": fmt.Sprint(len(pkt))}})
			}
			continue // do not re-inject => dropped
		}
		if len(out) == 0 {
			return fmt.Errorf("inline rule produced an empty packet")
		}
		if modified {
			// recompute checksums after an in-place rewrite or TCP seq/ack fix-up
			b.pCalcSum.Call(
				uintptr(unsafe.Pointer(&out[0])),
				uintptr(len(out)),
				uintptr(unsafe.Pointer(&addr)),
				0,
			)
		}
		if hit {
			st.Publish(model.Event{Source: model.SourceProxy, Kind: "inline_replace",
				Data: map[string]string{"proto": proto, "len": fmt.Sprint(len(out))}})
		}
		var sendLen uint32
		sent, _, sendError := b.pSend.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&out[0])),
			uintptr(len(out)),
			uintptr(unsafe.Pointer(&sendLen)),
			uintptr(unsafe.Pointer(&addr)),
		)
		if sent == 0 || sendLen != uint32(len(out)) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("WinDivert reinjection failed: %v", sendError)
		}
	}
}

func (b *windivertBackend) send(pkt []byte, outbound bool) error {
	if len(pkt) == 0 {
		return fmt.Errorf("empty packet")
	}
	b.mu.Lock()
	h := b.handle
	b.mu.Unlock()
	if h == windows.InvalidHandle {
		// open a transient handle in send-only mode (filter "false" => no recv)
		var err error
		h, err = b.open("false", 0x0008)
		if err != nil {
			return err
		}
		defer b.pClose.Call(uintptr(h))
	}
	var addr wdAddress
	// Zero header selects the NETWORK layer.
	if outbound {
		addr.setOutbound(true)
	}
	// fill checksums for the injected packet
	b.pCalcSum.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&addr)),
		0,
	)
	var sendLen uint32
	r, _, e := b.pSend.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(&addr)),
	)
	if r == 0 {
		return fmt.Errorf("WinDivertSend failed: %v", e)
	}
	return nil
}

func (b *windivertBackend) runRedirect(ctx context.Context, filter string, redir *Redirector, st *store.Store) error {
	h, err := b.open(filter)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.handle = h
	b.mu.Unlock()
	finish := b.watchHandle(ctx, h)
	defer finish()

	packet := make([]byte, 65575)
	var addr wdAddress
	var recvLen uint32
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r, _, receiveError := b.pRecv.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&packet[0])),
			uintptr(len(packet)),
			uintptr(unsafe.Pointer(&recvLen)),
			uintptr(unsafe.Pointer(&addr)),
		)
		if r == 0 {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("WinDivertRecv failed: %v", receiveError)
		}
		if recvLen == 0 {
			continue
		}
		if recvLen > uint32(len(packet)) {
			return fmt.Errorf("WinDivert returned an invalid packet length")
		}
		pkt := packet[:recvLen]
		outbound := addr.outbound()
		mod, flip := redir.Apply(pkt, outbound)
		if flip {
			if outbound {
				addr.setOutbound(false)
			} else {
				addr.setOutbound(true)
			}
		}
		if mod {
			b.pCalcSum.Call(
				uintptr(unsafe.Pointer(&pkt[0])),
				uintptr(len(pkt)),
				uintptr(unsafe.Pointer(&addr)),
				0,
			)
			st.Publish(model.Event{Source: model.SourceProxy, Kind: "transparent_redirect",
				Data: map[string]string{"len": fmt.Sprint(len(pkt))}})
		}
		var sendLen uint32
		sent, _, sendError := b.pSend.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&pkt[0])),
			uintptr(len(pkt)),
			uintptr(unsafe.Pointer(&sendLen)),
			uintptr(unsafe.Pointer(&addr)),
		)
		if sent == 0 || sendLen != uint32(len(pkt)) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("WinDivert redirect reinjection failed: %v", sendError)
		}
	}
}

// parseL4 extracts the transport protocol and ports from a raw IP packet
// (IPv4/IPv6, TCP/UDP), walking IPv6 extension headers via the shared parser.
// Returns ("", 0, 0) when unknown.
func parseL4(pkt []byte) (proto string, sport, dport int) {
	info := parseIP(pkt)
	return info.Proto, info.SrcPort, info.DstPort
}

// The cancellation goroutine owns this exact handle, not a later replacement.
func (b *windivertBackend) watchHandle(ctx context.Context, h windows.Handle) func() {
	done := make(chan struct{})
	var once sync.Once
	closeHandle := func() {
		once.Do(func() {
			b.mu.Lock()
			if b.handle == h {
				b.handle = windows.InvalidHandle
			}
			b.mu.Unlock()
			b.pClose.Call(uintptr(h))
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			closeHandle()
		case <-done:
		}
	}()
	return func() { closeHandle(); close(done) }
}
