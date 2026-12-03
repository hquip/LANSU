//go:build windows

package wxcdp

import (
	"net"
	"net/http"
	"net/netip"

	"lansu/captureengine/internal/wxhost"
)

func peerPID(r *http.Request) uint32 {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if !ok || err != nil {
		return 0
	}
	local := addr.AddrPort()
	return wxhost.TCPPeerPID(netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()), netip.AddrPortFrom(local.Addr().Unmap(), local.Port()))
}
