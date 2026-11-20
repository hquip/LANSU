//go:build pcap && !windows

package pcapbridge

import (
	"github.com/google/gopacket/pcap"
	"time"
)

type Device = pcap.Interface
type Handle = pcap.Handle

func FindAllDevs() ([]Device, error) { return pcap.FindAllDevs() }
func OpenLive(name string, snap int32, promisc bool, timeout time.Duration) (*Handle, error) {
	return pcap.OpenLive(name, snap, promisc, timeout)
}
