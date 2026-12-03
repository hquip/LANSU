//go:build !windows && !linux

package wxhost

import (
	"errors"
	"time"
)

var errUnsupportedPlatform = errors.New("wxhost is only supported on Windows")

func formatRVA(v uint32) string {
	if v == 0 {
		return ""
	}
	const hex = "0123456789abcdef"
	buf := []byte("0x00000000")
	for i := 9; i >= 2; i-- {
		buf[i] = hex[v&0xf]
		v >>= 4
	}
	return string(buf)
}

type Child struct {
	PID  uint32 `json:"pid"`
	Role string `json:"role"`
}

type Status struct {
	PID         uint32      `json:"pid"`
	Running     bool        `json:"running"`
	ExitCode    int         `json:"exit_code"`
	StartedAt   time.Time   `json:"started_at"`
	UptimeSec   float64     `json:"uptime_sec"`
	MojoChannel bool        `json:"mojo_channel"`
	Children    []Child     `json:"children"`
	ChildCount  int         `json:"child_count"`
	RootFiles   int         `json:"root_files"`
	Verdict     string      `json:"verdict"`
	Stderr      string      `json:"stderr,omitempty"`
	Stdout      string      `json:"stdout,omitempty"`
	Cmdline     string      `json:"cmdline"`
	Unpin       *UnpinPatch `json:"unpin,omitempty"`
	RuntimeDir  string      `json:"runtime_dir"`
}

type Manager struct{}

func NewManager(_ func(string)) *Manager { return &Manager{} }

func (m *Manager) StopAll() {}

func (m *Manager) BrokerStopAll() {}

func ClientVersion() uint64 { return 0 }

func Probe() (Runtime, error) { return Runtime{}, errUnsupportedPlatform }

func ProbeLoader() (Runtime, error) { return Runtime{}, errUnsupportedPlatform }

func ChannelsForPID(pid uint32) ([]NamedChannel, error) {
	if pid == 0 {
		return nil, nil
	}
	return nil, errUnsupportedPlatform
}
