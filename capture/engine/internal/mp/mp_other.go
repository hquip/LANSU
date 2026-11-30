//go:build !windows

package mp

import (
	"errors"
	"time"
)

const IPhoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) " +
	"AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 " +
	"MicroMessenger/8.0.50(0x18003228) NetType/WIFI Language/zh_CN"

const (
	HomeURL   = "https://mp.weixin.qq.com/"
	SearchURL = "https://mp.weixin.qq.com/cgi-bin/searchbiz"
)

var errUnsupportedPlatform = errors.New("mp account shell is only supported on Windows")

type Shell struct {
	Exe     string `json:"exe"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

func FindShells() []Shell { return nil }

type Options struct {
	ShellExe      string
	UserDataDir   string
	URL           string
	UserAgent     string
	ExtraArgs     []string
	Visible       bool
	DisableBridge bool
}

type Status struct {
	PID            uint32    `json:"pid"`
	Running        bool      `json:"running"`
	ExitCode       int       `json:"exit_code"`
	StartedAt      time.Time `json:"started_at"`
	UptimeSec      float64   `json:"uptime_sec"`
	URL            string    `json:"url"`
	CurrentURL     string    `json:"current_url,omitempty"`
	SearchQuery    string    `json:"search_query,omitempty"`
	UserAgent      string    `json:"user_agent"`
	Profile        string    `json:"profile"`
	Shell          string    `json:"shell"`
	CDPPort        int       `json:"cdp_port,omitempty"`
	BridgeInjected int       `json:"bridge_injected"`
	Cmdline        string    `json:"cmdline"`
}

type InstanceStatus struct {
	ID string `json:"id"`
	Status
}

type Manager struct{}

func NewManager(_ func(string)) *Manager { return &Manager{} }

func (m *Manager) Launch(_ string, _ Options) (InstanceStatus, error) {
	return InstanceStatus{}, errUnsupportedPlatform
}

func (m *Manager) List() []InstanceStatus { return []InstanceStatus{} }

func (m *Manager) Get(_ string) (InstanceStatus, bool) { return InstanceStatus{}, false }

func (m *Manager) Stop(_ string) error { return errUnsupportedPlatform }

func (m *Manager) StopAll() {}

func (m *Manager) Reap() int { return 0 }
