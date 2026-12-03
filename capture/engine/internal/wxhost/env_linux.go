//go:build linux

package wxhost

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func formatRVA(v uint32) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("0x%08x", v)
}

func ClientVersion() uint64 { return 0 }

func ChannelsForPID(pid uint32) ([]NamedChannel, error) {
	if pid == 0 {
		return nil, nil
	}
	return nil, errors.New("named WMPF channels are only available on Windows")
}

// Environment summarises host readiness for the standalone Linux WMPF path.
type Environment struct {
	OS                  string    `json:"os"`
	Arch                string    `json:"arch"`
	Runtimes            []Runtime `json:"runtimes"`
	Count               int       `json:"count"`
	BestRoot            string    `json:"best_root"`
	BestVersion         string    `json:"best_version"`
	SelfContained       bool      `json:"self_contained"`
	Portable            bool      `json:"portable"`
	HasHostExport       bool      `json:"has_host_export"`
	HostBinary          string    `json:"host_binary"`
	CanLaunch           bool      `json:"can_launch"`
	Note                string    `json:"note"`
	WeChatClientRunning bool      `json:"wechat_client_running"`
	LiveInstances       int       `json:"live_instances"`
}

// Inspect reports Linux WMPF host readiness without starting anything.
func Inspect(m *Manager) Environment {
	env := Environment{
		OS:                  runtime.GOOS,
		Arch:                runtime.GOARCH,
		HostBinary:          FindLinuxHostBinary(),
		WeChatClientRunning: officialClientRunning(),
	}
	env.Runtimes = Discover()
	env.Count = len(env.Runtimes)
	if env.Count == 0 {
		env.Note = "未找到 Linux RadiumWMPF 运行时。请用 CAPX_WMPF_ROOT 指定路径。"
		return env
	}
	best := env.Runtimes[0]
	env.BestRoot = best.Root
	env.BestVersion = best.Product
	env.SelfContained = best.SelfContained
	env.Portable = best.Portable
	env.HasHostExport = best.HasHostExport
	env.CanLaunch = best.HasHostExport && best.Loader != "" && env.HostBinary != ""
	switch {
	case !best.HasHostExport:
		env.Note = "找到 runtime 但缺少 host/libwmpf_host_export.so。"
	case best.Loader == "":
		env.Note = "缺少 runtime/WeChatAppEx 可执行文件。"
	case env.HostBinary == "":
		env.Note = "已发现 Linux RadiumWMPF，但未编译 wmpf-linux-host。运行 make -C native/wmpf-linux-host 编译宿主 CLI。"
	default:
		env.Note = "可以脱离微信客户端独立启动 Linux 小程序宿主。"
	}
	if m != nil {
		for _, st := range m.List() {
			if st.Running {
				env.LiveInstances++
			}
		}
	}
	return env
}

// Probe returns the highest-priority Linux WMPF runtime on disk.
func Probe() (Runtime, error) {
	rts := Discover()
	if len(rts) == 0 {
		return Runtime{}, errors.New("no Linux RadiumWMPF runtime found (set CAPX_WMPF_ROOT or run extract-runtime.sh)")
	}
	return rts[0], nil
}

// ProbeLoader returns the highest-priority Linux WMPF runtime that has an outer
// loader executable ready to spawn.
func ProbeLoader() (Runtime, error) {
	for _, rt := range Discover() {
		if rt.Loader != "" {
			return rt, nil
		}
	}
	return Runtime{}, errors.New("no Linux RadiumWMPF runtime with loader found (set CAPX_WMPF_ROOT or run extract-runtime.sh)")
}

// DiscoverSummary is the compact form returned by listing endpoints.
type DiscoverSummary struct {
	Root          string   `json:"root"`
	Loader        string   `json:"loader"`
	RuntimeDir    string   `json:"runtime_dir"`
	HostDir       string   `json:"host_dir"`
	Version       string   `json:"version"`
	Product       string   `json:"product"`
	Portable      bool     `json:"portable"`
	SelfContained bool     `json:"self_contained"`
	TotalMB       float64  `json:"total_mb"`
	FileCount     int      `json:"file_count"`
	HasHostExport bool     `json:"has_host_export"`
	HasWrapper    bool     `json:"has_wrapper"`
	BiggestFiles  []string `json:"biggest_files"`
}

// Summaries renders discovered Linux runtimes without the full file inventory.
func Summaries() []DiscoverSummary {
	rts := Discover()
	out := make([]DiscoverSummary, 0, len(rts))
	for _, rt := range rts {
		s := DiscoverSummary{
			Root:          rt.Root,
			Loader:        rt.Loader,
			RuntimeDir:    rt.RuntimeDir,
			HostDir:       rt.HostDir,
			Version:       rt.Version,
			Product:       rt.Product,
			Portable:      rt.Portable,
			SelfContained: rt.SelfContained,
			TotalMB:       float64(rt.TotalBytes) / (1 << 20),
			FileCount:     len(rt.Files),
			HasHostExport: rt.HasHostExport,
			HasWrapper:    rt.HasWrapper,
		}
		for i := 0; i < len(rt.Files) && i < 6; i++ {
			s.BiggestFiles = append(s.BiggestFiles, filepath.Base(rt.Files[i].Name))
		}
		out = append(out, s)
	}
	return out
}

func officialClientRunning() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) == 0 || e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if name == "wechat" || name == "weixin" {
			return true
		}
	}
	return false
}
