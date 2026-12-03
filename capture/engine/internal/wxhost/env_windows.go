//go:build windows

package wxhost

// Self-check entry point used by the API layer: one call that answers "can this
// machine run a standalone host, and does it need a relocated runtime first".

import (
	"path/filepath"
	"runtime"
)

// Environment summarises host readiness for the standalone path.
type Environment struct {
	OS          string   `json:"os"`
	Arch        string   `json:"arch"`
	Runtimes    []Runtime `json:"runtimes"`
	Count       int       `json:"count"`
	BestRoot    string    `json:"best_root"`
	BestVersion string    `json:"best_version"`
	// SelfContained is true when the best runtime needs nothing outside itself.
	SelfContained bool `json:"self_contained"`
	// Portable is true when the best runtime sits outside every Tencent root.
	Portable bool `json:"portable"`
	// HasFlueMain is required for the standalone host; without it there is no
	// entry point to call.
	HasFlueMain bool `json:"has_flue_main"`
	// CanLaunch is the combined verdict.
	CanLaunch bool `json:"can_launch"`
	// Note explains anything missing.
	Note string `json:"note"`
	// WeChatClientRunning reports whether the official client is up right now;
	// the standalone host does not need it, so this is informational only.
	WeChatClientRunning bool `json:"wechat_client_running"`
	// LiveInstances is how many capx-launched hosts are running.
	LiveInstances int `json:"live_instances"`
}

// Inspect reports host readiness without starting anything.
func Inspect(m *Manager) Environment {
	env := Environment{OS: runtime.GOOS, Arch: runtime.GOARCH}
	env.Runtimes = Discover()
	env.Count = len(env.Runtimes)
	env.WeChatClientRunning = officialClientRunning()
	if env.Count == 0 {
		env.Note = "未找到 WMPF 运行时。把 WeChatAppEx.exe 与 runtime 目录复制到任意位置（例如 D:\\wmpf_portable），或用 CAPX_WMPF_ROOT 指定插件根目录。"
		return env
	}
	best, ok := selectLoaderRuntime(env.Runtimes)
	if !ok {
		best = env.Runtimes[0]
	}
	env.BestRoot = best.Root
	env.BestVersion = best.Product
	env.SelfContained = best.SelfContained
	env.Portable = best.Portable
	env.HasFlueMain = best.HasFlueMain
	env.CanLaunch = best.HasFlueMain && best.Loader != ""
	switch {
	case best.Loader == "":
		env.Note = "找到 runtime 但缺少外层 loader（WeChatAppEx.exe）。runttime 内的同名 exe 会拒绝指向自身，必须用外层这个。"
	case !best.HasFlueMain:
		env.Note = "flue.dll 里找不到 FlueMain 导出，该构建不支持独立宿主。"
	case !best.SelfContained:
		env.Note = "运行时引用了外部 DLL：" + joinList(best.ExternalImports) + "；补齐后即可自洽。"
	default:
		env.Note = "可以启动独立宿主。"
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

func joinList(items []string) string {
	out := ""
	for i, s := range items {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

// officialClientRunning detects the official client so the UI can point out that
// it is not required. Nothing in the standalone path reads from it.
func officialClientRunning() bool {
	procs, err := processesNamed("Weixin.exe")
	if err != nil {
		return false
	}
	return procs > 0
}

// DiscoverSummary is the compact form returned by the listing endpoint: full
// file inventories are megabytes of JSON and no caller needs them.
type DiscoverSummary struct {
	Root            string   `json:"root"`
	Loader          string   `json:"loader"`
	RuntimeDir      string   `json:"runtime_dir"`
	Version         string   `json:"version"`
	Product         string   `json:"product"`
	Portable        bool     `json:"portable"`
	Bundled         bool     `json:"bundled,omitempty"`
	SelfContained   bool     `json:"self_contained"`
	ExternalImports []string `json:"external_imports,omitempty"`
	TotalMB         float64  `json:"total_mb"`
	FileCount       int      `json:"file_count"`
	HasFlueMain     bool     `json:"has_flue_main"`
	FlueMainRVA     string   `json:"flue_main_rva"`
	HasWrapper      bool     `json:"has_wrapper"`
	BiggestFiles    []string `json:"biggest_files"`
}

// Summaries renders the discovered runtimes without the full file inventory.
func Summaries() []DiscoverSummary {
	rts := Discover()
	out := make([]DiscoverSummary, 0, len(rts))
	for _, rt := range rts {
		s := DiscoverSummary{
			Root:            rt.Root,
			Loader:          rt.Loader,
			RuntimeDir:      rt.RuntimeDir,
			Version:         rt.Version,
			Product:         rt.Product,
			Portable:        rt.Portable,
			Bundled:         rt.Bundled,
			SelfContained:   rt.SelfContained,
			ExternalImports: rt.ExternalImports,
			TotalMB:         float64(rt.TotalBytes) / (1 << 20),
			FileCount:       len(rt.Files),
			HasFlueMain:     rt.HasFlueMain,
			FlueMainRVA:     formatRVA(rt.FlueMainRVA),
			HasWrapper:      rt.HasWrapper,
		}
		for i := 0; i < len(rt.Files) && i < 6; i++ {
			f := rt.Files[i]
			s.BiggestFiles = append(s.BiggestFiles, filepath.Base(f.Name))
		}
		out = append(out, s)
	}
	return out
}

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
