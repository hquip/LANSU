package wxhost

// Runtime discovery: locate a WMPF (WeChat Mini Program Framework) runtime
// installation, classify its files, and prove it does not depend on the WeChat
// client install tree. All of this is read-only; nothing is executed.

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// FileInfo is one file inside a WMPF runtime layout.
type FileInfo struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Kind string `json:"kind"` // loader | runtime | host | data | other
}

// Runtime describes one discoverable WMPF runtime installation.
type Runtime struct {
	// Root is the directory holding the outer loader (WeChatAppEx.exe).
	Root string `json:"root"`
	// Loader is the outer loader path (empty when only an extracted runtime
	// directory was found).
	Loader string `json:"loader"`
	// RuntimeDir is the directory that contains flue.dll.
	RuntimeDir string `json:"runtime_dir"`
	// HostDir is the directory that contains wmpf_host_export_x64.dll.
	HostDir string `json:"host_dir"`
	// Version is the numeric plugin build (e.g. "25819") when derivable.
	Version string `json:"version"`
	// Product is the runtime release string, e.g. "xwechat_2026T7_2.5.7".
	Product string `json:"product"`
	// Portable is true when the layout sits outside every Tencent install root.
	Portable bool `json:"portable"`
	// Bundled is true when the layout sits next to the executable (e.g.
	// <exeDir>\RadiumWMPF) shipped inside a release package.
	Bundled bool `json:"bundled,omitempty"`
	// Explicit is true when the operator selected this layout via
	// CAPX_WMPF_ROOT or CAPX_WMPF_RUNTIME.
	Explicit bool `json:"explicit,omitempty"`
	// SelfContained is true when no binary imports a non-system DLL.
	SelfContained bool `json:"self_contained"`
	// ExternalImports lists import DLLs that are neither system DLLs nor
	// siblings inside this layout. Empty means fully self-contained.
	ExternalImports []string `json:"external_imports"`
	// Files is the classified inventory of RuntimeDir.
	Files []FileInfo `json:"files"`
	// TotalBytes is the on-disk size of RuntimeDir plus the loader.
	TotalBytes int64 `json:"total_bytes"`
	// HasFlueMain reports whether RuntimeDir/flue.dll exports FlueMain, the
	// only real entry point a replacement host needs to call.
	HasFlueMain bool   `json:"has_flue_main"`
	FlueMainRVA uint32 `json:"flue_main_rva"`
	// HasWrapper reports whether ilink_wrapper.dll / libilink_wrapper.so is present.
	HasWrapper bool `json:"has_wrapper"`
	// HasHostExport reports whether Linux host/libwmpf_host_export.so is present.
	HasHostExport bool `json:"has_host_export,omitempty"`
}

// BundledRuntimeDir is the directory name checked next to the executable for a
// package-bundled WMPF runtime.
const BundledRuntimeDir = "RadiumWMPF"

var (
	executable    = os.Executable
	portableRoots = []string{`D:\wmpf_portable`, `C:\wmpf_portable`}
)

type rootSpec struct {
	path     string
	explicit bool
	bundled  bool
}

// explicitRoots are the roots the operator configured through the environment.
// They outrank every auto-detected runtime, including the bundled one.
func explicitRoots() []string {
	var roots []string
	if v := strings.TrimSpace(os.Getenv("CAPX_WMPF_ROOT")); v != "" {
		roots = append(roots, v)
	}
	if v := strings.TrimSpace(os.Getenv("CAPX_WMPF_RUNTIME")); v != "" {
		// Allows pointing straight at a runtime directory.
		roots = append(roots, filepath.Dir(v))
	}
	return roots
}

func linuxBundledCandidateRoots(exe string) []string {
	dir := filepath.Dir(exe)
	return []string{
		filepath.Join(dir, BundledRuntimeDir),
		filepath.Join(dir, "runtime", BundledRuntimeDir),
	}
}

func bundledRoots() []string {
	exe, err := executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return nil
	}
	exeDir := filepath.Dir(exe)
	parent := filepath.Dir(exeDir)
	candidates := []string{
		filepath.Join(exeDir, BundledRuntimeDir),
		filepath.Join(exeDir, "runtime", BundledRuntimeDir),
	}
	if parent != "" && !strings.EqualFold(parent, exeDir) {
		candidates = append(candidates,
			filepath.Join(parent, BundledRuntimeDir),
			filepath.Join(parent, "runtime", BundledRuntimeDir),
		)
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range candidates {
		clean := filepath.Clean(c)
		key := strings.ToLower(clean)
		if !seen[key] {
			seen[key] = true
			out = append(out, clean)
		}
	}
	return out
}

func candidateRootSpecs() []rootSpec {
	var specs []rootSpec
	for _, r := range explicitRoots() {
		specs = append(specs, rootSpec{path: r, explicit: true})
	}
	if envTruthy(os.Getenv("CAPX_WMPF_NO_AUTODETECT")) {
		// Callers that must see only their own root (tests, multi-tenant setups)
		// opt out of machine-wide and exe-adjacent probing entirely.
		return specs
	}
	if runtime.GOOS == "linux" {
		if exe, err := executable(); err == nil && strings.TrimSpace(exe) != "" {
			for _, r := range linuxBundledCandidateRoots(exe) {
				specs = append(specs, rootSpec{path: r, bundled: true})
			}
		}
		specs = append(specs, rootSpec{path: "./RadiumWMPF"})
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			specs = append(specs,
				rootSpec{path: filepath.Join(home, "RadiumWMPF")},
				rootSpec{path: filepath.Join(home, "Downloads", "wechat-linux", "opt", "wechat", "RadiumWMPF")},
			)
		}
		specs = append(specs, rootSpec{path: "/opt/wechat/RadiumWMPF"})
		return specs
	}
	for _, r := range bundledRoots() {
		specs = append(specs, rootSpec{path: r, bundled: true})
	}
	// Portable copies the operator created by hand.
	for _, base := range portableRoots {
		specs = append(specs, rootSpec{path: base})
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		specs = append(specs, rootSpec{path: filepath.Join(appData, "Tencent", "xwechat", "xplugin", "plugins", "RadiumWMPF")})
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		specs = append(specs, rootSpec{path: filepath.Join(localAppData, "Tencent", "xwechat", "xplugin", "plugins", "RadiumWMPF")})
	}
	return specs
}

// candidateRoots returns every place a WMPF plugin layout may live. Order is
// most-specific first so an explicit or bundled copy wins over an installed one.
func candidateRoots() []string {
	specs := candidateRootSpecs()
	roots := make([]string, 0, len(specs))
	for _, s := range specs {
		roots = append(roots, s.path)
	}
	return roots
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// Discover walks the candidate roots and returns every runtime it can resolve.
// A root may be the plugin directory (holding WeChatAppEx.exe plus versioned
// build directories) or a flattened portable directory.
func Discover() []Runtime {
	var out []Runtime
	seen := map[string]bool{}
	for _, spec := range candidateRootSpecs() {
		root := spec.path
		if !isDir(root) {
			continue
		}
		if rt, ok := resolveLayout(root); ok {
			key := strings.ToLower(rt.RuntimeDir)
			if !seen[key] {
				seen[key] = true
				rt.Explicit = spec.explicit
				rt.Bundled = spec.bundled && !spec.explicit
				out = append(out, rt)
			}
		}
		// The root may itself be a versioned build directory.
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		var builds []string
		for _, e := range entries {
			if e.IsDir() {
				builds = append(builds, filepath.Join(root, e.Name()))
			}
		}
		// Highest build number first: that is the version WeChat would load.
		sort.Sort(sort.Reverse(sort.StringSlice(builds)))
		for _, b := range builds {
			if rt, ok := resolveLayout(b); ok {
				key := strings.ToLower(rt.RuntimeDir)
				if !seen[key] {
					seen[key] = true
					rt.Explicit = spec.explicit
					rt.Bundled = spec.bundled && !spec.explicit
					out = append(out, rt)
				}
			}
		}
	}
	sortRuntimes(out)
	return out
}

func sortRuntimes(rts []Runtime) {
	sort.SliceStable(rts, func(i, j int) bool {
		if rts[i].Explicit != rts[j].Explicit {
			return rts[i].Explicit
		}
		if rts[i].Bundled != rts[j].Bundled {
			return rts[i].Bundled
		}
		return rts[i].TotalBytes > rts[j].TotalBytes
	})
}

// resolveLayout turns one directory into a Runtime when it looks like a WMPF
// layout (either a flat portable dir or a versioned plugin dir).
func resolveLayout(dir string) (Runtime, bool) {
	rt := Runtime{Root: dir}
	// Flat portable layout: dir\WeChatAppEx.exe + dir\runtime\flue.dll
	if isFile(filepath.Join(dir, "WeChatAppEx.exe")) {
		rt.Loader = filepath.Join(dir, "WeChatAppEx.exe")
	}
	if isFile(filepath.Join(dir, "runtime", "flue.dll")) {
		rt.RuntimeDir = filepath.Join(dir, "runtime")
	}
	// Versioned plugin layout: dir\extracted\runtime\flue.dll
	if rt.RuntimeDir == "" && isFile(filepath.Join(dir, "extracted", "runtime", "flue.dll")) {
		rt.RuntimeDir = filepath.Join(dir, "extracted", "runtime")
	}
	// Versioned plugin layout with the loader one level up.
	if rt.Loader == "" && isFile(filepath.Join(filepath.Dir(dir), "WeChatAppEx.exe")) {
		rt.Loader = filepath.Join(filepath.Dir(dir), "WeChatAppEx.exe")
	}
	if rt.RuntimeDir == "" {
		// Maybe dir itself is the runtime directory.
		if isFile(filepath.Join(dir, "flue.dll")) {
			rt.RuntimeDir = dir
			if rt.Loader == "" {
				// Sibling loader (portable layout), one level up.
				up := filepath.Dir(dir)
				if isFile(filepath.Join(up, "WeChatAppEx.exe")) {
					rt.Loader = filepath.Join(up, "WeChatAppEx.exe")
				}
			}
		}
	}
	// A loader without a runtime directory is not a usable runtime: the plugin
	// root itself carries WeChatAppEx.exe while its runtime lives in a versioned
	// subdirectory, which gets its own entry. Returning a loader-only Runtime
	// would make every <runtime>\flue.dll join resolve to "\flue.dll".
	if rt.RuntimeDir == "" {
		return resolveLinuxLayout(dir)
	}
	if hd := filepath.Join(filepath.Dir(rt.RuntimeDir), "host"); isDir(hd) {
		rt.HostDir = hd
	}
	rt.Version = lastNumericComponent(filepath.Dir(rt.RuntimeDir))
	rt.Files, rt.TotalBytes = inventory(rt.RuntimeDir, rt.Loader)
	rt.Portable = !insideTencentInstall(rt.Root)
	rt.HasFlueMain, rt.FlueMainRVA = flueEntry(rt.RuntimeDir)
	rt.HasWrapper = isFile(filepath.Join(rt.RuntimeDir, "ilink_wrapper.dll"))
	rt.Product = runtimeProduct(rt.RuntimeDir)
	rt.ExternalImports = externalImports(rt)
	rt.SelfContained = len(rt.ExternalImports) == 0
	return rt, true
}

// inventory classifies the runtime files so callers can see what they are
// actually shipping: the 226 MB Chromium image dwarfs everything else.
func inventory(runtimeDir, loader string) ([]FileInfo, int64) {
	var out []FileInfo
	var total int64
	entries, err := os.ReadDir(runtimeDir)
	if err != nil {
		return out, total
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		out = append(out, FileInfo{Name: name, Size: info.Size(), Kind: classify(name)})
		total += info.Size()
	}
	if loader != "" {
		if info, err := os.Stat(loader); err == nil {
			total += info.Size()
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	return out, total
}

func classify(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.EqualFold(name, "WeChatAppEx.exe") || name == "WeChatAppEx":
		return "loader"
	case lower == "flue.dll":
		return "runtime"
	case strings.HasPrefix(lower, "ilink"), strings.HasPrefix(lower, "libilink"),
		strings.HasPrefix(lower, "wmpf_host"), strings.HasPrefix(lower, "libwmpf_host"):
		return "host"
	case strings.HasSuffix(lower, ".so"):
		return "runtime"
	case strings.HasSuffix(lower, ".pak"), strings.HasSuffix(lower, ".dat"),
		strings.HasSuffix(lower, ".bin"), strings.HasSuffix(lower, ".json"):
		return "data"
	}
	return "other"
}

func lastNumericComponent(p string) string {
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' })
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "" {
			continue
		}
		allDigits := true
		for _, r := range parts[i] {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return parts[i]
		}
	}
	return ""
}

// insideTencentInstall reports whether p sits under a Tencent-owned install
// root. A layout outside those roots proves the runtime was relocated.
func insideTencentInstall(p string) bool {
	lower := strings.ToLower(filepath.Clean(p))
	for _, marker := range []string{
		`\appdata\roaming\tencent\`,
		`\appdata\local\tencent\`,
		`\program files\tencent\`,
		`\program files (x86)\tencent\`,
		`/opt/wechat/`,
	} {
		if strings.Contains(lower+`\`, marker) || strings.Contains(lower+`/`, marker) {
			return true
		}
	}
	return false
}

// flueEntry resolves the FlueMain export, which is the single function a
// replacement host must call: the shipped loader does nothing else.
func flueEntry(runtimeDir string) (bool, uint32) {
	flue := filepath.Join(runtimeDir, "flue.dll")
	if !isFile(flue) {
		return false, 0
	}
	rva, err := ExportRVA(flue, "FlueMain")
	if err != nil {
		return false, 0
	}
	return true, rva
}

// runtimeProduct extracts the release tag embedded in flue.dll
// (e.g. "xwechat_2026T7_2.5.7") so callers can pin behaviour per version.
func runtimeProduct(runtimeDir string) string {
	return productFromBinary(filepath.Join(runtimeDir, "flue.dll"))
}

// systemDLLs is the allow-list used to decide self-containment. Anything not
// here and not shipped next to flue.dll is an external dependency.
var systemDLLs = map[string]bool{
	"kernel32.dll": true, "user32.dll": true, "gdi32.dll": true, "advapi32.dll": true,
	"shell32.dll": true, "shlwapi.dll": true, "ole32.dll": true, "oleaut32.dll": true,
	"comctl32.dll": true, "comdlg32.dll": true, "crypt32.dll": true, "cryptui.dll": true,
	"dwrite.dll": true, "dwmapi.dll": true, "dxgi.dll": true, "d3d11.dll": true,
	"ntdll.dll": true, "ws2_32.dll": true, "mswsock.dll": true, "winhttp.dll": true,
	"wininet.dll": true, "winmm.dll": true, "winspool.drv": true, "wtsapi32.dll": true,
	"iphlpapi.dll": true, "dhcpcsvc.dll": true, "dnsapi.dll": true, "ncrypt.dll": true,
	"bcrypt.dll": true, "secur32.dll": true, "version.dll": true, "userenv.dll": true,
	"uxtheme.dll": true, "propsys.dll": true, "pdh.dll": true, "dbghelp.dll": true,
	"urlmon.dll": true, "imm32.dll": true, "hid.dll": true, "setupapi.dll": true,
	"msvcp140.dll": true, "vcruntime140.dll": true, "vcruntime140_1.dll": true,
	"msvcrt.dll": true, "ucrtbase.dll": true, "api-ms-win-crt-runtime-l1-1-0.dll": true,
	"mmdevapi.dll": true, "oleacc.dll": true, "fontsub.dll": true, "winusb.dll": true,
	"dcomp.dll": true, "d2d1.dll": true, "opengl32.dll": true, "avrt.dll": true,
	"mf.dll": true, "mfplat.dll": true, "mfreadwrite.dll": true, "mfuuid.dll": true,
	"strmiids.dll": true, "wintrust.dll": true, "imagehlp.dll": true, "psapi.dll": true,
	"powrprof.dll": true, "rpcrt4.dll": true, "sspicli.dll": true, "netapi32.dll": true,
	"wldap32.dll": true, "normaliz.dll": true, "wkscli.dll": true,
	"netutils.dll": true, "samcli.dll": true, "davclnt.dll": true, "dwmredir.dll": true,
	"dxcore.dll": true, "d3dcompiler_47.dll": true, "wmcodecdspuuid.dll": true,
	"msdmo.dll": true, "dmoguids.dll": true, "evr.dll": true, "sechost.dll": true,
	"winsta.dll": true, "mpr.dll": true, "dsound.dll": true, "winbrand.dll": true,
}

// externalImports returns the set of import DLLs that are neither system DLLs
// nor shipped alongside flue.dll. An empty result is the self-containment proof.
func externalImports(rt Runtime) []string {
	siblings := map[string]bool{}
	if entries, err := os.ReadDir(rt.RuntimeDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				siblings[strings.ToLower(e.Name())] = true
			}
		}
	}
	scan := []string{filepath.Join(rt.RuntimeDir, "flue.dll"), rt.Loader}
	set := map[string]bool{}
	for _, bin := range scan {
		if bin == "" || !isFile(bin) {
			continue
		}
		dlls, err := ImportedDLLs(bin)
		if err != nil {
			continue
		}
		for _, d := range dlls {
			lower := strings.ToLower(strings.TrimSpace(d))
			if lower == "" || systemDLLs[lower] || siblings[lower] {
				continue
			}
			// API set shims resolve inside the OS.
			if strings.HasPrefix(lower, "api-ms-win-") || strings.HasPrefix(lower, "ext-ms-win-") {
				continue
			}
			set[d] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// resolveLinuxLayout detects official Linux WeChat's RadiumWMPF directory
// layout: <root>/host/libwmpf_host_export.so + <root>/runtime/WeChatAppEx.
func resolveLinuxLayout(dir string) (Runtime, bool) {
	root := dir
	hostSo := filepath.Join(root, "host", "libwmpf_host_export.so")
	runtimeDir := filepath.Join(root, "runtime")
	loader := filepath.Join(runtimeDir, "WeChatAppEx")

	// Also allow passing the runtime/ subdirectory directly.
	if !isFile(hostSo) && isFile(filepath.Join(dir, "WeChatAppEx")) {
		parent := filepath.Dir(dir)
		if isFile(filepath.Join(parent, "host", "libwmpf_host_export.so")) {
			root = parent
			hostSo = filepath.Join(root, "host", "libwmpf_host_export.so")
			runtimeDir = dir
			loader = filepath.Join(runtimeDir, "WeChatAppEx")
		}
	}

	if !isFile(hostSo) || !isFile(loader) {
		return Runtime{}, false
	}

	rt := Runtime{
		Root:          root,
		Loader:        loader,
		RuntimeDir:    runtimeDir,
		HostDir:       filepath.Join(root, "host"),
		HasHostExport: true,
		HasWrapper:    isFile(filepath.Join(runtimeDir, "libilink_wrapper.so")),
		Portable:      !insideTencentInstall(root),
		SelfContained: true,
	}
	rt.Files, rt.TotalBytes = inventory(rt.RuntimeDir, "")
	if st, err := os.Stat(hostSo); err == nil {
		rt.Files = append(rt.Files, FileInfo{Name: "host/libwmpf_host_export.so", Size: st.Size(), Kind: "host"})
		rt.TotalBytes += st.Size()
	}
	rt.Version = lastNumericComponent(root)
	rt.Product = productFromBinary(loader)
	return rt, true
}
