//go:build darwin

package wxhostmac

import (
	"debug/macho"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runtime describes the macOS WMPF files bundled with WeChat.
type Runtime struct {
	AppPath          string   `json:"app_path"`
	AppExPath        string   `json:"app_ex_path"`
	FrameworkPath    string   `json:"framework_path"`
	Libappextld      string   `json:"libappextld"`
	Libmmmojo        string   `json:"libmmmojo"`
	Version          string   `json:"version"`
	FrameworkVersion string   `json:"framework_version"`
	Portable         bool     `json:"portable"`
	SelfContained    bool     `json:"self_contained"`
	ExternalImports  []string `json:"external_imports"`
}

func candidateApps(executable string) []string {
	var candidates []string
	macOS := filepath.Dir(executable)
	contents := filepath.Dir(macOS)
	bundle := filepath.Dir(contents)
	if filepath.Base(macOS) == "MacOS" && filepath.Base(contents) == "Contents" &&
		filepath.Ext(bundle) == ".app" {
		candidates = append(candidates, bundle)
	}
	if p := os.Getenv("CAPX_WMPF_MAC_APP"); p != "" {
		candidates = append(candidates, p)
	}
	candidates = append(candidates, "/Applications/WeChat.app")
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, "Applications", "WeChat.app"))
	}
	if matches, err := filepath.Glob("/Volumes/*/WeChat.app"); err == nil {
		candidates = append(candidates, matches...)
	}
	return candidates
}

func appPath(path string) string {
	path = filepath.Clean(path)
	if filepath.Base(path) == "WeChatAppEx.app" {
		return filepath.Clean(filepath.Join(path, "..", "..", ".."))
	}
	if filepath.Ext(path) == ".app" {
		return path
	}
	return filepath.Join(path, "WeChat.app")
}

// Discover finds bundled WeChat runtimes in the documented precedence order.
func Discover() []Runtime {
	exe, _ := os.Executable()
	return discover(exe)
}

func discover(executable string) []Runtime {
	var out []Runtime
	seen := make(map[string]bool)
	for _, candidate := range candidateApps(executable) {
		rt, ok := Resolve(candidate)
		if !ok || seen[rt.AppPath] {
			continue
		}
		seen[rt.AppPath] = true
		out = append(out, rt)
	}
	return out
}

// Resolve builds a Runtime from an app containing the runtime, WeChatAppEx.app,
// or a directory containing WeChat.app.
func Resolve(path string) (Runtime, bool) {
	if path == "" {
		return Runtime{}, false
	}
	app := appPath(path)
	if absolute, err := filepath.Abs(app); err == nil {
		app = filepath.Clean(absolute)
	}
	appEx := filepath.Join(app, "Contents", "MacOS", "WeChatAppEx.app")
	mojo := filepath.Join(app, "Contents", "Frameworks", "libmmmojo.dylib")
	frameworkBundle := filepath.Join(appEx, "Contents", "Frameworks", "WeChatAppEx Framework.framework")
	framework := filepath.Join(frameworkBundle, "WeChatAppEx Framework")
	if info, err := os.Stat(framework); err != nil || !info.Mode().IsRegular() {
		return Runtime{}, false
	}
	version := readShortVersion(filepath.Join(app, "Contents", "Info.plist"))
	if filepath.Base(app) != "WeChat.app" {
		if info, err := os.Stat(mojo); err != nil || !info.Mode().IsRegular() {
			return Runtime{}, false
		}
		version = readPlistString(filepath.Join(app, "Contents", "Info.plist"), "CapxWMPFRuntimeVersion")
	}
	rt := Runtime{
		AppPath:          app,
		AppExPath:        appEx,
		FrameworkPath:    framework,
		Libappextld:      filepath.Join(appEx, "Contents", "Frameworks", "libappextld.dylib"),
		Libmmmojo:        mojo,
		Version:          version,
		FrameworkVersion: readShortVersion(filepath.Join(frameworkBundle, "Resources", "Info.plist")),
		Portable:         !strings.HasPrefix(app, "/System/"),
	}
	if rt.FrameworkVersion == "" {
		rt.FrameworkVersion = readShortVersion(filepath.Join(frameworkBundle, "Versions", "C", "Resources", "Info.plist"))
	}
	if mf, _, err := arm64File(framework); err == nil {
		if libs, err := mf.ImportedLibraries(); err == nil {
			rt.ExternalImports = externalImports(libs)
			rt.SelfContained = len(rt.ExternalImports) == 0
		}
	}
	return rt, true
}

// arm64File reads the arm64 headers, imports and symbols before closing the file.
func arm64File(path string) (*macho.File, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	fat, err := macho.NewFatFile(file)
	if err == nil {
		var arm64 *macho.File
		arches := make([]string, 0, len(fat.Arches))
		for _, arch := range fat.Arches {
			arches = append(arches, archName(arch.Cpu))
			if arch.Cpu == macho.CpuArm64 {
				arm64 = arch.File
			}
		}
		if arm64 == nil {
			return nil, nil, fmt.Errorf("no arm64 slice in %s", path)
		}
		return arm64, arches, nil
	}
	if err != macho.ErrNotFat {
		return nil, nil, err
	}
	mf, err := macho.NewFile(file)
	if err != nil {
		return nil, nil, err
	}
	if mf.Cpu != macho.CpuArm64 {
		return nil, nil, fmt.Errorf("no arm64 slice in %s", path)
	}
	return mf, []string{archName(mf.Cpu)}, nil
}

func archName(cpu macho.Cpu) string {
	switch cpu {
	case macho.CpuAmd64:
		return "x86_64"
	case macho.CpuArm64:
		return "arm64"
	default:
		return cpu.String()
	}
}

func externalImports(libs []string) []string {
	out := []string{}
	for _, lib := range libs {
		if strings.HasPrefix(lib, "/usr/lib/") || strings.HasPrefix(lib, "/System/") ||
			strings.HasPrefix(lib, "@rpath/") || strings.HasPrefix(lib, "@loader_path/") ||
			strings.HasPrefix(lib, "@executable_path/") {
			continue
		}
		out = append(out, lib)
	}
	return out
}

func readShortVersion(path string) string {
	return readPlistString(path, "CFBundleShortVersionString")
}

func readPlistString(path, key string) string {
	cmd := exec.Command("/usr/bin/plutil", "-extract", key, "raw", path)
	if output, err := cmd.Output(); err == nil {
		return strings.TrimSpace(string(output))
	}
	return ""
}
