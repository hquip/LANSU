//go:build darwin

package wxhostmac

import (
	"debug/macho"
	"fmt"
	"os/exec"
	"strings"
)

type HostSurface struct {
	FrameworkPath         string             `json:"framework_path"`
	HasGetBrowsingService bool               `json:"has_get_browsing_service"`
	Libappextld           LibappextldSurface `json:"libappextld"`
	MMMojoExports         []string           `json:"mmmojo_exports"`
	MMMojoCount           int                `json:"mmmojo_count"`
	Arches                []string           `json:"arches"`
	CodeSignature         CodeSignature      `json:"code_signature"`
}

type LibappextldSurface struct {
	HasAppExtMain        bool `json:"has_app_ext_main"`
	HasGetLaunchProvider bool `json:"has_get_launch_provider"`
	HasSetBrowserSink    bool `json:"has_set_browser_sink"`
}

type CodeSignature struct {
	Present         bool   `json:"present"`
	HardenedRuntime bool   `json:"hardened_runtime"`
	TeamID          string `json:"team_id"`
}

const TencentTeamID = "5A4RE8SF68"

// VerifyPublisher checks the framework's signature and authenticates Tencent's team ID.
func VerifyPublisher(path string) error {
	requirement := `anchor apple generic and certificate leaf[subject.OU] = "` + TencentTeamID + `"`
	output, err := exec.Command("/usr/bin/codesign", "--verify", "--strict", "-R="+requirement, "--", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("Tencent framework signature verification failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if sig := inspectCodeSignature(path); !sig.Present || sig.TeamID != TencentTeamID {
		return fmt.Errorf("unexpected framework signing team %q (want %s)", sig.TeamID, TencentTeamID)
	}
	return nil
}

// Inspect reports the exported WMPF entry points and signature metadata.
func Inspect(rt Runtime) (HostSurface, error) {
	surface := HostSurface{FrameworkPath: rt.FrameworkPath}
	framework, arches, err := arm64File(rt.FrameworkPath)
	if err != nil {
		return surface, fmt.Errorf("inspect %s: %w", rt.FrameworkPath, err)
	}
	surface.Arches = arches
	surface.HasGetBrowsingService = hasExport(framework, "GetBrowsingService")
	lib, _, err := arm64File(rt.Libappextld)
	if err != nil {
		return surface, fmt.Errorf("inspect %s: %w", rt.Libappextld, err)
	}
	surface.Libappextld = LibappextldSurface{
		HasAppExtMain:        hasExport(lib, "AppExtMain"),
		HasGetLaunchProvider: hasExport(lib, "EarlyLoadIpcGetLaunchProviderV1"),
		HasSetBrowserSink:    hasExport(lib, "EarlyLoadIpcSetBrowserSinkV1"),
	}
	mojo, _, err := arm64File(rt.Libmmmojo)
	if err != nil {
		return surface, fmt.Errorf("inspect %s: %w", rt.Libmmmojo, err)
	}
	surface.MMMojoExports = []string{}
	for _, symbol := range exportedSymbols(mojo) {
		if strings.Contains(symbol, "MMMojo") {
			surface.MMMojoExports = append(surface.MMMojoExports, symbol)
		}
	}
	surface.MMMojoCount = len(surface.MMMojoExports)
	surface.CodeSignature = inspectCodeSignature(rt.FrameworkPath)
	return surface, nil
}

func hasExport(mf *macho.File, want string) bool {
	for _, name := range exportedSymbols(mf) {
		if name == want {
			return true
		}
	}
	return false
}

func exportedSymbols(mf *macho.File) []string {
	if mf.Symtab == nil {
		return nil
	}
	var out []string
	for _, symbol := range mf.Symtab.Syms {
		if symbol.Type&0xe0 == 0 && symbol.Type&0x01 != 0 && symbol.Sect != 0 {
			out = append(out, strings.TrimPrefix(symbol.Name, "_"))
		}
	}
	return out
}

func inspectCodeSignature(path string) CodeSignature {
	output, err := exec.Command("/usr/bin/codesign", "-dvvv", path).CombinedOutput()
	if err != nil {
		return CodeSignature{}
	}
	text := string(output)
	result := CodeSignature{Present: strings.Contains(text, "CodeDirectory")}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "CodeDirectory ") {
			_, flags, _ := strings.Cut(line, " flags=")
			_, names, _ := strings.Cut(flags, "(")
			names, _, _ = strings.Cut(names, ")")
			for _, name := range strings.Split(names, ",") {
				if name == "runtime" {
					result.HardenedRuntime = true
				}
			}
		}
		if strings.HasPrefix(line, "TeamIdentifier=") {
			result.TeamID = strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
		}
	}
	return result
}
