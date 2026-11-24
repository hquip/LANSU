package wxhost

// Binary string extraction used to pin behaviour to a runtime build: the
// product tag, the applet launch gate text, and the CDP command names all live
// in flue.dll as plain ASCII. Reading them lets the host refuse a build it has
// not been calibrated against instead of failing opaquely at launch time.

import (
	"bytes"
	"io"
	"os"
	"strings"
)

// productFromBinary scans a PE image for the release tag WeChat embeds
// ("wmpf_release/xwechat_2026T7_2.5.7"). The tag lives deep in the read-only
// data — past 190 MB in a 226 MB flue.dll — so the whole file is walked in
// chunks rather than only its head.
func productFromBinary(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	const chunk = 8 << 20
	needle := []byte("wmpf_release/")
	buf := make([]byte, chunk+len(needle))
	carry := 0
	for {
		n, rerr := io.ReadFull(f, buf[carry:])
		if n <= 0 {
			break
		}
		total := carry + n
		if idx := bytes.Index(buf[:total], needle); idx >= 0 {
			rest := buf[idx+len(needle):total]
			if end := bytes.IndexByte(rest, 0); end >= 0 {
				rest = rest[:end]
			}
			if len(rest) > 0 && len(rest) <= 64 {
				return string(rest)
			}
		}
		// Keep a needle-length tail so a tag split across the boundary is found.
		carry = len(needle) - 1
		if total < carry {
			carry = total
		}
		copy(buf[:carry], buf[total-carry:total])
		if rerr != nil {
			break
		}
	}
	return ""
}

// BinaryStrings returns every ASCII run of at least minLen bytes that matches
// one of the needles. It is a targeted scan, not a full strings dump: callers
// ask for the markers they calibrate against.
func BinaryStrings(path string, minLen int, needles []string) (map[string][]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, needle := range needles {
		nb := []byte(needle)
		pos := 0
		seen := map[string]bool{}
		for {
			idx := bytes.Index(data[pos:], nb)
			if idx < 0 {
				break
			}
			start := pos + idx
			// Expand to the enclosing printable run.
			s := start
			for s > 0 && isPrintable(data[s-1]) {
				s--
			}
			e := start + len(nb)
			for e < len(data) && isPrintable(data[e]) {
				e++
			}
			if e-s >= minLen {
				str := string(data[s:e])
				if !seen[str] {
					seen[str] = true
					out[needle] = append(out[needle], str)
				}
			}
			pos = start + len(nb)
		}
	}
	return out, nil
}

func isPrintable(b byte) bool { return b >= 0x20 && b < 0x7f }

// Markers are the flue.dll strings this host calibrates against. Each one
// corresponds to a behaviour that changes between WMPF releases.
var Markers = []string{
	"force encrypt",       // applet launch gate
	"CdpCommandLaunchApplet",
	"CdpCommandCloseApplet",
	"CdpCommandGetAppletPageInfo",
	"XWeb.LaunchApplet",
	"XWebDevtoolsHandler",
	"devtoolsFrontendUrl",
	"applet.mojom.HostInterface",
	"applet.mojom.AppletRuntimeHost",
	"wmpf_root_dir",
	"standalone mode",
}

// MarkerReport records which calibration markers a build still contains. A
// missing marker means the corresponding host path is not safe to use.
type MarkerReport struct {
	RuntimeDir string              `json:"runtime_dir"`
	Product    string              `json:"product"`
	Found      map[string][]string `json:"found"`
	Missing    []string            `json:"missing"`
	Compatible bool                `json:"compatible"`
}

// InspectMarkers scans flue.dll in the given runtime directory and reports
// which calibration markers survived this build.
func InspectMarkers(runtimeDir string) (MarkerReport, error) {
	rep := MarkerReport{RuntimeDir: runtimeDir, Found: map[string][]string{}}
	flue := runtimeDir + `\flue.dll`
	rep.Product = productFromBinary(flue)
	found, err := BinaryStrings(flue, 8, Markers)
	if err != nil {
		return rep, err
	}
	rep.Found = found
	for _, m := range Markers {
		if len(found[m]) == 0 {
			rep.Missing = append(rep.Missing, m)
		}
	}
	rep.Compatible = len(rep.Missing) == 0
	return rep, nil
}

// LaunchGatePresent reports whether the applet launch encryption gate string is
// still in the image. The standalone path must disable this gate, so its
// absence means the check was removed (fine) and its presence means a patch is
// required (expected on current builds).
func LaunchGatePresent(runtimeDir string) bool {
	found, err := BinaryStrings(runtimeDir+`\flue.dll`, 8, []string{"force encrypt"})
	if err != nil {
		return false
	}
	for _, s := range found["force encrypt"] {
		if strings.Contains(s, "rejecting non encrypted LaunchApplet") {
			return true
		}
	}
	return len(found["force encrypt"]) > 0
}

