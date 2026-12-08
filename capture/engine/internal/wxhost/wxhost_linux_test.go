//go:build linux

package wxhost

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiscoverLinuxLayoutSynthetic(t *testing.T) {
	root := filepath.Join(t.TempDir(), "RadiumWMPF")
	hostDir := filepath.Join(root, "host")
	runtimeDir := filepath.Join(root, "runtime")
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, "libwmpf_host_export.so"), []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "WeChatAppEx"), []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "libilink_wrapper.so"), []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CAPX_WMPF_ROOT", root)
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")

	rts := Discover()
	if len(rts) != 1 {
		t.Fatalf("expected 1 Linux runtime, got %d", len(rts))
	}
	rt := rts[0]
	if !rt.HasHostExport {
		t.Errorf("expected HasHostExport=true")
	}
	if !rt.HasWrapper {
		t.Errorf("expected HasWrapper=true")
	}
	if !rt.Portable {
		t.Errorf("expected Portable=true for temp dir outside /opt/wechat")
	}
	if !rt.SelfContained {
		t.Errorf("expected SelfContained=true")
	}
	if rt.HostDir != hostDir {
		t.Errorf("HostDir=%q want %q", rt.HostDir, hostDir)
	}
	if rt.RuntimeDir != runtimeDir {
		t.Errorf("RuntimeDir=%q want %q", rt.RuntimeDir, runtimeDir)
	}

	sums := Summaries()
	if len(sums) != 1 || !sums[0].HasHostExport {
		t.Fatalf("unexpected summaries: %+v", sums)
	}

	env := Inspect(nil)
	if env.Count != 1 || !env.HasHostExport {
		t.Fatalf("unexpected Inspect result: %+v", env)
	}
}

func TestFindLinuxHostBinaryDoesNotTrustCWD(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "native", "wmpf-linux-host", "wmpf-linux-host")
	if err := os.MkdirAll(filepath.Dir(fakeBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPX_WMPF_LINUX_HOST", "")
	t.Setenv("PATH", "")

	if got := FindLinuxHostBinary(); got == fakeBin {
		t.Fatalf("FindLinuxHostBinary() should not resolve from cwd, got %q", got)
	}

	t.Setenv("CAPX_WMPF_LINUX_HOST", fakeBin)
	if got := FindLinuxHostBinary(); got != fakeBin {
		t.Fatalf("FindLinuxHostBinary() with CAPX_WMPF_LINUX_HOST=%q, got %q", fakeBin, got)
	}
}

func TestLaunchPipesLoginBufRawAndRespectsDisableCDP(t *testing.T) {
	tmp := t.TempDir()
	script := filepath.Join(tmp, "fake-host.sh")
	body := `#!/usr/bin/env bash
set -euo pipefail
exec > "$0.report"
echo "ARGS:$*"
STDIN_DATA="$(cat)"
echo "STDIN:$STDIN_DATA"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	rtDir := filepath.Join(tmp, "RadiumWMPF")
	if err := os.MkdirAll(rtDir, 0o755); err != nil {
		t.Fatal(err)
	}

	secret := "SUPER_SECRET_LOGIN_BUF_123"
	sess, err := Launch(Options{
		HostBinary:  script,
		RuntimeDir:  rtDir,
		RootDir:     filepath.Join(tmp, "profile"),
		AppID:       "wx1234567890",
		LoginBufRaw: secret,
		DisableCDP:  true,
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}
	defer sess.Stop()

	select {
	case <-sess.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("fake host did not exit")
	}
	if st := sess.Status(); st.ExitError != "" {
		t.Fatalf("fake host exited with error: %s", st.ExitError)
	}
	report, err := os.ReadFile(script + ".report")
	if err != nil {
		t.Fatal(err)
	}
	joined := string(report)
	if strings.Contains(joined, "--login-buf-raw") {
		t.Fatalf("LoginBufRaw leaked into argv: %s", joined)
	}
	if !strings.Contains(joined, "--login-buf -") {
		t.Fatalf("expected --login-buf - in argv: %s", joined)
	}
	if !strings.Contains(joined, "--cdp 0") {
		t.Fatalf("expected --cdp 0 when DisableCDP is true: %s", joined)
	}
	if !strings.Contains(joined, "STDIN:"+secret) {
		t.Fatalf("expected LoginBufRaw on stdin, got: %s", joined)
	}
}

func TestProbeHostRespectsZeroCDP(t *testing.T) {
	tmp := t.TempDir()
	script := filepath.Join(tmp, "fake-probe.sh")
	body := `#!/usr/bin/env bash
set -euo pipefail
CDP=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--cdp" ]]; then
    CDP="$2"
    shift 2
  else
    shift
  fi
done
echo "{\"event\":\"probe\",\"ready\":true,\"status\":1,\"uin\":0,\"cdp\":${CDP}}"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := ProbeHost(context.Background(), tmp, script, 0)
	if err != nil {
		t.Fatalf("ProbeHost failed: %v\nraw:\n%s", err, res.RawOutput)
	}
	if !res.Ready || res.CDPPort != 0 {
		t.Fatalf("expected ready=true cdp=0, got %+v", res)
	}
}

func TestProbeRealLinuxRuntime(t *testing.T) {
	rt, err := Probe()
	if err != nil {
		t.Skipf("no real Linux RadiumWMPF on this machine: %v", err)
	}
	hostBin := FindLinuxHostBinary()
	if hostBin == "" {
		if candidate, err := filepath.Abs(filepath.Join("..", "..", "native", "wmpf-linux-host", "wmpf-linux-host")); err == nil && isFile(candidate) {
			hostBin = candidate
		}
	}
	if hostBin == "" {
		t.Skip("wmpf-linux-host not built on this machine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := ProbeHost(ctx, rt.Root, hostBin, 9421)
	if err != nil {
		t.Fatalf("ProbeHost failed: %v\nraw:\n%s", err, res.RawOutput)
	}
	if !res.Ready {
		t.Fatalf("expected ready=true, got %+v", res)
	}
	t.Logf("Linux WMPF probe passed: runtime=%s status=%d uin=%d cdp=%d",
		res.RuntimeDir, res.UserStatus, res.UIN, res.CDPPort)
}

func TestLinuxBundledCandidateRootsPriority(t *testing.T) {
	exe := filepath.Join("/opt", "capx-bundle", "capx-wxhost-linux")
	roots := linuxBundledCandidateRoots(exe)
	if len(roots) < 2 {
		t.Fatalf("expected bundled roots, got %v", roots)
	}
	wantFirst := filepath.Join("/opt", "capx-bundle", "RadiumWMPF")
	if roots[0] != wantFirst {
		t.Fatalf("first bundled root = %q, want %q", roots[0], wantFirst)
	}
}

func TestFindLinuxHostBinaryForExePrefersBundledSibling(t *testing.T) {
	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "capx-wxhost-linux")
	siblingHost := filepath.Join(tmp, "wmpf-linux-host")
	if err := os.WriteFile(siblingHost, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := findLinuxHostBinaryForExe(fakeExe)
	if got != siblingHost {
		t.Fatalf("findLinuxHostBinaryForExe = %q, want %q", got, siblingHost)
	}
}

func TestFindLinuxHostBinaryForExeDoesNotTraverseParentDir(t *testing.T) {
	parent := t.TempDir()
	sub := filepath.Join(parent, "private")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// Place a rogue binary in parent/lib/capx and verify it is ignored.
	rogueDir := filepath.Join(parent, "lib", "capx")
	if err := os.MkdirAll(rogueDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rogueDir, "wmpf-linux-host"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := findLinuxHostBinaryForExe(filepath.Join(sub, "capx-wxhost-linux")); got != "" {
		t.Fatalf("expected parent traversal to be ignored, got %q", got)
	}
}

func TestSortRuntimesPrefersBundledOverLargerSystemRuntime(t *testing.T) {
	rts := []Runtime{
		{Root: "/opt/wechat/RadiumWMPF", TotalBytes: 500_000_000, Bundled: false},
		{Root: "/opt/capx/RadiumWMPF", TotalBytes: 340_000_000, Bundled: true},
	}
	sortRuntimes(rts)
	if rts[0].Root != "/opt/capx/RadiumWMPF" || !rts[0].Bundled {
		t.Fatalf("expected bundled runtime first, got %+v", rts)
	}
}
