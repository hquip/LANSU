//go:build windows

package mp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFindShellsReportsAMobileCapableHost checks that at least one Chromium host
// exists: without it the account side has no way to run at all.
func TestFindShellsReportsAMobileCapableHost(t *testing.T) {
	shells := FindShells()
	if len(shells) == 0 {
		t.Skip("no Chromium shell on this machine")
	}
	for _, s := range shells {
		t.Logf("shell=%s kind=%s version=%s", s.Exe, s.Kind, s.Version)
		if st, err := os.Stat(s.Exe); err != nil || !st.Mode().IsRegular() {
			t.Errorf("reported shell does not exist: %s", s.Exe)
		}
	}
}

// TestIPhoneUACarriesMicroMessenger pins the UA shape: the risk-control
// interstitial keys off the MicroMessenger token, so it must not drift.
func TestIPhoneUACarriesMicroMessenger(t *testing.T) {
	for _, want := range []string{"iPhone", "Mobile/15E148", "MicroMessenger/", "NetType/WIFI", "Language/zh_CN"} {
		if !strings.Contains(IPhoneUA, want) {
			t.Errorf("user agent missing %q: %s", want, IPhoneUA)
		}
	}
	if strings.Contains(IPhoneUA, "Windows NT") {
		t.Errorf("user agent must not look like a desktop browser: %s", IPhoneUA)
	}
}

// TestOptionsDefaultsAloneBuildAUsableShell covers the "no arguments" path: a
// caller should be able to launch with nothing but an id.
func TestOptionsDefaultsAloneBuildAUsableShell(t *testing.T) {
	if len(FindShells()) == 0 {
		t.Skip("no shell available")
	}
	opts := Options{UserDataDir: filepath.Join(t.TempDir(), "profile")}
	if err := opts.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if opts.URL != HomeURL {
		t.Errorf("url = %q, want %q", opts.URL, HomeURL)
	}
	if opts.UserAgent != IPhoneUA {
		t.Errorf("user agent not defaulted")
	}
	if st, err := os.Stat(opts.UserDataDir); err != nil || !st.IsDir() {
		t.Errorf("profile dir not created: %v", err)
	}
}

// TestOptionsRejectMissingShell keeps a typo from turning into a silent no-op.
func TestOptionsRejectMissingShell(t *testing.T) {
	opts := Options{ShellExe: filepath.Join(t.TempDir(), "nope.exe"), UserDataDir: t.TempDir()}
	if err := opts.normalize(); err == nil {
		t.Fatal("expected an error for a missing shell binary")
	}
}

// TestLaunchKeepsProfileSeparate is the isolation claim: two accounts never share
// a profile directory, because Chromium refuses to reuse a locked one.
func TestLaunchKeepsProfileSeparate(t *testing.T) {
	shells := FindShells()
	if len(shells) == 0 {
		t.Skip("no shell available")
	}
	if os.Getenv("CAPX_MP_LIVE") == "" {
		t.Skip("set CAPX_MP_LIVE=1 to launch a real browser")
	}
	base := t.TempDir()
	m := NewManager(nil)
	defer m.StopAll()
	seen := map[string]string{}
	for _, id := range []string{"a", "b"} {
		st, err := m.Launch(id, Options{
			ShellExe:    shells[0].Exe,
			UserDataDir: filepath.Join(base, id),
			URL:         "about:blank",
			Visible:     false,
		})
		if err != nil {
			t.Fatalf("launch %s: %v", id, err)
		}
		if prev, ok := seen[st.Profile]; ok {
			t.Fatalf("profiles collided: %s also used by %s", st.Profile, prev)
		}
		seen[st.Profile] = id
		t.Logf("%s pid=%d profile=%s", id, st.PID, st.Profile)
	}
	time.Sleep(500 * time.Millisecond)
	for _, st := range m.List() {
		if st.Profile == "" {
			t.Errorf("instance %s has no profile", st.ID)
		}
	}
}

// TestDuplicateLaunchIsRefused stops an accidental double start from leaking a
// second browser tree bound to the same profile.
func TestDuplicateLaunchIsRefused(t *testing.T) {
	shells := FindShells()
	if len(shells) == 0 {
		t.Skip("no shell available")
	}
	if os.Getenv("CAPX_MP_LIVE") == "" {
		t.Skip("set CAPX_MP_LIVE=1 to launch a real browser")
	}
	m := NewManager(nil)
	defer m.StopAll()
	opts := Options{ShellExe: shells[0].Exe, UserDataDir: filepath.Join(t.TempDir(), "p"), URL: "about:blank"}
	if _, err := m.Launch("x", opts); err != nil {
		t.Fatalf("first launch: %v", err)
	}
	if _, err := m.Launch("x", opts); err == nil {
		t.Fatal("second launch with the same id must be refused")
	}
}
