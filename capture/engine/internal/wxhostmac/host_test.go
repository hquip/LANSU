//go:build darwin

package wxhostmac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestTransferLaunchConfig(t *testing.T) {
	mintErr := errors.New("mint failed")
	config := []byte{1, 0, 2}
	for _, tc := range []struct {
		name    string
		request []byte
		mintErr error
		want    []byte
		calls   int
		wantErr bool
	}{
		{"login succeeded", []byte{launchConfigRequest}, nil, config, 1, false},
		{"worker closed without success", nil, nil, nil, 0, false},
		{"invalid request", []byte{0}, nil, nil, 0, true},
		{"mint failed", []byte{launchConfigRequest}, mintErr, nil, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			var calls int
			err := transferLaunchConfig(context.Background(), bytes.NewReader(tc.request), &out, func(context.Context) ([]byte, error) {
				calls++
				return config, tc.mintErr
			})
			if calls != tc.calls || !bytes.Equal(out.Bytes(), tc.want) || (err != nil) != tc.wantErr {
				t.Fatalf("mint calls=%d bytes written=%d err=%v", calls, out.Len(), err)
			}
		})
	}
}

func TestReadLoginBuffer(t *testing.T) {
	const invalidTicket = "invalid synthetic ticket"
	buffer, err := readLoginBufferFrom(strings.NewReader(invalidTicket))
	if err != nil || string(buffer) != invalidTicket {
		t.Fatalf("expected unchanged login input, got %d bytes and error %v", len(buffer), err)
	}
	for _, input := range []string{"", "embedded\x00nul", strings.Repeat("a", maxLoginBufferSize+1)} {
		if _, err := readLoginBufferFrom(strings.NewReader(input)); err == nil {
			t.Errorf("accepted invalid login buffer of length %d", len(input))
		}
	}
	readErr := errors.New("read failed")
	if _, err := readLoginBufferFrom(iotest.ErrReader(readErr)); !errors.Is(err, readErr) {
		t.Fatalf("expected reader error, got %v", err)
	}
}

func TestHostLaunchConfig(t *testing.T) {
	t.Setenv("CAPX_WMPF_MAC_APP_SHIM_FLAGS_15", "")
	home := t.TempDir()
	base := hostDocuments(home)
	if got := hostDocuments(filepath.Dir(base)); got != base {
		t.Fatalf("sandbox home resolved to %q; want %q", got, base)
	}
	raw, err := hostLaunchConfig(base, "")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	if config["product-id"] != float64(3000) || config["lang"] != "en" {
		t.Fatalf("unexpected launch options: %s", raw)
	}
	if config["appshim-flags"] != float64(0) {
		t.Fatal("default AppShim flags must be 0")
	}
	if config["enable-applet-v3"] != true {
		t.Fatalf("unexpected launch options: %s", raw)
	}
	for key, path := range map[string]string{
		"wmpf_root_dir":     filepath.Join(base, "app_data", "radium"),
		"wechat-files-path": filepath.Join(base, "xwechat_files"),
	} {
		if config[key] != path {
			t.Fatalf("%s = %v; want %q", key, config[key], path)
		}
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			t.Fatalf("expected a directory at %s: %v", path, err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := hostLaunchConfig(filepath.Join(home, "file"), ""); err == nil {
		t.Fatal("expected invalid base to fail")
	}
	for _, invalid := range []string{"[]", "null", "{"} {
		if _, err := hostLaunchConfig(base, invalid); err == nil {
			t.Errorf("expected invalid config %q to fail", invalid)
		}
	}
	raw, err = hostLaunchConfig(base, `{"lang":"fr"}`)
	if err != nil {
		t.Fatal(err)
	}
	var overrides map[string]any
	if err := json.Unmarshal([]byte(raw), &overrides); err != nil {
		t.Fatal(err)
	}
	if overrides["lang"] != "fr" || overrides["product-id"] != float64(3000) {
		t.Fatalf("unexpected launch options with override: %s", raw)
	}
}

func TestHostLaunchConfigLegacyAppShimFlags(t *testing.T) {
	t.Setenv("CAPX_WMPF_MAC_APP_SHIM_FLAGS_15", "1")
	raw, err := hostLaunchConfig(t.TempDir(), `{"appshim-flags":0,"product-id":1002}`)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	if string(config["appshim-flags"]) != "15" || string(config["product-id"]) != "1002" {
		t.Fatal("AppShim flag opt-in must set the flags to 15 and preserve other options")
	}
}

func TestVerifyHostBundle(t *testing.T) {
	base := filepath.Join(t.TempDir(), "Capx.app", "Contents", "MacOS")
	exe := filepath.Join(base, "capx-wxshim")
	verifyError := errors.New("signature invalid")
	verify := func(path string) error {
		const name = "WeChatAppEx Framework"
		want := filepath.Join(base, "WeChatAppEx.app", "Contents", "Frameworks", name+".framework", name)
		if path != want {
			t.Fatalf("verified %q; want %q", path, want)
		}
		return nil
	}
	if err := verifyHostBundleWith(exe, verify); err != nil {
		t.Fatal(err)
	}
	if err := verifyHostBundleWith("", verify); err == nil {
		t.Fatal("accepted an empty executable path")
	}
	if err := verifyHostBundleWith(exe, func(string) error { return verifyError }); !errors.Is(err, verifyError) {
		t.Fatalf("got %v; want signature error", err)
	}
}

func TestHostWorkerRequiresVerifiedResourcesFramework(t *testing.T) {
	appEx := filepath.Join(t.TempDir(), "WeChatAppEx.app")
	const name = "WeChatAppEx Framework"
	stub := filepath.Join(appEx, "Contents", "Frameworks", name+".framework", name)
	full := filepath.Join(appEx, "Contents", "Resources", name+".framework", name)
	rt := Runtime{AppExPath: appEx, FrameworkPath: stub}
	for _, path := range []string{stub, full} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(stub, []byte("not a framework"), 0644); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T) {
		t.Helper()
		err := RunHostWorker(rt, "", "")
		if err == nil || !strings.HasPrefix(err.Error(), "verify host artifact "+full+": ") {
			t.Fatalf("expected publisher verification to reject %s, got %v", full, err)
		}
	}
	t.Run("missing", check)
	t.Run("unsigned", func(t *testing.T) {
		if err := os.WriteFile(full, []byte("not a signed framework"), 0644); err != nil {
			t.Fatal(err)
		}
		check(t)
	})
}

func TestHostAppletConfig(t *testing.T) {
	const appID = "wx0123456789abcdef"
	if err := validateHostAppID(appID); err != nil {
		t.Fatal(err)
	}
	if err := validateHostAppID(""); err == nil {
		t.Fatal("empty app ID should be rejected when launching")
	}
	if err := validateHostAppID("bad-id"); err == nil {
		t.Fatal("invalid app ID was accepted")
	}
}

func TestReadAppletConfig(t *testing.T) {
	raw, err := readAppletConfigFrom(strings.NewReader("field-27"))
	if err != nil || string(raw) != "field-27" {
		t.Fatalf("read valid config: %q %v", raw, err)
	}
	if _, err := readAppletConfigFrom(strings.NewReader("")); err == nil {
		t.Fatal("empty config was accepted")
	}
	_, err = readAppletConfigFrom(errorReader{})
	if err == nil || !errors.Is(err, errConfigReader) {
		t.Fatalf("reader error = %v", err)
	}
}

var errConfigReader = errors.New("config reader failed")

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errConfigReader }
