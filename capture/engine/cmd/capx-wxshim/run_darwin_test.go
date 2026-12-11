//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"lansu/captureengine/internal/wxauth"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestOmitHWNDNotify(t *testing.T) {
	field := func(b []byte, n protowire.Number, value string) []byte {
		return protowire.AppendString(protowire.AppendTag(b, n, protowire.BytesType), value)
	}
	base := field(nil, 1, "target")
	config := field(field(base, 8, `{"require_hwnd_notify":true,"keep":1}`), 27, "fixture")
	want := field(field(base, 8, `{"keep":1}`), 27, "fixture")
	for _, tc := range [][2][]byte{
		{config, want},
		{field(base, 8, `{"require_hwnd_notify":true}`), field(base, 8, "{}")},
	} {
		if got, err := omitHWNDNotify(tc[0]); err != nil || !bytes.Equal(got, tc[1]) {
			t.Fatalf("expected only the HWND option to be removed: got %x, err=%v", got, err)
		}
	}
	for _, invalid := range [][]byte{nil, {0x42, 0xff}, {0x40, 0}, field(config, 8, "{}"), field(base, 8, "null")} {
		if _, err := omitHWNDNotify(invalid); err == nil {
			t.Error("accepted malformed or missing field 8")
		}
	}
}

func TestHostProductConfig(t *testing.T) {
	const config = `{"lang":"fr","product-id":3000}`
	if got, err := hostProductConfig(config, 0); err != nil || got != config {
		t.Fatalf("default changed existing config: %q, %v", got, err)
	}
	if got, err := hostProductConfig(config, 1002); err != nil || got != `{"lang":"fr","product-id":1002}` {
		t.Fatalf("opt-in did not override just the product: %q, %v", got, err)
	}
	if got, err := hostProductConfig("", 1002); err != nil || got != `{"product-id":1002}` {
		t.Fatalf("opt-in failed with empty config: %q, %v", got, err)
	}
	for _, invalid := range []string{"null", "[]", "{"} {
		if _, err := hostProductConfig(invalid, 3000); err == nil {
			t.Errorf("accepted invalid host config %q", invalid)
		}
	}
	if _, err := hostProductConfig("", -1); err == nil {
		t.Error("accepted negative host product ID")
	}
}

func TestSavedLoginOnlyWithoutCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CAPX_WMPF_MAC_SAVED_LOGIN_ONLY", "1")
	if _, _, err := prepareAppletLogin(context.Background(), "wx0123456789abcdef", ""); err == nil || !strings.Contains(err.Error(), "QR login was not started") {
		t.Fatalf("expected a saved-login error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "Library", "Application Support", "capx", "wxauth-qr.png")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no QR PNG, got %v", err)
	}
}

func TestDarwinLoginBufferReauthorization(t *testing.T) {
	rejected := &wxauth.ProtocolError{Code: -109}
	transient := errors.New("untrusted backend detail")
	for _, tc := range []struct {
		name      string
		firstErr  error
		savedOnly bool
		wantQR    bool
		wantErr   error
		wantText  string
	}{
		{name: "valid"},
		{name: "expired", firstErr: rejected, wantQR: true},
		{name: "expired saved-only", firstErr: rejected, savedOnly: true, wantErr: rejected, wantText: "saved PCSDK login rejected; QR login was not started"},
		{name: "transient", firstErr: context.DeadlineExceeded, wantErr: context.DeadlineExceeded, wantText: "could not obtain a login buffer from the saved PCSDK session"},
		{name: "transient saved-only", firstErr: transient, savedOnly: true, wantErr: transient, wantText: "could not obtain a login buffer from the saved PCSDK session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			authorized := false
			buffer, err := appletLoginBuffer(true, tc.savedOnly, func() (string, error) {
				calls++
				if calls == 1 && tc.firstErr != nil {
					return "", tc.firstErr
				}
				return "fixture", nil
			}, func() error {
				authorized = true
				return nil
			})
			wantCalls := 1
			if tc.wantQR {
				wantCalls++
			}
			if authorized != tc.wantQR || calls != wantCalls || !errors.Is(err, tc.wantErr) || (buffer == "fixture") != (tc.wantErr == nil) {
				t.Fatalf("QR=%t, ensure calls=%d, error=%v", authorized, calls, err)
			}
			if err != nil && err.Error() != tc.wantText {
				t.Fatalf("unexpected public error: %q", err.Error())
			}
		})
	}
}

func TestQRANSIPixelColors(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 64, 2))
	img.SetGray(0, 0, color.Gray{Y: 255})
	img.SetGray(0, 1, color.Gray{Y: 255})
	img.SetGray(2, 1, color.Gray{Y: 255})
	img.SetGray(3, 0, color.Gray{Y: 255})
	var raw, output bytes.Buffer
	if err := png.Encode(&raw, img); err != nil {
		t.Fatal(err)
	}
	printQRANSI(&output, raw.Bytes())
	if !strings.Contains(output.String(), "\x1b[47m\x1b[30m \x1b[40m \x1b[47m\x1b[30m▀\x1b[47m\x1b[30m▄") {
		t.Fatal("incorrect colors for white, black, upper-black, or lower-black pixels")
	}
}

func TestQRRenderAndPNG(t *testing.T) {
	var source bytes.Buffer
	img := image.NewGray(image.Rect(0, 0, 8, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			if (x+y)%2 == 0 {
				img.SetGray(x, y, color.Gray{Y: 0})
			}
		}
	}
	if err := jpeg.Encode(&source, img, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "qr.png")
	if err := writeQRPNG(path, source.Bytes()); err != nil {
		t.Fatalf("write valid QR image: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Fatalf("PNG was not written: %v", err)
	}
	var ansi bytes.Buffer
	printQRANSI(&ansi, source.Bytes())
	if !strings.Contains(ansi.String(), "[") {
		t.Fatalf("ANSI renderer emitted no escape sequences: %q", ansi.String())
	}
	if err := writeQRPNG(filepath.Join(t.TempDir(), "empty.png"), nil); err == nil {
		t.Fatal("empty QR image was accepted")
	}
	var discarded io.Writer = io.Discard
	printQRANSI(discarded, []byte("not an image"))
}

func TestDarwinShimFailure(t *testing.T) {
	app := filepath.Join(t.TempDir(), "WeChat.app")
	framework := filepath.Join(app, "Contents", "MacOS", "WeChatAppEx.app", "Contents", "Frameworks", "WeChatAppEx Framework.framework", "WeChatAppEx Framework")
	if err := os.MkdirAll(filepath.Dir(framework), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(framework, []byte("not a Mach-O"), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, path, mode, override, diagnostic, appID string
		wantLoad, wantVerdict                         bool
	}{
		{name: "missing runtime", path: filepath.Join(t.TempDir(), "WeChat.app"), mode: "load", diagnostic: "未找到 macOS 微信运行时"},
		{name: "inspection failed", path: app, mode: "status", diagnostic: "inspect "},
		{name: "unverified framework", path: app, mode: "load", override: "true", diagnostic: "Tencent framework signature verification failed"},
		{name: "explicit override reaches loader", path: app, mode: "load", override: "1", wantLoad: true},
		{name: "unsupported mode", path: app, mode: "init-core", diagnostic: "macOS 上不支持该模式", wantVerdict: true},
		{name: "host missing login", path: app, mode: "host", appID: "wx0123456789abcdef", diagnostic: "requires -login"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDarwinShimProcess$", "--", "-runtime-dir", tc.path, "-mode", tc.mode, "-app-id", tc.appID)
			cmd.Env = append(os.Environ(), "CAPX_TEST_DARWIN_SHIM=1", "CAPX_WMPF_MAC_ALLOW_UNVERIFIED="+tc.override)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("want exit 1, got %v; stdout=%s stderr=%s", err, stdout, stderr.String())
			}
			var result darwinResult
			if err := json.Unmarshal(stdout, &result); err != nil {
				t.Fatalf("want one JSON report, got %q: %v", stdout, err)
			}
			diagnostic := result.Error
			if tc.wantVerdict {
				diagnostic = result.Verdict
			}
			if diagnostic == "" || !strings.Contains(diagnostic, tc.diagnostic) || !strings.Contains(stderr.String(), diagnostic) {
				t.Fatalf("unexpected diagnostic %q; stderr=%q", diagnostic, stderr.String())
			}
			if (result.Load != nil) != tc.wantLoad || result.Load != nil && result.Load.Loaded {
				t.Fatalf("unexpected load result: %+v", result.Load)
			}
		})
	}
}

func TestDarwinShimProcess(t *testing.T) {
	if os.Getenv("CAPX_TEST_DARWIN_SHIM") != "1" {
		return
	}
	os.Args = append(os.Args[:1], os.Args[3:]...)
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
}
