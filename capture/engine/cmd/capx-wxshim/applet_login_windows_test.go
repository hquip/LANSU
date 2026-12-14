//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"lansu/captureengine/internal/wxauth"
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

func TestSavedLoginOnlyWithoutCredentials(t *testing.T) {
	appData := t.TempDir()
	t.Setenv("AppData", appData)
	t.Setenv("CAPX_WMPF_SAVED_LOGIN_ONLY", "1")
	if _, _, err := prepareAppletLogin(context.Background(), "wx0123456789abcdef", ""); err == nil || !strings.Contains(err.Error(), "QR login was not started") {
		t.Fatalf("expected a saved-login error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(appData, "capx", "wxauth-qr.png")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no QR PNG, got %v", err)
	}
}

func TestAppletLoginBufferReauthorization(t *testing.T) {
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
