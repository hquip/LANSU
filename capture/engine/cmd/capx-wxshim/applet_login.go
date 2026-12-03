//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"time"

	"lansu/captureengine/internal/wxauth"
	"google.golang.org/protobuf/encoding/protowire"
)

func savedLoginOnly() bool {
	return os.Getenv("CAPX_WMPF_MAC_SAVED_LOGIN_ONLY") == "1" || os.Getenv("CAPX_WMPF_SAVED_LOGIN_ONLY") == "1"
}

func prepareAppletLogin(ctx context.Context, appID, entryPath string) ([]byte, func(context.Context) ([]byte, error), error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return nil, nil, appletLoginError{"could not resolve capx auth config directory", err}
	}
	authDir := filepath.Join(configDir, "capx")
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		return nil, nil, appletLoginError{"could not create capx auth config directory", err}
	}
	mgr := wxauth.NewManager(filepath.Join(authDir, "wxauth.json"))
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	status := mgr.Status()
	loginBuffer, err := appletLoginBuffer(status.LoggedIn && status.HasPCSDKScope,
		savedLoginOnly(),
		func() (string, error) {
			buffer, _, err := mgr.EnsureLoginBuffer(ctx, false)
			return buffer, err
		}, func() error { return waitForAppletQR(ctx, mgr, filepath.Join(authDir, "wxauth-qr.png")) })
	if err != nil {
		return nil, nil, err
	}
	return []byte(loginBuffer), func(ctx context.Context) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		env, err := mgr.MintLaunchConfig(ctx, appID, entryPath)
		if err != nil {
			return nil, fmt.Errorf("mint encrypted launch config: %w", err)
		}
		config := env.Config
		if os.Getenv("CAPX_WMPF_MAC_OMIT_HWND_NOTIFY") == "1" || os.Getenv("CAPX_WMPF_OMIT_HWND_NOTIFY") == "1" {
			config, err = omitHWNDNotify(config)
			if err != nil {
				return nil, err
			}
		}
		fmt.Fprintln(os.Stderr, "capx authenticated LaunchConfig ready")
		return config, nil
	}, nil
}

// appletLoginError keeps backend detail out of the printed message while
// leaving it reachable through errors.Is/As.
type appletLoginError struct {
	reason string
	cause  error
}

func (e appletLoginError) Error() string { return e.reason }
func (e appletLoginError) Unwrap() error { return e.cause }

func appletLoginBuffer(saved, savedOnly bool, ensure func() (string, error), authorize func() error) (string, error) {
	if saved {
		buffer, err := ensure()
		if err == nil {
			return buffer, nil
		}
		if !wxauth.RequiresReauthorization(err) {
			return "", appletLoginError{"could not obtain a login buffer from the saved PCSDK session", err}
		}
		if savedOnly {
			return "", appletLoginError{"saved PCSDK login rejected; QR login was not started", err}
		}
	} else if savedOnly {
		return "", errors.New("no saved PCSDK login available; QR login was not started")
	}
	if err := authorize(); err != nil {
		return "", err
	}
	buffer, err := ensure()
	if err != nil {
		return "", appletLoginError{"could not obtain a login buffer after QR login", err}
	}
	return buffer, nil
}

func waitForAppletQR(ctx context.Context, mgr *wxauth.Manager, qrPath string) error {
	started, err := startAppletQR(ctx, mgr, qrPath)
	if err != nil {
		return err
	}
	for {
		poll, err := mgr.PollQR(ctx, started.SessionID)
		if err != nil {
			return fmt.Errorf("poll QR login: %w", err)
		}
		fmt.Fprintf(os.Stderr, "capx QR status: %s\n", poll.Status)
		if poll.LoggedIn {
			fmt.Fprintln(os.Stderr, "capx QR login confirmed")
			return nil
		}
		switch poll.Status {
		case "expired":
			fmt.Fprintln(os.Stderr, "capx QR expired; refreshing...")
			started, err = startAppletQR(ctx, mgr, qrPath)
			if err != nil {
				return err
			}
		case "cancelled":
			return errors.New("QR login cancelled; rerun to display a new QR")
		}
	}
}

func omitHWNDNotify(config []byte) ([]byte, error) {
	out := make([]byte, 0, len(config))
	found := false
	for len(config) > 0 {
		num, kind, n := protowire.ConsumeField(config)
		if n < 0 {
			return nil, errors.New("invalid LaunchConfig wire format")
		}
		if num != 8 {
			out = append(out, config[:n]...)
		} else {
			if found || kind != protowire.BytesType {
				return nil, errors.New("invalid LaunchConfig field 8")
			}
			found = true
			_, _, tagLen := protowire.ConsumeTag(config[:n])
			field, _ := protowire.ConsumeBytes(config[tagLen:n])
			var options map[string]json.RawMessage
			if err := json.Unmarshal(field, &options); err != nil || options == nil {
				return nil, errors.New("invalid LaunchConfig field 8 JSON")
			}
			delete(options, "require_hwnd_notify")
			field, err := json.Marshal(options)
			if err != nil {
				return nil, errors.New("cannot encode LaunchConfig field 8")
			}
			out = protowire.AppendTag(out, num, kind)
			out = protowire.AppendBytes(out, field)
		}
		config = config[n:]
	}
	if !found {
		return nil, errors.New("LaunchConfig is missing field 8")
	}
	return out, nil
}

func startAppletQR(ctx context.Context, mgr *wxauth.Manager, qrPath string) (wxauth.QRStartResult, error) {
	started, err := mgr.StartQR(ctx)
	if err != nil {
		return wxauth.QRStartResult{}, fmt.Errorf("start QR login: %w", err)
	}
	imageBytes, err := mgr.QRImage(started.SessionID)
	if err != nil {
		return wxauth.QRStartResult{}, fmt.Errorf("read QR image: %w", err)
	}
	if err := writeQRPNG(qrPath, imageBytes); err != nil {
		return wxauth.QRStartResult{}, err
	}
	fmt.Fprintf(os.Stderr, "capx QR PNG: %s\n", qrPath)
	printQRANSI(os.Stderr, imageBytes)
	fmt.Fprintln(os.Stderr, "Scan this QR with WeChat; waiting for confirmation...")
	return started, nil
}

func writeQRPNG(path string, raw []byte) error {
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("decode QR image: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create QR directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create QR PNG: %w", err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		return fmt.Errorf("write QR PNG: %w", err)
	}
	return nil
}

func printQRANSI(w io.Writer, raw []byte) {
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintf(w, "capx QR ANSI unavailable: %v\n", err)
		return
	}
	const width = 64
	b := img.Bounds()
	height := b.Dy() * width / b.Dx()
	if height%2 != 0 {
		height++
	}
	fmt.Fprintln(w, "capx QR (ANSI; use the PNG if your terminal lacks color):")
	for y := 0; y < height; y += 2 {
		fmt.Fprint(w, "\x1b[0m")
		for x := 0; x < width; x++ {
			top := qrDark(img, b, x, y, width, height)
			bottom := qrDark(img, b, x, y+1, width, height)
			switch {
			case top && bottom:
				fmt.Fprint(w, "\x1b[40m ")
			case top:
				fmt.Fprint(w, "\x1b[47m\x1b[30m▀")
			case bottom:
				fmt.Fprint(w, "\x1b[47m\x1b[30m▄")
			default:
				fmt.Fprint(w, "\x1b[47m\x1b[30m ")
			}
		}
		fmt.Fprintln(w, "\x1b[0m")
	}
}

func qrDark(img image.Image, b image.Rectangle, x, y, width, height int) bool {
	sx := b.Min.X + x*b.Dx()/width
	sy := b.Min.Y + y*b.Dy()/height
	r, g, bl, _ := img.At(sx, sy).RGBA()
	return color.Gray16Model.Convert(color.RGBA64{uint16(r), uint16(g), uint16(bl), 0xffff}).(color.Gray16).Y < 0x8000
}
