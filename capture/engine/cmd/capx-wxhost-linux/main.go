//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"lansu/captureengine/internal/wxhost"
)

func validateLaunchFlags(doLogin bool, appid, loginBuf, loginBufRaw, launchCfg, launchCfgB64 string) error {
	if strings.TrimSpace(appid) == "" {
		return fmt.Errorf("--appid is required")
	}
	if doLogin {
		if loginBuf != "" || loginBufRaw != "" || launchCfg != "" || launchCfgB64 != "" {
			return fmt.Errorf("--login cannot be combined with --login-buf, --login-buf-raw, --launch-cfg, or --launch-cfg-b64")
		}
	}
	return nil
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func usage() {
	fmt.Fprintf(os.Stderr, `capx-wxhost-linux — Standalone Linux WMPF Mini Program host CLI

Usage:
  capx-wxhost-linux discover
  capx-wxhost-linux inspect
  capx-wxhost-linux probe [--runtime <dir>] [--cdp <port>]
  capx-wxhost-linux launch --appid <wx...> --launch-cfg <launch.bin> [--login-buf <login.txt>] [options]
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	switch sub {
	case "discover":
		printJSON(wxhost.Summaries())
	case "inspect":
		printJSON(wxhost.Inspect(nil))
	case "probe":
		fs := flag.NewFlagSet("probe", flag.ExitOnError)
		runtimeDir := fs.String("runtime", "", "path to RadiumWMPF directory")
		hostBin := fs.String("host-bin", "", "path to wmpf-linux-host binary")
		cdp := fs.Int("cdp", 9421, "CDP remote debugging port (0 = disable)")
		_ = fs.Parse(os.Args[2:])
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := wxhost.ProbeHost(ctx, *runtimeDir, *hostBin, *cdp)
		printJSON(res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "launch":
		fs := flag.NewFlagSet("launch", flag.ExitOnError)
		runtimeDir := fs.String("runtime", "", "path to RadiumWMPF directory")
		hostBin := fs.String("host-bin", "", "path to wmpf-linux-host binary")
		rootDir := fs.String("root", "", "profile/cache directory")
		appid := fs.String("appid", "", "mini program AppID (wx...)")
		entryPath := fs.String("entry-path", "", "optional mini program entry path (e.g. pages/index/index)")
		doLogin := fs.Bool("login", false, "use capx internal/wxauth QR login (persisted) and mint field-27 LaunchConfig")
		authFile := fs.String("auth-file", "", "path to persisted wxauth JSON file (default: ~/.capx/wxauth.json)")
		qrListen := fs.String("qr-listen", "127.0.0.1:18920", "listen address for auto-refreshing QR login page when --login needs a scan")
		loginBuf := fs.String("login-buf", "", "path to base64 login_buffer file")
		loginBufRaw := fs.String("login-buf-raw", "", "inline base64 login_buffer")
		launchCfg := fs.String("launch-cfg", "", "path to encrypted f27 launch.bin")
		launchCfgB64 := fs.String("launch-cfg-b64", "", "inline base64 launch config")
		cdp := fs.Int("cdp", 9421, "CDP remote debugging port (0 = disable)")
		gpu := fs.Bool("gpu", false, "enable GPU acceleration")
		forceLogin := fs.Bool("force-login", false, "force ThirdAppLogin")
		timeoutSec := fs.Int("timeout", 0, "auto-exit after N seconds (0 = until Ctrl+C)")
		_ = fs.Parse(os.Args[2:])

		if err := validateLaunchFlags(*doLogin, *appid, *loginBuf, *loginBufRaw, *launchCfg, *launchCfgB64); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		var tmpLaunchCfg string
		if *doLogin {
			lb, cfgBytes, err := ensureWxAuthLogin(context.Background(), *authFile, *qrListen, *appid, *entryPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			*loginBufRaw = lb
			*forceLogin = true
			f, err := os.CreateTemp("", "capx-launch-*.bin")
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: create temp launch cfg: %v\n", err)
				os.Exit(1)
			}
			_ = f.Chmod(0o600)
			if _, err := f.Write(cfgBytes); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				fmt.Fprintf(os.Stderr, "error: write temp launch cfg: %v\n", err)
				os.Exit(1)
			}
			_ = f.Close()
			tmpLaunchCfg = f.Name()
			defer os.Remove(tmpLaunchCfg)
			*launchCfg = tmpLaunchCfg
		}

		sess, err := wxhost.Launch(wxhost.Options{
			HostBinary:   *hostBin,
			RuntimeDir:   *runtimeDir,
			RootDir:      *rootDir,
			AppID:        *appid,
			LoginBufPath: *loginBuf,
			LoginBufRaw:  *loginBufRaw,
			LaunchCfg:    *launchCfg,
			LaunchCfgB64: *launchCfgB64,
			DebugPort:    *cdp,
			DisableCDP:   *cdp <= 0,
			EnableGPU:    *gpu,
			ForceLogin:   *forceLogin,
			TimeoutSec:   *timeoutSec,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			if tmpLaunchCfg != "" {
				_ = os.Remove(tmpLaunchCfg)
			}
			os.Exit(1)
		}
		defer sess.Stop()
		fmt.Printf("started pid=%d appid=%s cdp=%d\n", sess.PID(), *appid, *cdp)

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		printed := 0
		for {
			select {
			case <-sigCh:
				return
			case <-tick.C:
				st := sess.Status()
				for printed < len(st.RecentLines) {
					fmt.Println(st.RecentLines[printed])
					printed++
				}
				if !st.Running {
					if st.ExitError != "" {
						fmt.Fprintf(os.Stderr, "exited: %s\n", st.ExitError)
						if tmpLaunchCfg != "" {
							_ = os.Remove(tmpLaunchCfg)
						}
						os.Exit(1)
					}
					return
				}
			}
		}
	default:
		usage()
		os.Exit(1)
	}
}
