//go:build darwin

package wxhostmac

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const HostWorkerMode = "host-worker"

var hostAppID = regexp.MustCompile(`^wx[0-9a-fA-F]{16}$`)

type HostObservation struct {
	Children     []HostChild `json:"children"`
	NativeStderr string      `json:"native_stderr,omitempty"`
	TimedOut     bool        `json:"timed_out"`
}

type HostChild struct {
	PID         int   `json:"pid"`
	FirstSeenMS int64 `json:"first_seen_ms"`
	LastSeenMS  int64 `json:"last_seen_ms"`
}

// VerifyHostBundle checks the nested AppEx that AppShim locates relative to the shim.
func VerifyHostBundle() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return verifyHostBundle(exe)
}

func verifyHostBundle(exe string) error {
	return verifyHostBundleWith(exe, VerifyPublisher)
}

func verifyHostBundleWith(exe string, verify func(string) error) error {
	macOS := filepath.Dir(exe)
	contents := filepath.Dir(macOS)
	if filepath.Base(macOS) != "MacOS" || filepath.Base(contents) != "Contents" ||
		filepath.Ext(filepath.Dir(contents)) != ".app" {
		return fmt.Errorf("host requires a shim .app bundle with WeChatAppEx.app in Contents/MacOS")
	}
	appEx := filepath.Join(macOS, "WeChatAppEx.app")
	const framework = "WeChatAppEx Framework"
	forwarder := filepath.Join(appEx, "Contents", "Frameworks", framework+".framework", framework)
	if err := verify(forwarder); err != nil {
		return fmt.Errorf("AppShim requires a verified WeChatAppEx framework beside the shim: %w", err)
	}
	return nil
}

func StartHost(parent context.Context, rt Runtime, config, appID string, loginBuffer []byte, mint func(context.Context) ([]byte, error)) (HostObservation, error) {
	exe, err := os.Executable()
	if err != nil {
		return HostObservation{}, err
	}
	return startHost(parent, exe, rt, config, appID, loginBuffer, mint, keepHostOpen(), 0, nil, "")
}

type Session struct {
	PID  int
	Done <-chan struct{}
	stop context.CancelFunc
}

func (s Session) Stop() {
	s.stop()
	<-s.Done
}

func StartManagedHost(parent context.Context, exe string, rt Runtime, config, appID, dataDir string, loginBuffer []byte, mint func(context.Context) ([]byte, error), port int) (Session, error) {
	if err := parent.Err(); err != nil {
		return Session{}, err
	}
	if err := verifyHostBundle(exe); err != nil {
		return Session{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan int, 1)
	done := make(chan struct{})
	errs := make(chan error, 1)
	go func() {
		defer close(done)
		_, err := startHost(ctx, exe, rt, config, appID, loginBuffer, mint, true, port, started, dataDir)
		errs <- err
	}()
	select {
	case pid := <-started:
		if err := parent.Err(); err != nil {
			cancel()
			<-done
			return Session{}, err
		}
		return Session{PID: pid, Done: done, stop: cancel}, nil
	case <-parent.Done():
		cancel()
		<-done
		return Session{}, parent.Err()
	case err := <-errs:
		cancel()
		if err == nil {
			err = fmt.Errorf("macOS host exited before starting")
		}
		return Session{}, err
	}
}

func startHost(parent context.Context, exe string, rt Runtime, config, appID string, loginBuffer []byte, mint func(context.Context) ([]byte, error), keepOpen bool, debugPort int, started chan<- int, dataDir string) (HostObservation, error) {
	obs := HostObservation{Children: []HostChild{}}
	if appID != "" {
		if err := validateLoginBuffer(loginBuffer); err != nil {
			return obs, err
		}
	}
	var err error
	var ctx context.Context
	var cancel context.CancelFunc
	if appID != "" && keepOpen {
		ctx, cancel = context.WithCancel(parent)
	} else {
		ctx, cancel = context.WithTimeout(parent, 70*time.Second)
	}
	defer cancel()
	args := []string{"-mode", HostWorkerMode, "-runtime-dir", rt.AppPath, "-config", config}
	if appID != "" {
		args = append(args, "-app-id", appID)
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	if started != nil {
		cmd.Env = append(os.Environ(), "CAPX_WMPF_MAC_KEEP_OPEN=1", fmt.Sprintf("CAPX_WMPF_MAC_CDP_PORT=%d", debugPort))
		cmd.Env = append(cmd.Env, "CAPX_WMPF_MAC_DATA_DIR="+dataDir)
	}
	var configReader *os.File
	var configWriter *os.File
	if appID != "" {
		configReader, configWriter, err = os.Pipe()
		if err != nil {
			return obs, err
		}
		cmd.ExtraFiles = []*os.File{configReader}
		defer configReader.Close()
		defer configWriter.Close()
	}
	var loginReader, loginWriter *os.File
	var readyReader, readyWriter *os.File
	var launchReader, launchWriter *os.File
	if appID != "" {
		loginReader, loginWriter, err = os.Pipe()
		if err != nil {
			return obs, err
		}
		// ExtraFiles exposes the login buffer as fd 4, never through argv.
		cmd.ExtraFiles = append(cmd.ExtraFiles, loginReader)
		defer loginReader.Close()
		defer loginWriter.Close()
		readyReader, readyWriter, err = os.Pipe()
		if err != nil {
			return obs, err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, readyWriter)
		defer readyReader.Close()
		defer readyWriter.Close()
	}
	if started != nil {
		launchReader, launchWriter, err = os.Pipe()
		if err != nil {
			return obs, err
		}
		defer launchReader.Close()
		defer launchWriter.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, launchWriter)
		cmd.Env = append(cmd.Env, "CAPX_WMPF_MAC_REPORT_LAUNCH=1")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var stderr strings.Builder
	if started == nil {
		cmd.Stderr = &stderr
	}
	if appID != "" && keepOpen && started == nil {
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	}
	if err := cmd.Start(); err != nil {
		return obs, err
	}
	pid := cmd.Process.Pid
	var launchResult <-chan error
	if launchReader != nil {
		_ = launchWriter.Close()
		result := make(chan error, 1)
		launchResult = result
		go func() {
			if err := launchReader.SetReadDeadline(time.Now().Add(80 * time.Second)); err != nil {
				result <- err
				return
			}
			var status [1]byte
			_, err := io.ReadFull(launchReader, status[:])
			if err == nil && status[0] != 1 {
				err = fmt.Errorf("macOS applet was not accepted")
			}
			result <- err
		}()
	}
	var transfer <-chan error
	if appID != "" {
		_ = configReader.Close()
		_ = loginReader.Close()
		_ = readyWriter.Close()
		transferDone := make(chan error, 1)
		transfer = transferDone
		go func() {
			defer configWriter.Close()
			_ = loginWriter.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_, err := loginWriter.Write(loginBuffer)
			_ = loginWriter.Close()
			if err != nil {
				transferDone <- fmt.Errorf("write login buffer: %w", err)
				return
			}
			mintCtx, cancelMint := context.WithTimeout(ctx, 50*time.Second)
			defer cancelMint()
			err = readyReader.SetReadDeadline(time.Now().Add(30 * time.Second))
			if err == nil {
				err = transferLaunchConfig(mintCtx, readyReader, configWriter, mint)
			}
			transferDone <- err
		}()
	}
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	var transferErr error
	for {
		select {
		case err := <-launchResult:
			launchResult = nil
			if err == nil {
				started <- pid
			} else {
				cancel()
			}
		case transferErr = <-transfer:
			transfer = nil
			if transferErr != nil && started != nil {
				cancel()
			}
		case err := <-done:
			if transfer != nil {
				cancel()
				transferErr = <-transfer
			}
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			obs.NativeStderr = strings.TrimSpace(stderr.String())
			obs.TimedOut = ctx.Err() == context.DeadlineExceeded
			if err := parent.Err(); err != nil {
				return obs, err
			}
			if transferErr != nil {
				return obs, transferErr
			}
			if err != nil {
				return obs, fmt.Errorf("WCDY host worker: %w", err)
			}
			return obs, nil
		case <-ticker.C:
			if started != nil {
				continue
			}
			output, err := exec.CommandContext(ctx, "/bin/ps", "-ax", "-o", "pid=,ppid=,comm=").Output()
			if err == nil {
				for _, child := range directAppExChildren(string(output), pid) {
					obs.recordChild(child, time.Since(start).Milliseconds())
				}
			}
		}
	}
}

func keepHostOpen() bool {
	return os.Getenv("CAPX_WMPF_MAC_KEEP_OPEN") == "1"
}

const launchConfigRequest = 1

func transferLaunchConfig(ctx context.Context, ready io.Reader, config io.Writer, mint func(context.Context) ([]byte, error)) error {
	var request [1]byte
	if _, err := io.ReadFull(ready, request[:]); err == io.EOF {
		return nil
	} else if err != nil {
		return fmt.Errorf("read applet config request: %w", err)
	}
	if request[0] != launchConfigRequest || mint == nil {
		return fmt.Errorf("invalid applet config request")
	}
	data, err := mint(ctx)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxAppletConfigSize {
		return fmt.Errorf("invalid encrypted applet config size")
	}
	if _, err := config.Write(data); err != nil {
		return fmt.Errorf("write applet config: %w", err)
	}
	return nil
}

func (obs *HostObservation) recordChild(pid int, elapsed int64) {
	for i := range obs.Children {
		if obs.Children[i].PID == pid {
			obs.Children[i].LastSeenMS = elapsed
			return
		}
	}
	obs.Children = append(obs.Children, HostChild{pid, elapsed, elapsed})
}

func RunHostWorker(rt Runtime, config, appID string) error {
	if appID != "" {
		for _, fd := range []int{3, 4, 5} {
			syscall.CloseOnExec(fd)
		}
	}
	// The Frameworks copy forwards through a table that a plain dlopen does not populate.
	const framework = "WeChatAppEx Framework"
	rt.FrameworkPath = filepath.Join(rt.AppExPath, "Contents", "Resources", framework+".framework", framework)
	for _, path := range []string{rt.FrameworkPath, rt.Libmmmojo, rt.AppExPath, embedderModule(rt)} {
		if err := VerifyPublisher(path); err != nil {
			return fmt.Errorf("verify host artifact %s: %w", path, err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := verifyHostBundle(exe); err != nil {
		return err
	}
	launchConfig, err := prepareHostLaunchConfig(config)
	if err != nil {
		return err
	}
	var loginBuffer []byte
	if appID != "" {
		if err := validateHostAppID(appID); err != nil {
			return err
		}
		loginBuffer, err = readLoginBuffer()
		if err != nil {
			return err
		}
	}
	return runWCDYHost(rt, exe, launchConfig, appID, loginBuffer)
}

func readLoginBuffer() ([]byte, error) {
	f := os.NewFile(uintptr(4), "login-buffer")
	if f == nil {
		return nil, fmt.Errorf("login buffer pipe unavailable")
	}
	defer f.Close()
	return readLoginBufferFrom(f)
}

const maxLoginBufferSize = 1 << 20

func readLoginBufferFrom(r io.Reader) ([]byte, error) {
	buffer, err := io.ReadAll(io.LimitReader(r, maxLoginBufferSize+1))
	if err != nil {
		return nil, fmt.Errorf("read login buffer: %w", err)
	}
	if err := validateLoginBuffer(buffer); err != nil {
		return nil, err
	}
	return buffer, nil
}

func validateLoginBuffer(buffer []byte) error {
	switch {
	case len(buffer) == 0:
		return fmt.Errorf("login buffer is empty")
	case len(buffer) > maxLoginBufferSize:
		return fmt.Errorf("login buffer is too large")
	case bytes.IndexByte(buffer, 0) >= 0:
		return fmt.Errorf("login buffer contains a NUL byte")
	}
	return nil
}

func requestAppletConfig() ([]byte, error) {
	ready := os.NewFile(uintptr(5), "applet-config-request")
	if ready == nil {
		return nil, fmt.Errorf("applet config request pipe unavailable")
	}
	_, err := ready.Write([]byte{launchConfigRequest})
	_ = ready.Close()
	if err != nil {
		return nil, fmt.Errorf("request encrypted applet config: %w", err)
	}
	if err := syscall.SetNonblock(3, true); err != nil {
		return nil, fmt.Errorf("configure applet config pipe: %w", err)
	}
	f := os.NewFile(uintptr(3), "applet-config")
	if f == nil {
		return nil, fmt.Errorf("encrypted applet config pipe unavailable")
	}
	defer f.Close()
	if err := f.SetReadDeadline(time.Now().Add(25 * time.Second)); err != nil {
		return nil, err
	}
	return readAppletConfigFrom(f)
}

const maxAppletConfigSize = 1 << 20

func readAppletConfigFrom(r io.Reader) ([]byte, error) {
	config, err := io.ReadAll(io.LimitReader(r, maxAppletConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("read encrypted applet config: %w", err)
	}
	if len(config) == 0 {
		return nil, fmt.Errorf("encrypted applet config is empty")
	}
	if len(config) > maxAppletConfigSize {
		return nil, fmt.Errorf("encrypted applet config is too large")
	}
	return config, nil
}

func validateHostAppID(appID string) error {
	if !hostAppID.MatchString(appID) {
		return fmt.Errorf("host: -app-id must be wx followed by 16 hex digits")
	}
	return nil
}

func prepareHostLaunchConfig(config string) (string, error) {
	base, err := HostDataRoot()
	if err != nil {
		return "", err
	}
	return hostLaunchConfig(base, config)
}

func HostDataRoot() (string, error) {
	base := os.Getenv("CAPX_WMPF_MAC_DATA_DIR")
	if base == "" {
		return SandboxDataRoot()
	}
	return filepath.Abs(base)
}

func SandboxDataRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Abs(hostDocuments(home))
}

func hostDocuments(home string) string {
	container := filepath.Join("Library", "Containers", "com.capx.wxshim", "Data")
	if !strings.HasSuffix(filepath.Clean(home), string(filepath.Separator)+container) {
		home = filepath.Join(home, container)
	}
	return filepath.Join(home, "Documents")
}

func hostLaunchConfig(base, config string) (string, error) {
	var overrides map[string]json.RawMessage
	if config != "" {
		if err := json.Unmarshal([]byte(config), &overrides); err != nil {
			return "", fmt.Errorf("parse host config: %w", err)
		}
		if overrides == nil {
			return "", fmt.Errorf("host config must be a JSON object")
		}
	}
	base, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	root := filepath.Join(base, "app_data", "radium")
	files := filepath.Join(base, "xwechat_files")
	for _, dir := range []string{root, files} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", fmt.Errorf("prepare host directory %s: %w", dir, err)
		}
	}
	device := sha256.Sum256([]byte(base))
	deviceID := "m" + hex.EncodeToString(device[:16])[1:]
	options := map[string]any{
		"appshim-flags":             0,
		"compiler-macros":           0,
		"device-id":                 base64.StdEncoding.EncodeToString([]byte(deviceID)),
		"enable-applet-v3":          true,
		"enable-console-log":        false,
		"enable-wsc":                true,
		"max-retry-count":           10,
		"no-preload":                false,
		"plugin-base-dir":           "",
		"support_excerpt_forward":   true,
		"support_handoff":           true,
		"support_share_to_timeline": true,
		"uin":                       "0",
		"wmpf-yyb-plugin-path":      "",
		"wmpf-yyb-plugin-version":   0,
		"log-level":                 2,
		"lang":                      "en",
		"wechat-files-path":         files,
		"product-id":                3000,
		"wechat-sub-user-agent":     macSubUserAgent,
		"web-translate":             true,
		"client_version":            "4066648332",
		"wmpf_root_dir":             root,
		"wmpf-drm-plugin-path":      "",
		"instance-index":            0,
	}
	for key, value := range overrides {
		options[key] = value
	}
	if os.Getenv("CAPX_WMPF_MAC_APP_SHIM_FLAGS_15") == "1" {
		options["appshim-flags"] = 15
	}
	raw, err := json.Marshal(options)
	return string(raw), err
}
