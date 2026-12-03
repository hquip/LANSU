package wxapp

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"lansu/captureengine/internal/wxauth"
	"lansu/captureengine/internal/wxhost"
)

type linuxFixtureAuth struct{}

func (linuxFixtureAuth) EnsureLoginBuffer(_ context.Context, force bool) (string, wxauth.Credentials, error) {
	if !force {
		return "", wxauth.Credentials{}, fmt.Errorf("each host needs a fresh login ticket")
	}
	return "fixture", wxauth.Credentials{}, nil
}

func (linuxFixtureAuth) MintLaunchConfig(context.Context, string, string) (wxauth.EnvelopeResult, error) {
	return wxauth.EnvelopeResult{Config: []byte("fixture")}, nil
}

func TestLinuxDisplayModeRestartsOnSelectedDisplay(t *testing.T) {
	for _, executable := range []string{"Xvfb", "xdpyinfo"} {
		if _, err := exec.LookPath(executable); err != nil {
			t.Skip(err)
		}
	}
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", dir)
	externalDir := t.TempDir()
	external, err := startVirtualDisplay(externalDir)
	if err != nil {
		t.Fatal(err)
	}
	defer external.stop()
	t.Setenv("DISPLAY", external.name)
	t.Setenv("XAUTHORITY", external.authority)
	status := filepath.Join(dir, "display")
	t.Setenv("TEST_DISPLAY_FILE", status)
	host := filepath.Join(dir, "wmpf-linux-host")
	if err := os.WriteFile(host, []byte("#!/bin/sh\nxdpyinfo >/dev/null || exit 1\nprintf '%s\n%s' \"$DISPLAY\" \"$XAUTHORITY\" > \"$TEST_DISPLAY_FILE\"\nexec sleep 120\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPX_WMPF_LINUX_HOST", host)
	hosts := wxhost.NewManager(nil)
	defer hosts.StopAll()
	m := NewManager(hosts, nil, wxhost.Runtime{Root: dir}, nil)
	m.SetAuth(linuxFixtureAuth{})
	const appID = "wx0123456789abcdef"
	if _, err := m.OpenApplet(context.Background(), OpenOptions{AppID: appID, RootDir: m.DataRoot()}); err != nil {
		t.Fatal(err)
	}
	waitDisplay := func() string {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if b, err := os.ReadFile(status); err == nil && len(b) != 0 {
				return string(b)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("fixture did not connect to its X display")
		return ""
	}
	first := waitDisplay()
	if first == external.name+"\n"+external.authority {
		t.Fatal("embedded mode used the operator display")
	}
	profile := m.DataRoot()
	children, err := os.ReadDir(profile)
	if err != nil || len(children) != 1 || !children[0].IsDir() {
		t.Fatalf("default profile: %v %v", children, err)
	}
	marker := filepath.Join(profile, children[0].Name(), "fixture-state")
	if err := os.WriteFile(marker, []byte("saved"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(status); err != nil {
		t.Fatal(err)
	}
	initial, _ := hosts.Get(appID)
	if err := m.SetDataRoot(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if n, err := m.SetDisplayMode(DisplayExternal, appID); err != nil || n != 1 {
		t.Fatalf("switching instance: n=%d err=%v", n, err)
	}
	if got := waitDisplay(); got != external.name+"\n"+external.authority {
		t.Fatalf("external display: got %q", got)
	}
	current, _ := hosts.Get(appID)
	if got := m.instances[appID].profile; got != filepath.Dir(marker) {
		t.Fatalf("display switch reopened the wrong profile: %q", got)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "saved" {
		t.Fatalf("display switch discarded profile: %q %v", b, err)
	}
	if current.PID == initial.PID || current.DebugPort != 0 || m.DisplayMode() != DisplayEmbedded {
		t.Fatalf("switch must restart without CDP and preserve the default: %+v", current)
	}
	if err := m.Stop(appID); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxScreenshotRequiresOwnedUnambiguousPage(t *testing.T) {
	var ambiguous atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /json/list", func(w http.ResponseWriter, r *http.Request) {
		page := "ws://" + r.Host + "/devtools/page/sample"
		if ambiguous.Load() {
			fmt.Fprintf(w, `[{"type":"page","webSocketDebuggerUrl":%q},{"type":"page","webSocketDebuggerUrl":%q}]`, page, page)
			return
		}
		fmt.Fprintf(w, `[{"type":"page","webSocketDebuggerUrl":%q}]`, page)
	})
	mux.Handle("/devtools/page/sample", websocket.Handler(func(ws *websocket.Conn) {
		defer ws.Close()
		var call struct{ Method string }
		if err := websocket.JSON.Receive(ws, &call); err != nil || call.Method != "Page.captureScreenshot" {
			t.Errorf("unexpected CDP method: %v %v", call, err)
			return
		}
		_ = websocket.JSON.Send(ws, map[string]any{"id": 1, "result": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte("frame"))}})
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	group := uint32(syscall.Getpgrp())
	if _, err := linuxScreenshot(group+1, port); err == nil {
		t.Fatal("accepted another process group's CDP port")
	}
	if got, err := linuxScreenshot(group, port); err != nil || string(got) != "frame" {
		t.Fatalf("frame=%q err=%v", got, err)
	}
	ambiguous.Store(true)
	if _, err := linuxScreenshot(group, port); err == nil {
		t.Fatal("accepted ambiguous CDP pages")
	}
}
