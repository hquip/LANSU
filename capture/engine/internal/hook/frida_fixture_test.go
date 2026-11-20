package hook

import (
	"bufio"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/store"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in test injects only into the disposable Python child created here.
// It never selects or attaches to existing WeChat/device/user processes.
func TestFridaOwnedLoopbackTLSFixture(t *testing.T) {
	if os.Getenv("LANSU_FRIDA_FIXTURE") != "1" {
		t.Skip("real Frida fixture is opt-in")
	}
	st := store.New(100)
	manager := New(st)
	defer manager.Close()
	if manager.python == "" {
		for _, name := range []string{"python3", "python", "python.exe"} {
			if path, err := exec.LookPath(name); err == nil {
				probe := exec.Command(path, "-c", "import frida,sys;print(sys.executable)")
				hideDriverWindow(probe)
				output, e := probe.CombinedOutput()
				t.Logf("runtime probe %s: %q (%v)", path, output, e)
			}
		}
		t.Skip("Python Frida runtime unavailable")
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "owned-local-fixture") }))
	defer origin.Close()
	dir := t.TempDir()
	start := filepath.Join(dir, "start")
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	program := "import os,ssl,sys,time,urllib.request\nprint('READY',flush=True)\nwhile not os.path.exists(sys.argv[1]):time.sleep(0.05)\nctx=ssl.create_default_context(cafile=sys.argv[2])\nopener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))\nfor i in range(3):\n r=opener.open(sys.argv[3],timeout=8);r.read();r.close();time.sleep(0.1)\n"
	cmd := exec.CommandContext(ctx, manager.python, "-u", "-c", program, start, ca, origin.URL+"/owned-frida-fixture")
	hideDriverWindow(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	ready := bufio.NewReader(stdout)
	line, err := ready.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "READY" {
		t.Fatal("Python fixture failed to start", err)
	}
	events := make(chan *model.HookEvent, 256)
	st.SetHookObserver(func(h *model.HookEvent) {
		select {
		case events <- h:
		default:
		}
	})
	session, err := manager.Attach(uint32(cmd.Process.Pid), "tls")
	if err != nil {
		t.Fatal(err)
	}
	var running bool
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		for _, state := range manager.Sessions() {
			if state.ID == session.ID && state.Ready {
				running = true
			}
		}
		if running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !running {
		t.Fatalf("Frida agent did not become ready: %+v", manager.Sessions())
	}
	if err = os.WriteFile(start, []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}
	sawRequest, sawResponse := false, false
	for timeout := time.After(15 * time.Second); !sawRequest || !sawResponse; {
		select {
		case event := <-events:
			if event.StreamID == "" || event.SessionID != session.ID || event.PID != uint32(cmd.Process.Pid) {
				continue
			}
			if event.Dir == "send" && strings.Contains(string(event.Raw), "/owned-frida-fixture") {
				sawRequest = true
			}
			if event.Dir == "recv" && strings.Contains(string(event.Raw), "owned-local-fixture") {
				sawResponse = true
			}
		case <-timeout:
			t.Fatalf("native TLS observations missing request=%v response=%v stderr=%s", sawRequest, sawResponse, stderr.String())
		}
	}
	manager.Detach(session.ID)
	io.Copy(io.Discard, ready)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("owned TLS client failed after detach: %v; %s", err, stderr.String())
	}
}

func TestFridaSpawnLoadsTLSLaterAndDetachKeepsClientAlive(t *testing.T) {
	if os.Getenv("LANSU_FRIDA_FIXTURE") != "1" {
		t.Skip("real Frida fixture is opt-in")
	}
	st := store.New(100)
	manager := New(st)
	defer manager.Close()
	if manager.python == "" {
		t.Skip("Python Frida runtime unavailable")
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "spawned-owned-fixture") }))
	defer origin.Close()
	dir := t.TempDir()
	start, ready, done, ca := filepath.Join(dir, "start"), filepath.Join(dir, "ready"), filepath.Join(dir, "done"), filepath.Join(dir, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0600)
	program := "import os,sys,time,ssl,urllib.request\nopen(sys.argv[2],'w').write('ready')\nwhile not os.path.exists(sys.argv[1]):time.sleep(0.05)\nctx=ssl.create_default_context(cafile=sys.argv[4])\nopener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))\nfor i in range(3):\n r=opener.open(sys.argv[5],timeout=8);r.read();r.close();time.sleep(0.2)\nopen(sys.argv[3],'w').write('done')\n"
	observed := make(chan struct{}, 1)
	st.SetHookObserver(func(h *model.HookEvent) {
		if h.Dir == "recv" && strings.Contains(string(h.Raw), "spawned-owned-fixture") {
			select {
			case observed <- struct{}{}:
			default:
			}
		}
	})
	session, err := manager.AttachSpawn(manager.python, []string{"-u", "-c", program, start, ready, done, ca, origin.URL + "/spawn-frida-fixture"}, "tls")
	if err != nil {
		t.Fatal(err)
	}
	var owned *os.Process
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); {
		state, ok := manager.Session(session.ID)
		if ok && state.PID != 0 && owned == nil {
			owned, err = os.FindProcess(int(state.PID))
			if err != nil {
				t.Fatal(err)
			}
			defer owned.Release()
			defer owned.Kill()
		}
		if ok && state.Ready {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	state, ok := manager.Session(session.ID)
	if !ok || !state.Ready || owned == nil {
		t.Fatalf("spawned TLS library never became ready: %+v", state)
	}
	if err = os.WriteFile(start, []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observed:
	case <-time.After(15 * time.Second):
		t.Fatal("late-loaded TLS modules were not captured")
	}
	if err = manager.Detach(session.ID); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		if data, err := os.ReadFile(done); err == nil && string(data) == "done" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("detaching the driver terminated or broke its spawned TLS client")
}
