package traffic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"
)

// Opt-in, explicitly authorized physical-device check. Only the unique local
// fixture origin is accepted by the proxy. No CA is installed and no existing
// application is stopped, logged into, inspected or injected.
func TestAndroidAuthorizedLocalPageFixture(t *testing.T) {
	serial := os.Getenv("LANSU_ANDROID_FIXTURE_SERIAL")
	if serial == "" {
		t.Skip("physical Android fixture requires an explicitly authorized serial")
	}
	host := os.Getenv("LANSU_ANDROID_FIXTURE_HOST")
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || !ip.IsPrivate() {
		t.Fatal("fixture host must be an assigned private desktop IPv4 address")
	}
	directory := os.Getenv("LANSU_ANDROID_FIXTURE_DIR")
	if directory == "" {
		t.Fatal("use a dedicated persistent recovery directory for a physical-device fixture")
	}
	adb := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "adb.exe", append([]string{"-s", serial}, args...)...)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	tr, err := Open(directory, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	core, err := tr.CaptureService()
	if err != nil {
		t.Fatal(err)
	}
	if err = core.RecoverDevices(); err != nil {
		t.Fatal("previous owned routing could not be recovered", err)
	}
	beforeProxy, err := adb("shell", "settings", "get", "global", "http_proxy")
	if err != nil {
		t.Fatal(err)
	}
	beforeReverse, err := adb("reverse", "--list")
	if err != nil {
		t.Fatal(err)
	}
	normalize := func(value string) string {
		rows := strings.FieldsFunc(value, func(r rune) bool { return r == '\r' || r == '\n' })
		sort.Strings(rows)
		return strings.Join(rows, "\n")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	nonce := freshCaptureID()
	path := "/lansu-local-fixture/" + nonce
	origin := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><title>LANSU local phone check</title><h1>LANSU local phone check</h1><p>Local validation only. No login, no certificate installation.</p>")
	})}
	go origin.Serve(listener)
	defer origin.Close()
	target := "http://" + listener.Addr().String() + path
	parsed, _ := url.Parse(target)
	binding, err := tr.CreateCaptureBinding(CaptureBinding{TaskID: 642001, Platform: "android", Device: serial, App: "authorized-local-browser-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	tr.links.ingress[binding.ID].SetRequestGuard(func(r *http.Request) bool {
		allowed := r.Method != http.MethodConnect && strings.EqualFold(r.Host, parsed.Host)
		if allowed {
			r.Header.Del("Cookie")
			r.Header.Del("Authorization")
			r.Header.Del("Proxy-Authorization")
		}
		return allowed
	})
	// Active policy is enabled only inside this isolated, temporary fixture.
	response := httptest.NewRecorder()
	request := httptest.NewRequest("POST", "http://127.0.0.1/capture/api/policy", bytes.NewBufferString("{\"allow_active\":true}"))
	core.Handler("/capture").ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatal("fixture policy setup failed", response.Code)
	}
	restored := false
	restore := func() error {
		if restored {
			return nil
		}
		if err := tr.StopCaptureBinding(binding.ID); err != nil {
			return err
		}
		proxy, err := adb("shell", "settings", "get", "global", "http_proxy")
		if err != nil {
			return err
		}
		reverse, err := adb("reverse", "--list")
		if err != nil {
			return err
		}
		if proxy != beforeProxy || normalize(reverse) != normalize(beforeReverse) {
			return fmt.Errorf("device route differs from baseline; another tool's replacement is never overwritten")
		}
		restored = true
		return nil
	}
	// Register before mutation so every failure path attempts recovery.
	defer func() {
		if err := restore(); err != nil {
			t.Errorf("Android cleanup: %v", err)
		}
	}()
	if _, err = tr.StartCaptureAndroid(binding.ID, false); err != nil {
		t.Fatal("ADB routing failed", err)
	}
	if _, err = adb("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", target); err != nil {
		t.Fatal("opening the local page failed", err)
	}
	var record string
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); {
		err = tr.db.QueryRow("SELECT e.id FROM exchanges e JOIN capture_lineage l ON e.id=l.traffic_id WHERE e.url=? AND e.method='GET' AND l.binding_id=?", target, binding.ID).Scan(&record)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if record == "" {
		t.Fatal("phone did not send the local page through its owned proxy; unlock or complete the browser's own first-use UI if needed")
	}
	if err = tr.ReadEvidence(context.Background(), []string{record}, func(e EvidenceExchange) error {
		body, err := io.ReadAll(e.Response)
		if err != nil {
			return err
		}
		if !bytes.Contains(body, []byte("LANSU local phone check")) || e.Status != 200 {
			return fmt.Errorf("local fixture response mismatch")
		}
		if e.Provenance == nil || e.Provenance.BindingID != binding.ID || e.Provenance.TaskID != 642001 {
			return fmt.Errorf("phone request lost its task provenance")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := tr.CaptureLinks(binding.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if !strings.HasPrefix(row["url"].(string), "http://"+parsed.Host+"/") {
			t.Fatal("out-of-scope phone traffic was retained")
		}
	}
	if err = restore(); err != nil {
		t.Fatal(err)
	}
	t.Log("Android local HTTP -> owned task proxy -> LANSU evidence verified; original proxy and reverse mappings restored; no phone CA installed")
}
