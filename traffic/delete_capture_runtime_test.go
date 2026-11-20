package traffic

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeleteAllPreservesLiveCaptureRuntimeAndDoesNotReplayHistory(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	core, err := tr.CaptureService()
	if err != nil {
		t.Fatal(err)
	}
	if err = core.StartProxy("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	caPath := core.CAPath()
	caBefore, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("local clear regression"))
	}))
	defer origin.Close()
	proxy, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	defer client.CloseIdleConnections()
	request := func(path string) {
		t.Helper()
		res, err := client.Get(origin.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}
	awaitCount := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			if n, err := tr.Count(); err == nil && n == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		n, err := tr.Count()
		t.Fatalf("count=%d err=%v, want %d", n, err, want)
	}
	request("/before")
	awaitCount(1)
	orphan := filepath.Join(dir, "orphan.test")
	if err = os.MkdirAll(orphan, 0700); err != nil {
		t.Fatal(err)
	}
	if deleted, _, err := tr.DeleteAll(); err != nil || deleted != 1 {
		t.Fatalf("clear with active capture: deleted=%d err=%v", deleted, err)
	}
	tr.reaping.Wait()
	awaitCount(0)
	if _, err = os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan legacy host was not removed: %v", err)
	}
	if caAfter, err := os.ReadFile(caPath); err != nil || !bytes.Equal(caBefore, caAfter) {
		t.Fatalf("capture runtime or CA changed during clear: %v", err)
	}
	if running, _ := core.ProxyStatus(); !running {
		t.Fatal("clear stopped the capture listener")
	}
	request("/after")
	awaitCount(1)
	client.CloseIdleConnections()
	if err = tr.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.CaptureService(); err != nil {
		t.Fatal(err)
	}
	if n, err := reopened.Count(); err != nil || n != 1 {
		t.Fatalf("cleared capture was replayed on reopen: count=%d err=%v", n, err)
	}
}

func TestHostDeleteCannotMoveReservedRuntimeDirectory(t *testing.T) {
	for _, mode := range []string{"substring", "exact", "archive"} {
		for _, host := range []string{"capx", "CAPX", "_index", "_ca", "_blobs"} {
			t.Run(mode+"/"+host, func(t *testing.T) {
				tr, dir := openTraffic(t)
				runtimeDir := filepath.Join(dir, host)
				if err := os.MkdirAll(runtimeDir, 0700); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(runtimeDir, "runtime-marker")
				if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
				tr.record(newFlow(host, "GET", "/", nil, []byte("history")))
				var deleted int64
				var err error
				switch mode {
				case "substring":
					deleted, err = tr.DeleteHost(host)
				case "exact":
					deleted, err = tr.DeleteHostsExact([]string{host})
				case "archive":
					var stage *HostDeleteStage
					stage, err = tr.StageDeleteHostsExactForArchive([]string{host}, 1, 1)
					if err == nil {
						deleted = stage.Deleted()
						err = stage.Commit()
					}
				}
				if err != nil || deleted != 1 {
					t.Fatalf("delete reserved-looking host: deleted=%d err=%v", deleted, err)
				}
				tr.reaping.Wait()
				if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
					t.Fatalf("runtime directory moved or removed: %v", err)
				}
			})
		}
	}
}
