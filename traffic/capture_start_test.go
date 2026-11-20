package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestEnsureProxyCapturesWithEmptyLaunchAddress(t *testing.T) {
	tr, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	// CA/tool discovery used to initialize Capx without starting its proxy.
	if _, err := tr.CaptureService(); err != nil {
		t.Fatal(err)
	}
	if tr.ProxyAddr() != "" {
		t.Fatal("capture started before it was requested")
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if err := tr.EnsureProxy(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	proxy, err := url.Parse(tr.ProxyAddr())
	if err != nil || proxy.Hostname() != "127.0.0.1" || proxy.Port() == "0" {
		t.Fatalf("recording proxy was not ready: %q, %v", tr.ProxyAddr(), err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "captured after enabling")
	}))
	defer origin.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	defer client.CloseIdleConnections()
	response, err := client.Get(origin.URL + "/capture-start-regression")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	for deadline := time.Now().Add(3 * time.Second); ; {
		var count int
		err = tr.db.QueryRow("SELECT count(*) FROM exchanges WHERE url=?", origin.URL+"/capture-start-regression").Scan(&count)
		if err != nil || count == 1 {
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("enabled proxy forwarded the response without saving traffic")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
