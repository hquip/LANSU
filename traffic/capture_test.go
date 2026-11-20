package traffic

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestCaptureEngineFeedsExistingSearchAndEvidence(t *testing.T) {
	t.Setenv("CAPX_AUTH", "0")
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	core, err := tr.CaptureService()
	if err != nil {
		t.Fatal(err)
	}
	if err = core.StartProxy("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	body := []byte{0, 1, 255, 128, 2}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(body)
	}))
	defer origin.Close()
	proxy, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	defer client.CloseIdleConnections()
	response, err := client.Get(origin.URL + "/evidence")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	var id string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		err = tr.db.QueryRow("SELECT id FROM exchanges WHERE url=?", origin.URL+"/evidence").Scan(&id)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	err = tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		data, err := io.ReadAll(e.Response)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, body) {
			t.Error("bound evidence bytes differ")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTruncatedCaptureStaysUnbindableAfterArchiveRestore(t *testing.T) {
	tr, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	f := newFlow("truncated.test", "GET", "/partial", nil, []byte("partial"))
	f.Truncated = true
	tr.record(f)
	archive := t.TempDir()
	if _, err = tr.ExportHosts([]string{"truncated.test"}, archive); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err = restored.ImportArchive(archive); err != nil {
		t.Fatal(err)
	}
	var id string
	if err = restored.db.QueryRow("SELECT id FROM exchanges").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err = restored.ReadEvidence(context.Background(), []string{id}, func(EvidenceExchange) error { t.Fatal("truncated content was accepted as full evidence"); return nil }); err == nil {
		t.Fatal("truncation marker lost during archive restore")
	}
}
