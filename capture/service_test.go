package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedConsoleAuthPrefixAndCompleteBinaryCapture(t *testing.T) {
	events := make(chan *Transaction, 4)
	root := t.TempDir()
	service, err := Open(root, func(tx *Transaction) { events <- tx })
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	handler := service.Handler("/capture")
	page := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://platform.local/capture/", nil)
	handler.ServeHTTP(page, req)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "lansu-host.js") || !strings.Contains(page.Body.String(), "lansu-capture-mount") {
		t.Fatal("full console mount missing")
	}
	for _, cookie := range page.Header().Values("Set-Cookie") {
		if strings.Contains(cookie, "capx_token") {
			t.Fatal("internal capture token leaked")
		}
	}
	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest("GET", "http://platform.local/capture/health", nil))
	if health.Code != 200 {
		t.Fatal(health.Code)
	}
	foreign := httptest.NewRecorder()
	req = httptest.NewRequest("POST", "http://platform.local/capture/api/policy", strings.NewReader("{}"))
	req.Header.Set("Origin", "https://foreign.invalid")
	handler.ServeHTTP(foreign, req)
	if foreign.Code != 403 {
		t.Fatal("foreign capture origin accepted")
	}
	if err = service.StartProxy("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	_, address := service.ProxyStatus()
	proxy, _ := url.Parse("http://" + address)
	payload := []byte{0, 255, 1, 128, 13, 10, 42}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Equal(body, payload) {
			t.Error("request bytes changed")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(payload)
	}))
	defer origin.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	defer client.CloseIdleConnections()
	response, err := client.Post(origin.URL+"/binary", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if !bytes.Equal(body, payload) {
		t.Fatal("response bytes changed")
	}
	select {
	case tx := <-events:
		raw := tx.RespRawBytes
		if len(raw) == 0 {
			raw = []byte(tx.RespRaw)
		}
		if !bytes.Contains(raw, payload) {
			t.Fatal("capture lost binary response")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("complete transaction not observed")
	}
	value, err := service.engine.CallTool(context.Background(), "capx_proxy_status", json.RawMessage("{}"))
	if err != nil || value == nil {
		t.Fatalf("in-process tool failed: %v", err)
	}
}
