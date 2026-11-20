package server

import (
	"encoding/json"
	"fmt"
	"io"
	"lansu/traffic"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Test-only preview: isolated PG, ephemeral capture stores/signing key, no
// account initialization and no changes to user tasks or device routing.
func TestCaptureLinkageBrowserFixture(t *testing.T) {
	if os.Getenv("LANSU_LINKAGE_BROWSER_FIXTURE") != "1" {
		t.Skip("browser fixture is opt-in")
	}
	if !strings.Contains(os.Getenv("LANSU_PG_DSN"), "127.0.0.1:56432/") {
		t.Fatal("requires isolated fixture PostgreSQL")
	}
	s, finding, _ := trafficEvidenceServer(t)
	stored, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.m.traffic.CreateCaptureBinding(traffic.CaptureBinding{TaskID: *stored.TaskID, Platform: "browser", Device: "Local test browser", App: "Fixture"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.m.traffic.BeginCaptureAction(b.ID, "打开测试页面", "")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{\"fixture\":true}")
	}))
	defer origin.Close()
	p, _ := url.Parse(b.Address)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p)}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(origin.URL + "/example")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if _, err = s.m.traffic.FinishCaptureAction(a.ID, ""); err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("/__fixture", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "lansu_token", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		raw, _ := json.Marshal(token)
		fmt.Fprintf(w, "<!doctype html><script>localStorage.setItem('lansu_token',%s);location.replace('/function/capture/');</script>", raw)
	})
	mux.Handle("/", h)
	listener, err := net.Listen("tcp", "127.0.0.1:18791")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go server.Serve(listener)
	defer server.Close()
	fmt.Println("LANSU_LINKAGE_FIXTURE_READY http://127.0.0.1:18791/__fixture")
	marker := os.Getenv("LANSU_CAPTURE_FIXTURE_STOP_FILE")
	if marker == "" {
		marker = filepath.Join(os.TempDir(), "lansu-linkage-browser-fixture.stop")
	}
	for end := time.Now().Add(15 * time.Minute); time.Now().Before(end); {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
}
