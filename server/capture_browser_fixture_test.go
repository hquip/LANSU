package server

import (
	"lansu/traffic"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Opt-in browser fixture uses a test-only signing key and temporary stores.
// It does not create or modify an application account or use any user database.
func TestCaptureBrowserFixture(t *testing.T) {
	if os.Getenv("LANSU_CAPTURE_BROWSER_FIXTURE") != "1" {
		t.Skip("browser fixture is opt-in")
	}
	tr, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	s, _ := basicAuthTestServer(t)
	s.m = &Manager{dir: t.TempDir(), traffic: tr}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/capture/", s.captureConsole)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "lansu_token", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/capture/?embed=1", http.StatusFound)
	})
	listener, err := net.Listen("tcp", "127.0.0.1:18791")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go server.Serve(listener)
	defer server.Close()
	marker := filepath.Join(os.TempDir(), "lansu-capture-browser-fixture.stop")
	for end := time.Now().Add(15 * time.Minute); time.Now().Before(end); {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
}
