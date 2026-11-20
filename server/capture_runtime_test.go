package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/llmrec"
	"lansu/traffic"
	"xbai/scope"
)

func TestCaptureTaskContextUsesNativeOwnership(t *testing.T) {
	legacy := llmrec.WithTaskID(context.Background(), "17")
	native := agent.WithRunInfo(legacy, agent.RunInfo{TaskID: 23, IntentID: 229})
	for _, test := range []struct {
		ctx  context.Context
		want int64
	}{{context.Background(), 0}, {legacy, 17}, {native, 23}} {
		if got := captureAgentTaskID(test.ctx); got != test.want {
			t.Fatalf("capture ownership=%d, want %d", got, test.want)
		}
	}
}

func TestCaptureStatusDistinguishesEnabledFromReady(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	s := &Server{m: &Manager{traffic: tr, trafficOn: true}}
	read := func() map[string]any {
		t.Helper()
		body, err := s.captureStatusTool().Call(context.Background(), "{}", scope.Scope{})
		if err != nil {
			t.Fatal(err)
		}
		var status map[string]any
		if err = json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	if status := read(); status["ready"] != false || status["enabled"] != true {
		t.Fatal("unstarted proxy was reported ready", status)
	}
	if err := tr.EnsureProxy(); err != nil {
		t.Fatal(err)
	}
	if status := read(); status["ready"] != true || !strings.HasPrefix(status["proxy"].(string), "http://127.0.0.1:") {
		t.Fatal("running recorder was not reported ready", status)
	}
	s.m.trafficOn = false
	if status := read(); status["ready"] != false || status["proxy"] != "" {
		t.Fatal("disabled capture exposed an egress proxy as a recorder", status)
	}
}

func isolatedCaptureSettings(t *testing.T) *db.DB {
	t.Helper()
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	previous := pg.GetBool(settingTrafficCapture, false)
	t.Cleanup(func() {
		if err := pg.SetBool(settingTrafficCapture, previous); err != nil {
			t.Error(err)
		}
		_ = pg.Close()
	})
	if err := pg.SetBool(settingTrafficCapture, false); err != nil {
		t.Fatal(err)
	}
	return pg
}

func TestCaptureToggleStartsRecorderAndRestoresOnRestart(t *testing.T) {
	_ = isolatedCaptureSettings(t)
	directory := t.TempDir()
	m, err := NewManager(directory, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if m != nil {
			_ = m.Close()
		}
	})
	if m.ProxyAddr() != "" {
		t.Fatal("capture was enabled before its switch")
	}
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "local capture regression")
	}))
	defer origin.Close()
	request := func(m *Manager, path string) {
		t.Helper()
		proxy, err := url.Parse(m.ProxyAddr())
		if err != nil || proxy.Hostname() != "127.0.0.1" {
			t.Fatalf("missing ready recorder: %q %v", m.ProxyAddr(), err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 5 * time.Second}
		defer client.CloseIdleConnections()
		response, err := client.Get(origin.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		for deadline := time.Now().Add(3 * time.Second); ; {
			var count int
			err = m.traffic.DB().QueryRow("SELECT count(*) FROM exchanges WHERE url=?", origin.URL+path).Scan(&count)
			if err != nil {
				t.Fatal(err)
			}
			if count == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("proxy request did not reach the traffic index")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	request(m, "/after-toggle")
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = NewManager(directory, "")
	if err != nil {
		t.Fatal(err)
	}
	if !m.TrafficEnabled() {
		t.Fatal("capture setting was not restored")
	}
	request(m, "/after-restart")
}

func TestCaptureEnableRejectsUnavailableListener(t *testing.T) {
	pg := isolatedCaptureSettings(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_ = m.traffic.Close()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	m.traffic, err = traffic.Open(t.TempDir(), busy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetTrafficEnabled(true); err == nil {
		t.Fatal("enabled capture without a usable listener")
	}
	if m.TrafficEnabled() || pg.GetBool(settingTrafficCapture, false) {
		t.Fatal("failed enable persisted a misleading capture setting")
	}
}
