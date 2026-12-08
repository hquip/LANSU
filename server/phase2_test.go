package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lansu/db"
	"lansu/vulnintel"
)

func TestMaskSecret(t *testing.T) {
	if got := maskSecret(""); got != "" {
		t.Fatalf("empty mask = %q", got)
	}
	if got := maskSecret("abc"); got != "****" {
		t.Fatalf("short mask = %q", got)
	}
	if got := maskSecret("ghp_1234567890abcd"); got != "••••••••abcd" {
		t.Fatalf("long mask = %q", got)
	}
}

func TestVulnIntelErrorHint(t *testing.T) {
	if h := vulnIntelErrorHint("HTTP status 403"); !strings.Contains(h, "403") {
		t.Fatalf("unexpected 403 hint: %q", h)
	}
	if h := vulnIntelErrorHint("dial tcp: lookup services.nvd.nist.gov: no such host"); !strings.Contains(h, "DNS") {
		t.Fatalf("unexpected DNS hint: %q", h)
	}
	if h := vulnIntelErrorHint(""); h != "" {
		t.Fatalf("expected empty hint, got %q", h)
	}
}

func TestVulnIntelAutoSyncSetting(t *testing.T) {
	dsn, _, err := db.DSN()
	if errors.Is(err, db.ErrTestDSNRequired) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	set := func(key, value string) error {
		if value != "" {
			return pg.SetSetting(key, value)
		}
		_, err := pg.Exec("DELETE FROM settings WHERE key=$1", key)
		return err
	}
	for _, key := range []string{settingVulnIntelOn, settingVulnIntelFastLaneOn} {
		value, _, err := pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := set(key, value); err != nil {
				t.Error(err)
			}
		}()
	}

	m := &Manager{pg: pg, vulnintel: vulnintel.New(pg)}
	s := &Server{m: m}
	for _, tc := range []struct {
		name, auto, fast   string
		wantAuto, wantFast bool
	}{
		{name: "unset"},
		{name: "fast lane alone", fast: "true"},
		{name: "explicit off", auto: "false", fast: "true"},
		{name: "explicit opt-in", auto: "true", wantAuto: true, wantFast: true},
		{name: "fast lane disabled", auto: "true", fast: "false", wantAuto: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := set(settingVulnIntelOn, tc.auto); err != nil {
				t.Fatal(err)
			}
			if err := set(settingVulnIntelFastLaneOn, tc.fast); err != nil {
				t.Fatal(err)
			}
			if auto, fast := m.vulnIntelAutoSyncEnabled(), m.fastLaneEnabled(); auto != tc.wantAuto || fast != tc.wantFast {
				t.Errorf("scheduled sync=%v, fast lane=%v; want %v, %v", auto, fast, tc.wantAuto, tc.wantFast)
			}
			rec := httptest.NewRecorder()
			s.vulnintelStatus(rec, httptest.NewRequest(http.MethodGet, "/api/vulnintel/status", nil))
			var status struct {
				Enabled bool               `json:"enabled"`
				Config  vulnintelConfigDTO `json:"config"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("status=%d, decode error=%v", rec.Code, err)
			}
			if status.Enabled != tc.wantAuto || status.Config.Enabled != tc.wantAuto {
				t.Errorf("status enabled=%v, config enabled=%v; want %v", status.Enabled, status.Config.Enabled, tc.wantAuto)
			}
		})
	}
}

func TestPhase2HandlersRejectWithoutPG(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
	}{
		{"vulnintelStatus", s.vulnintelStatus},
		{"vulnintelSyncNow", s.vulnintelSyncNow},
		{"kbList", s.kbList},
		{"kbStats", s.kbStats},
		{"kbFacets", s.kbFacets},
		{"kbRetrievalStats", s.kbRetrievalStats},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		tc.fn(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without pg: status=%d want=503", tc.name, rec.Code)
		}
	}
}
