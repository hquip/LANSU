package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRequireAuthProtectsAuthRequests(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Unauthenticated access to /api/auth/requests* MUST be rejected with 401.
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/api/auth/requests"},
		{http.MethodPost, "/api/auth/requests/1/cancel"},
		{http.MethodPost, "/api/auth/requests/1/verify"},
	} {
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without JWT: got %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Explicit public auth endpoints remain reachable.
	for _, path := range []string{"/api/auth/status", "/api/health", "/api/basic-auth/check"} {
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d, want 200", path, rec.Code)
		}
	}
}

func TestLoginLimiterEvictionPreservesBlockedIP(t *testing.T) {
	s := &Server{}
	now := time.Now()
	victimIP := "198.51.100.77"
	for i := 0; i < loginRateMaxFailures; i++ {
		s.loginLimiterRecordFailure(victimIP, now)
	}
	if _, blocked := s.loginLimiterAllow(victimIP, now.Add(time.Second)); !blocked {
		t.Fatal("expected victimIP to be blocked before flood")
	}
	// Flood > loginRateMaxTrackedIPs distinct spoofed IPs (1 failure each).
	for i := 0; i < loginRateMaxTrackedIPs+50; i++ {
		s.loginLimiterRecordFailure("203.0.113."+string(rune('a'+(i%26)))+":"+time.Duration(i).String(), now.Add(time.Second))
	}
	if _, blocked := s.loginLimiterAllow(victimIP, now.Add(2*time.Second)); !blocked {
		t.Fatal("blocked IP must NOT be evicted by spoofed single-attempt flood")
	}
}

func TestValidateGitRemoteURLAndBranch(t *testing.T) {
	badURLs := []string{
		"",
		"--upload-pack=id",
		"-oProxyCommand=id",
		"ext::sh -c id",
		"file:///etc/passwd",
		"https://example.com/repo.git --evil",
	}
	for _, u := range badURLs {
		if err := validateGitRemoteURL(u); err == nil {
			t.Fatalf("expected error for dangerous git URL %q", u)
		}
	}
	goodURLs := []string{
		"https://github.com/org/repo.git",
		"http://git.internal.local/team/app.git",
		"ssh://git@github.com/org/repo.git",
		"git@github.com:org/repo.git",
	}
	for _, u := range goodURLs {
		if err := validateGitRemoteURL(u); err != nil {
			t.Fatalf("unexpected error for valid git URL %q: %v", u, err)
		}
	}

	for _, badBranch := range []string{"--upload-pack=id", "-v", "main..evil", "feat@{0}", "a b", "bad\\branch"} {
		if err := validateGitBranchName(badBranch); err == nil {
			t.Fatalf("expected error for dangerous branch %q", badBranch)
		}
	}
	for _, goodBranch := range []string{"", "main", "release/v1.2.3", "feat_auth-2"} {
		if err := validateGitBranchName(goodBranch); err != nil {
			t.Fatalf("unexpected error for valid branch %q: %v", goodBranch, err)
		}
	}
}

func TestSameURLOrigin(t *testing.T) {
	if !sameURLOrigin("https://api.example.com/v1/models", "https://api.example.com/anthropic") {
		t.Fatal("expected matching scheme+host to pass")
	}
	if sameURLOrigin("https://evil.example.com/v1", "https://api.example.com/v1") {
		t.Fatal("expected different host to be rejected")
	}
	if sameURLOrigin("https://evil.example.com/v1", "") {
		t.Fatal("expected custom URL against empty stored profile URL to be rejected")
	}
	if sameURLOrigin("http://api.example.com/v1", "https://api.example.com/v1") {
		t.Fatal("expected scheme downgrade to be rejected")
	}
}

func TestDialHTTPConnectRejectsCRLF(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	for _, target := range []string{
		"example.com:443\r\nX-Injected: yes",
		"example.com:443\nHost: evil.com",
		"example.com:443 HTTP/1.1",
		"",
	} {
		if _, err := dialHTTPConnect(context.Background(), u, target); err == nil {
			t.Fatalf("expected dialHTTPConnect to reject %q", target)
		}
	}
}

func TestLogSinkConcurrentUnsubscribeNoPanic(t *testing.T) {
	sink := &logSinkT{cap: 64, subs: map[chan LogLine]struct{}{}}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			sink.add(LogLine{Level: "info", Text: "concurrent log"})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			_, unsub := sink.subscribe()
			unsub()
		}
	}()
	wg.Wait()
}

func TestAutoDeferredDomainToolsIncluded(t *testing.T) {
	got := map[string]bool{}
	for _, name := range autoDeferredDomainToolNames("worker") {
		got[name] = true
	}
	for _, want := range []string{
		"import_api_contract",
		"analyze_storage_bucket",
		"analyze_cloud_credentials",
		"analyze_controlplane_exposure",
	} {
		if !got[want] {
			t.Fatalf("expected %q in autoDeferredDomainToolNames(worker)", want)
		}
	}
	// High-frequency core vuln-intel lookups stay inline (CoreAlwaysVisibleTools),
	// never withheld behind SearchExtraTools.
	for _, inline := range []string{"search_vulns", "search_recent_critical", "get_vuln", "get_poc"} {
		if got[inline] {
			t.Fatalf("core tool %q must NOT be deferred by autoDeferredDomainToolNames(worker)", inline)
		}
	}
}

func TestSecretMaskingAndRestoreForMCPAndUpdateProxy(t *testing.T) {
	orig := json.RawMessage(`{"API_KEY":"sk-live-123456","AUTHORIZATION":"Bearer secret-tok","LOG_LEVEL":"info"}`)
	masked := maskMCPJSONMap(orig)
	var m map[string]string
	if err := json.Unmarshal(masked, &m); err != nil {
		t.Fatalf("unmarshal masked: %v", err)
	}
	if m["API_KEY"] == "sk-live-123456" || m["AUTHORIZATION"] == "Bearer secret-tok" {
		t.Fatalf("sensitive MCP env leaked: %+v", m)
	}
	if m["LOG_LEVEL"] != "info" {
		t.Fatalf("non-sensitive env altered: %+v", m)
	}
	restored := restoreMaskedMCPJSONMap(masked, orig)
	var r map[string]string
	_ = json.Unmarshal(restored, &r)
	if r["API_KEY"] != "sk-live-123456" || r["AUTHORIZATION"] != "Bearer secret-tok" {
		t.Fatalf("masked placeholder failed to restore stored secret: %+v", r)
	}

	origProxy := "http://alice:super-secret@proxy.internal:8080"
	maskedProxy := maskProxyPassword(origProxy)
	if strings.Contains(maskedProxy, "super-secret") {
		t.Fatalf("proxy password leaked: %q", maskedProxy)
	}
	if got := restoreMaskedProxyPassword(maskedProxy, origProxy); got != origProxy {
		t.Fatalf("restoreMaskedProxyPassword = %q, want %q", got, origProxy)
	}
}

func TestSSRFBlocksCGNATAndIPv6Metadata(t *testing.T) {
	for _, rawIP := range []string{"100.100.100.200", "100.64.0.1", "fd00:ec2::254", "::ffff:100.100.100.200", "::ffff:169.254.169.254"} {
		ip := net.ParseIP(rawIP)
		if ip == nil {
			t.Fatalf("parse IP %q failed", rawIP)
		}
		if !isBlockedIP(ip) {
			t.Fatalf("isBlockedIP did not block %s", rawIP)
		}
		if !probeIsBlockedDialIP(ip) {
			t.Fatalf("probeIsBlockedDialIP did not block %s", rawIP)
		}
		if !repeaterIsBlockedDialIP(ip) {
			t.Fatalf("repeaterIsBlockedDialIP did not block %s", rawIP)
		}
	}
}

func TestHarness2CanaryRollsBackOnFalsePositives(t *testing.T) {
	s := newHarness2TestServer(t)
	now := time.Now().UTC()
	saved, err := s.saveHarness2Plugin(Harness2Plugin{
		Name:      "canary-fp-test-plugin",
		Scope:     harness2ScopeDomain,
		DomainTag: "nextjs",
		Kind:      harness2KindToolGuidanceInject,
		Agents:    []string{"worker"},
		Message:   "测试灰度误报插件",
		Enabled:   true,
		Canary: &PromptCanaryState{
			Status:     "observing",
			AppliedAt:  now.Add(-time.Minute),
			WindowRuns: 6,
		},
	})
	if err != nil {
		t.Fatalf("saveHarness2Plugin: %v", err)
	}
	s.observeHarness2CanaryFinding(42, "false_positive")
	s.observeHarness2CanaryFinding(42, "false_positive")
	plugins, err := s.listHarness2Plugins("", "")
	if err != nil {
		t.Fatalf("listHarness2Plugins: %v", err)
	}
	for _, p := range plugins {
		if p.ID == saved.ID {
			if p.Enabled || p.Canary == nil || p.Canary.Status != "rolled_back" {
				t.Fatalf("expected plugin to be auto-disabled and rolled_back after 2 FPs, got enabled=%v canary=%+v", p.Enabled, p.Canary)
			}
			return
		}
	}
	t.Fatalf("plugin %s not found", saved.ID)
}
