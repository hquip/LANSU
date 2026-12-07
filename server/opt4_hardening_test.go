package server

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lansu/db"
)

func TestOpt4LoginRateLimiter(t *testing.T) {
	// 1. Reverse-proxy header trust boundary.
	rLocal := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	rLocal.RemoteAddr = "127.0.0.1:54321"
	rLocal.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
	if got := clientIPForRateLimit(rLocal); got != "198.51.100.7" {
		t.Fatalf("expected XFF first IP behind loopback proxy, got %q", got)
	}

	rPublic := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	rPublic.RemoteAddr = "203.0.113.9:44321"
	rPublic.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := clientIPForRateLimit(rPublic); got != "203.0.113.9" {
		t.Fatalf("expected direct external RemoteAddr without trusting XFF, got %q", got)
	}

	// 2. Sliding window blocks after loginRateMaxFailures and returns 429 before DB access.
	s := &Server{}
	now := time.Now()
	ip := "198.51.100.42"
	for i := 0; i < loginRateMaxFailures; i++ {
		if _, blocked := s.loginLimiterAllow(ip, now); blocked {
			t.Fatalf("should not be blocked on attempt %d", i+1)
		}
		s.loginLimiterRecordFailure(ip, now)
	}
	wait, blocked := s.loginLimiterAllow(ip, now.Add(time.Second))
	if !blocked || wait <= 0 {
		t.Fatalf("expected blocked after %d failures, got blocked=%v wait=%v", loginRateMaxFailures, blocked, wait)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"LANSU","password":"bad"}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", ip)
	rec := httptest.NewRecorder()
	s.authLogin(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 when rate limited, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// 3. Window expiry and reset unblock cleanly.
	if _, stillBlocked := s.loginLimiterAllow(ip, now.Add(loginRateWindow+time.Second)); stillBlocked {
		t.Fatalf("expected limiter to unblock after window expiry")
	}
	s.loginLimiterRecordFailure(ip, now)
	s.loginLimiterReset(ip)
	if _, stillBlocked := s.loginLimiterAllow(ip, now); stillBlocked {
		t.Fatalf("expected limiter reset to clear failures")
	}
}

func TestOpt4CORSTightening(t *testing.T) {
	t.Setenv("LANSU_CORS_ORIGINS", "")
	handler := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Untrusted cross-origin must NOT get wildcard ACAO or credentials.
	rEvil := httptest.NewRequest(http.MethodOptions, "https://agent.bai.edu.kg/api/knowledge/1", nil)
	rEvil.Host = "agent.bai.edu.kg"
	rEvil.Header.Set("Origin", "https://evil.test")
	wEvil := httptest.NewRecorder()
	handler.ServeHTTP(wEvil, rEvil)
	if wEvil.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", wEvil.Code)
	}
	if got := wEvil.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty ACAO for untrusted origin, got %q", got)
	}
	if !strings.Contains(wEvil.Header().Get("Access-Control-Allow-Methods"), "PATCH") {
		t.Fatalf("expected PATCH in Allow-Methods, got %q", wEvil.Header().Get("Access-Control-Allow-Methods"))
	}

	// Same-origin gets echoed origin + credentials.
	rSame := httptest.NewRequest(http.MethodGet, "https://agent.bai.edu.kg/api/health", nil)
	rSame.Host = "agent.bai.edu.kg"
	rSame.Header.Set("Origin", "https://agent.bai.edu.kg")
	wSame := httptest.NewRecorder()
	handler.ServeHTTP(wSame, rSame)
	if wSame.Header().Get("Access-Control-Allow-Origin") != "https://agent.bai.edu.kg" ||
		wSame.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("expected same-origin ACAO + credentials, got %v", wSame.Header())
	}

	// Explicit allowlist env var works cleanly.
	t.Setenv("LANSU_CORS_ORIGINS", "https://trusted.example, https://other.example")
	rAllowed := httptest.NewRequest(http.MethodGet, "https://agent.bai.edu.kg/api/health", nil)
	rAllowed.Host = "agent.bai.edu.kg"
	rAllowed.Header.Set("Origin", "https://trusted.example")
	wAllowed := httptest.NewRecorder()
	handler.ServeHTTP(wAllowed, rAllowed)
	if wAllowed.Header().Get("Access-Control-Allow-Origin") != "https://trusted.example" {
		t.Fatalf("expected allowlisted origin echoed, got %q", wAllowed.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestOpt4AuthEpochCache(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	m := &Manager{}
	// Seed cache with epoch 1 (no PG needed when cache is fresh).
	m.setCachedAuthEpoch(1)
	if got, err := m.getCachedAuthEpoch(context.Background()); err != nil || got != 1 {
		t.Fatalf("expected cached epoch=1, got %d err=%v", got, err)
	}
	// Fake non-nil pg pointer isn't needed if we test cache rotation directly.
	tok1, err := signJWTWithEpoch(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := signJWTWithEpoch(key, 2)
	if err != nil {
		t.Fatal(err)
	}
	c1, ok1 := parseSessionJWT(tok1, key)
	c2, ok2 := parseSessionJWT(tok2, key)
	if !ok1 || !ok2 || c1.Epoch != 1 || c2.Epoch != 2 {
		t.Fatalf("unexpected parsed epochs: %v %v", c1, c2)
	}
	m.setCachedAuthEpoch(2)
	got, err := m.getCachedAuthEpoch(context.Background())
	if err != nil || got != 2 || c1.Epoch == got || c2.Epoch != got {
		t.Fatalf("expected rotated cached epoch=2 rejecting tok1 and accepting tok2, got=%d err=%v", got, err)
	}
}

func TestOpt4GzipMiddleware(t *testing.T) {
	payload := `{"status":"ok","items":["alpha","beta","gamma","delta","epsilon"]}`
	h := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(payload))
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: ping\n\n"))
		case "/png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte{0x89, 'P', 'N', 'G'})
		case "/nocontent":
			w.WriteHeader(http.StatusNoContent)
		}
	}))

	// 1. JSON with Accept-Encoding: gzip -> compressed and decodable.
	r1 := httptest.NewRequest(http.MethodGet, "/json", nil)
	r1.Header.Set("Accept-Encoding", "gzip, deflate")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", w1.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(w1.Body)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	raw, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || string(raw) != payload {
		t.Fatalf("gunzipped mismatch: got=%q err=%v", string(raw), err)
	}

	// 2. SSE bypassed even when Accept-Encoding: gzip is set.
	r2 := httptest.NewRequest(http.MethodGet, "/sse", nil)
	r2.Header.Set("Accept-Encoding", "gzip")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Header().Get("Content-Encoding") != "" || w2.Body.String() != "data: ping\n\n" {
		t.Fatalf("SSE must bypass gzip, got enc=%q body=%q", w2.Header().Get("Content-Encoding"), w2.Body.String())
	}

	// 3. Binary image bypassed.
	r3 := httptest.NewRequest(http.MethodGet, "/png", nil)
	r3.Header.Set("Accept-Encoding", "gzip")
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Header().Get("Content-Encoding") != "" {
		t.Fatalf("binary png must bypass gzip, got %q", w3.Header().Get("Content-Encoding"))
	}

	// 4. 204 No Content bypassed.
	r4 := httptest.NewRequest(http.MethodGet, "/nocontent", nil)
	r4.Header.Set("Accept-Encoding", "gzip")
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, r4)
	if w4.Code != http.StatusNoContent || w4.Header().Get("Content-Encoding") != "" {
		t.Fatalf("204 must bypass gzip, code=%d enc=%q", w4.Code, w4.Header().Get("Content-Encoding"))
	}
}

func TestOpt4LLMRecordRetentionResolution(t *testing.T) {
	if d, on, ok := resolveLLMRecordRetentionDays(""); !ok || !on || d != defaultLLMRecordRetentionDays {
		t.Fatalf("empty env should default to %d days, got d=%d on=%v ok=%v", defaultLLMRecordRetentionDays, d, on, ok)
	}
	if d, on, ok := resolveLLMRecordRetentionDays("0"); !ok || on || d != 0 {
		t.Fatalf("0 should disable retention cleanly, got d=%d on=%v ok=%v", d, on, ok)
	}
	if d, on, ok := resolveLLMRecordRetentionDays("90"); !ok || !on || d != 90 {
		t.Fatalf("90 should enable 90-day retention, got d=%d on=%v ok=%v", d, on, ok)
	}
	if _, _, ok := resolveLLMRecordRetentionDays("-5"); ok {
		t.Fatalf("negative value must be rejected")
	}
}

func TestOpt4TaskKBBriefingHelpers(t *testing.T) {
	q, vcs := buildTaskKBBriefingQuery(
		"审计 Nacos 控制台与订单权限边界",
		"发现越权与组件漏洞",
		[]goalSpec{
			{Text: "核查 IDOR 水平越权", VulnClass: "IDOR"},
			{Text: "核查重复类", VulnClass: "idor"},
			{Text: "核查 Nacos 未授权", VulnClass: "auth_bypass"},
		},
	)
	if !strings.Contains(q, "Nacos") || len(vcs) != 2 || vcs[0] != "idor" || vcs[1] != "auth_bypass" {
		t.Fatalf("unexpected briefing query/vcs: q=%q vcs=%v", q, vcs)
	}

	hint := formatTaskKBBriefingHint([]*db.KBSearchHit{
		{KBEntry: &db.KBEntry{ID: 12, Layer: "weakness", Title: "Nacos 未授权与默认密钥", Description: "检查控制台 API 权限与默认配置"}},
	})
	if !strings.HasPrefix(hint, kbBriefingHintPrefix) || !strings.Contains(hint, "#12") || !strings.Contains(hint, "kb_get") {
		t.Fatalf("unexpected briefing hint: %s", hint)
	}
}
