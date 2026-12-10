package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndpointBudgetKeyAndRetryAfter(t *testing.T) {
	k1 := EndpointBudgetKey("openai", "https://api.example.com/v1/", "gpt-5", "sk-secret")
	k2 := EndpointBudgetKey("OPENAI", "https://api.example.com/v1", "gpt-5", "sk-secret")
	k3 := EndpointBudgetKey("openai", "https://api.example.com/v1", "gpt-5", "sk-other")
	if k1 != k2 {
		t.Fatalf("expected normalized keys to match: %s vs %s", k1, k2)
	}
	if k1 == k3 {
		t.Fatal("distinct API keys must not collide")
	}

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if got := ParseRetryAfter("3", now); got != 3*time.Second {
		t.Fatalf("delta-seconds parse = %v, want 3s", got)
	}
	if got := ParseRetryAfter("99999", now); got != maxRetryAfterCooldown {
		t.Fatalf("clamped delta = %v, want %v", got, maxRetryAfterCooldown)
	}
	future := now.Add(45 * time.Second).Format(http.TimeFormat)
	if got := ParseRetryAfter(future, now); got != 45*time.Second {
		t.Fatalf("http-date parse = %v, want 45s", got)
	}
	if got := ParseRetryAfter("invalid", now); got != 0 {
		t.Fatalf("invalid header = %v, want 0", got)
	}
}

func TestEndpointBudgetSharedCooldownAndTPMRefund(t *testing.T) {
	pool := NewEndpointBudgetPool()
	key := EndpointBudgetKey("openai", "https://example.local", "m1", "k1")

	// 429 with Retry-After should delay concurrent waiters on the same key.
	pool.ObserveResponse(key, http.StatusTooManyRequests, "0.08")
	start := time.Now()
	release, err := pool.Wait(context.Background(), key, 0, 100)
	if err != nil {
		t.Fatalf("wait failed: %v", err)
	}
	release(0)
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("expected shared cooldown delay >=50ms, got %v", elapsed)
	}

	// TPM bucket: reserve 8000 of 10000, refund down to 1000 -> second 5000 fits immediately.
	r1, err := pool.Wait(context.Background(), key, 10000, 8000)
	if err != nil {
		t.Fatalf("first tpm wait: %v", err)
	}
	r1(1000) // refunds 7000 tokens
	start = time.Now()
	r2, err := pool.Wait(context.Background(), key, 10000, 5000)
	if err != nil {
		t.Fatalf("second tpm wait: %v", err)
	}
	r2(5000)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("expected refunded tokens to avoid sleep, took %v", elapsed)
	}

	// Cancellation during cooldown must abort immediately.
	pool.ObserveResponse(key, http.StatusTooManyRequests, "5")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := pool.Wait(ctx, key, 0, 100); err == nil {
		t.Fatal("expected context deadline error during cooldown")
	}
}

func TestEndpointBudgetTransportObserves429(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "0.06")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pool := NewEndpointBudgetPool()
	tr := endpointBudgetTransport{
		base: srv.Client().Transport,
		pool: pool,
		key:  EndpointBudgetKey("openai", srv.URL, "m", "k"),
	}
	req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp1, err := tr.RoundTrip(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()

	start := time.Now()
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp2, err := tr.RoundTrip(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if elapsed := time.Since(start); elapsed < 40*time.Millisecond {
		t.Fatalf("expected second request to honor Retry-After cooldown, got %v", elapsed)
	}
}
