package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxRetryAfterCooldown     = 5 * time.Minute
	default429Cooldown        = 2 * time.Second
	maxDefault429Cooldown     = 30 * time.Second
	default429DecayWindow     = 60 * time.Second
	defaultEstimatedReqTokens = 512
)

type endpointBudgetState struct {
	cooldownUntil   time.Time
	last429At       time.Time
	consecutive429s int
	tokens          float64
	updated         time.Time
	limit           int
}

// EndpointBudgetPool coordinates shared per-endpoint 429/503 Retry-After
// cooldowns and optional local TPM (tokens-per-minute) token buckets across
// concurrent providers/workers sharing the same (format, baseURL, model, apiKey).
type EndpointBudgetPool struct {
	mu    sync.Mutex
	items map[string]*endpointBudgetState
	nowFn func() time.Time
}

// NewEndpointBudgetPool constructs an isolated pool (primarily for testing).
func NewEndpointBudgetPool() *EndpointBudgetPool {
	return &EndpointBudgetPool{
		items: make(map[string]*endpointBudgetState),
		nowFn: time.Now,
	}
}

var defaultEndpointBudgetPool = NewEndpointBudgetPool()

// DefaultEndpointBudgetPool returns the process-wide shared endpoint budget pool.
func DefaultEndpointBudgetPool() *EndpointBudgetPool {
	return defaultEndpointBudgetPool
}

// EndpointBudgetKey hashes endpoint identity without exposing credentials.
func EndpointBudgetKey(format, baseURL, model, apiKey string) string {
	normURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	h := sha256.New()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(format))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(normURL))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(model)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(apiKey)))
	return hex.EncodeToString(h.Sum(nil))
}

// ParseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date),
// clamping to [0, maxRetryAfterCooldown].
func ParseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(secs) && !math.IsInf(secs, 0) {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs * float64(time.Second))
		if d > maxRetryAfterCooldown {
			return maxRetryAfterCooldown
		}
		return d
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfterCooldown {
			return maxRetryAfterCooldown
		}
		return d
	}
	return 0
}

func (p *EndpointBudgetPool) now() time.Time {
	if p != nil && p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *EndpointBudgetPool) stateLocked(key string) *endpointBudgetState {
	st := p.items[key]
	if st == nil {
		st = &endpointBudgetState{updated: p.now()}
		p.items[key] = st
	}
	return st
}

// ObserveResponse records upstream 429/503 Retry-After cooldown so concurrent
// callers on the same endpoint pause together instead of amplifying rate-limit storms.
func (p *EndpointBudgetPool) ObserveResponse(key string, status int, retryAfterHeader string) {
	if p == nil || key == "" || (status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable) {
		return
	}
	now := p.now()
	explicitWait := ParseRetryAfter(retryAfterHeader, now)
	p.mu.Lock()
	st := p.stateLocked(key)
	wait := explicitWait
	if status == http.StatusTooManyRequests {
		if st.last429At.IsZero() || now.Sub(st.last429At) > default429DecayWindow {
			st.consecutive429s = 1
		} else {
			st.consecutive429s++
		}
		st.last429At = now
		if wait <= 0 {
			shift := st.consecutive429s - 1
			if shift > 4 {
				shift = 4
			}
			wait = min(default429Cooldown<<shift, maxDefault429Cooldown)
		}
	}
	if wait > 0 {
		until := now.Add(wait)
		if until.After(st.cooldownUntil) {
			st.cooldownUntil = until
		}
	}
	p.mu.Unlock()
}

// Wait pauses for any active shared cooldown and (when tpm > 0) reserves
// estimatedTokens from the endpoint's local token bucket. The returned release
// callback optionally credits back unused tokens when actualTokens < estimated.
func (p *EndpointBudgetPool) Wait(ctx context.Context, key string, tpm int, estimatedTokens int) (func(actualTokens int), error) {
	noop := func(int) {}
	if p == nil || key == "" {
		return noop, nil
	}
	if err := p.waitCooldown(ctx, key); err != nil {
		return noop, err
	}
	if tpm <= 0 {
		return noop, nil
	}
	if estimatedTokens <= 0 {
		estimatedTokens = defaultEstimatedReqTokens
	}

	p.mu.Lock()
	st := p.stateLocked(key)
	now := p.now()
	if st.limit != tpm {
		st.limit = tpm
		st.tokens = float64(tpm)
		st.updated = now
	}
	if elapsed := now.Sub(st.updated); elapsed > 0 {
		st.tokens = math.Min(float64(tpm), st.tokens+elapsed.Seconds()*float64(tpm)/60.0)
		st.updated = now
	}
	reservation := float64(min(tpm, max(1, estimatedTokens)))
	st.tokens -= reservation
	var sleepDur time.Duration
	if st.tokens < 0 {
		sleepDur = time.Duration((-st.tokens / float64(tpm)) * 60.0 * float64(time.Second))
	}
	p.mu.Unlock()

	if sleepDur > 0 {
		if err := sleepWithContext(ctx, sleepDur); err != nil {
			p.mu.Lock()
			if cur := p.items[key]; cur != nil && cur.limit == tpm {
				cur.tokens = math.Min(float64(tpm), cur.tokens+reservation)
			}
			p.mu.Unlock()
			return noop, err
		}
	}
	if err := p.waitCooldown(ctx, key); err != nil {
		p.mu.Lock()
		if cur := p.items[key]; cur != nil && cur.limit == tpm {
			cur.tokens = math.Min(float64(tpm), cur.tokens+reservation)
		}
		p.mu.Unlock()
		return noop, err
	}

	var once sync.Once
	return func(actualTokens int) {
		once.Do(func() {
			var refund float64
			switch {
			case actualTokens < 0:
				// Explicit full refund (e.g. network error or upstream 429/5xx
				// rejected before token consumption).
				refund = reservation
			case actualTokens == 0 || float64(actualTokens) >= reservation:
				return
			default:
				refund = reservation - float64(actualTokens)
			}
			p.mu.Lock()
			if cur := p.items[key]; cur != nil && cur.limit == tpm {
				cur.tokens = math.Min(float64(tpm), cur.tokens+refund)
			}
			p.mu.Unlock()
		})
	}, nil
}

func (p *EndpointBudgetPool) waitCooldown(ctx context.Context, key string) error {
	for {
		p.mu.Lock()
		var rem time.Duration
		if st := p.items[key]; st != nil {
			rem = st.cooldownUntil.Sub(p.now())
		}
		p.mu.Unlock()
		if rem <= 0 {
			return ctx.Err()
		}
		if err := sleepWithContext(ctx, rem); err != nil {
			return err
		}
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func resolveEndpointTPM(configured int) int {
	if configured > 0 {
		return configured
	}
	if raw := strings.TrimSpace(os.Getenv("LANSU_ENDPOINT_TPM")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

type endpointBudgetTransport struct {
	base http.RoundTripper
	pool *EndpointBudgetPool
	key  string
	tpm  int
}

func (t endpointBudgetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	est := defaultEstimatedReqTokens
	if req != nil && req.ContentLength > 0 {
		est = int(req.ContentLength/4) + 256
	}
	release, err := t.pool.Wait(req.Context(), t.key, t.tpm, est)
	if err != nil {
		return nil, err
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		// Network failure before response: refund the unused reservation.
		release(-1)
		return nil, err
	}
	if resp != nil {
		t.pool.ObserveResponse(t.key, resp.StatusCode, resp.Header.Get("Retry-After"))
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			release(-1)
			return resp, nil
		}
	}
	release(0)
	return resp, nil
}
