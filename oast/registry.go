package oast

import (
	"crypto/rand"
	"strings"
	"sync"
	"time"
)

// tokenAlphabet is lowercase alphanumeric so a token is a valid DNS label and
// case-folds cleanly across resolvers.
const tokenAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// tokenLen is long enough that an arbitrary internet scan cannot guess a live
// token and inject a forged callback into some task's exploration graph.
const tokenLen = 16

// newToken returns a fresh random correlation label.
func newToken() string {
	b := make([]byte, tokenLen)
	if _, err := rand.Read(b); err != nil {
		// rand.Read never fails on supported platforms; fall back defensively.
		for i := range b {
			b[i] = tokenAlphabet[0]
		}
		return string(b)
	}
	for i := range b {
		b[i] = tokenAlphabet[int(b[i])%len(tokenAlphabet)]
	}
	return string(b)
}

// registry is an in-memory index of live tokens for O(1) match of an inbound
// host/label against a known correlation id. It is the authoritative hot path;
// the Store is the durable copy loaded on startup and written on issue.
type registry struct {
	mu sync.RWMutex
	m  map[string]TokenRecord
}

const maxRegistryTokens = 50000

func newRegistry() *registry { return &registry{m: map[string]TokenRecord{}} }

func (r *registry) pruneLocked(now time.Time) {
	for k, rec := range r.m {
		if rec.ExpiresAt != nil && now.After(*rec.ExpiresAt) {
			delete(r.m, k)
		}
	}
	if len(r.m) <= maxRegistryTokens {
		return
	}
	// Evict oldest tokens if still over hard cap.
	excess := len(r.m) - maxRegistryTokens
	for excess > 0 {
		var oldestKey string
		var oldestAt time.Time
		first := true
		for k, rec := range r.m {
			if first || rec.CreatedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = rec.CreatedAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(r.m, oldestKey)
		excess--
	}
}

func (r *registry) put(rec TokenRecord) {
	r.mu.Lock()
	r.m[rec.Token] = rec
	if len(r.m) > maxRegistryTokens || len(r.m)%512 == 0 {
		r.pruneLocked(time.Now())
	}
	r.mu.Unlock()
}

func (r *registry) load(recs []TokenRecord) {
	now := time.Now()
	r.mu.Lock()
	for _, rec := range recs {
		if rec.ExpiresAt != nil && now.After(*rec.ExpiresAt) {
			continue
		}
		r.m[rec.Token] = rec
	}
	if len(r.m) > maxRegistryTokens {
		r.pruneLocked(now)
	}
	r.mu.Unlock()
}

func (r *registry) lookup(token string) (TokenRecord, bool) {
	key := strings.ToLower(token)
	r.mu.RLock()
	rec, ok := r.m[key]
	r.mu.RUnlock()
	if !ok {
		return TokenRecord{}, false
	}
	// An expired token must stop matching and be evicted from the live index
	// so long-running processes do not retain expired entries forever.
	if rec.ExpiresAt != nil && time.Now().After(*rec.ExpiresAt) {
		r.mu.Lock()
		if cur, still := r.m[key]; still && cur.ExpiresAt != nil && time.Now().After(*cur.ExpiresAt) {
			delete(r.m, key)
		}
		r.mu.Unlock()
		return TokenRecord{}, false
	}
	return rec, true
}

// matchHost scans the dot-separated labels of host for any known token. Tokens
// are matched on whole-label boundaries so a token never matches a substring of
// an unrelated name.
func (r *registry) matchHost(host string) (TokenRecord, bool) {
	for _, label := range strings.Split(host, ".") {
		if rec, ok := r.lookup(label); ok {
			return rec, true
		}
	}
	return TokenRecord{}, false
}
