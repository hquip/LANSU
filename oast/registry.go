package oast

import (
	"crypto/rand"
	"strings"
	"sync"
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

func newRegistry() *registry { return &registry{m: map[string]TokenRecord{}} }

func (r *registry) put(rec TokenRecord) {
	r.mu.Lock()
	r.m[rec.Token] = rec
	r.mu.Unlock()
}

func (r *registry) load(recs []TokenRecord) {
	r.mu.Lock()
	for _, rec := range recs {
		r.m[rec.Token] = rec
	}
	r.mu.Unlock()
}

func (r *registry) lookup(token string) (TokenRecord, bool) {
	r.mu.RLock()
	rec, ok := r.m[strings.ToLower(token)]
	r.mu.RUnlock()
	return rec, ok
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
