package proxy

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// MapRule implements Charles/Fiddler-style Map Local (mock response without
// hitting upstream) and Map Remote (transparent scheme/host/path rewriting).
type MapRule struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitempty"`
	Enabled      bool   `json:"enabled"`
	Kind         string `json:"kind"` // "local" | "remote"
	MatchHost    string `json:"match_host,omitempty"`
	MatchPath    string `json:"match_path,omitempty"`
	Status       int    `json:"status,omitempty"`
	ContentType  string `json:"content_type,omitempty"`
	Body         string `json:"body,omitempty"`
	FilePath     string `json:"file_path,omitempty"`
	TargetScheme string `json:"target_scheme,omitempty"`
	TargetHost   string `json:"target_host,omitempty"`
	TargetPrefix string `json:"target_prefix,omitempty"`
	Hits         int64  `json:"hits"`
}

type MapRuleSet struct {
	mu       sync.RWMutex
	rules    []*MapRule
	seq      atomic.Uint64
	onChange func()
}

func newMapRuleSet() *MapRuleSet { return &MapRuleSet{} }

func (ms *MapRuleSet) notify() {
	if ms.onChange != nil {
		ms.onChange()
	}
}

func (ms *MapRuleSet) List() []*MapRule {
	if ms == nil {
		return nil
	}
	ms.mu.RLock()
	defer ms.mu.RUnlock()
	out := make([]*MapRule, 0, len(ms.rules))
	for _, r := range ms.rules {
		cp := *r
		cp.Hits = atomic.LoadInt64(&r.Hits)
		out = append(out, &cp)
	}
	return out
}

func (ms *MapRuleSet) Add(r *MapRule) (*MapRule, error) {
	if r == nil {
		return nil, fmt.Errorf("nil map rule")
	}
	r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
	if r.Kind != "local" && r.Kind != "remote" {
		return nil, fmt.Errorf("kind must be local or remote")
	}
	r.MatchHost = strings.TrimSpace(r.MatchHost)
	r.MatchPath = strings.TrimSpace(r.MatchPath)
	if r.MatchHost == "" && r.MatchPath == "" {
		return nil, fmt.Errorf("match_host or match_path required")
	}
	if r.Kind == "remote" && strings.TrimSpace(r.TargetHost) == "" {
		return nil, fmt.Errorf("target_host required for map remote")
	}
	if r.Kind == "local" && r.Status <= 0 {
		r.Status = http.StatusOK
	}
	if r.Kind == "local" && strings.TrimSpace(r.ContentType) == "" {
		r.ContentType = "application/json; charset=utf-8"
	}
	ms.mu.Lock()
	if r.ID == "" {
		r.ID = fmt.Sprintf("map-%d", ms.seq.Add(1))
	}
	cp := *r
	updated := false
	for i, existing := range ms.rules {
		if existing.ID == cp.ID {
			ms.rules[i] = &cp
			updated = true
			break
		}
	}
	if !updated {
		ms.rules = append(ms.rules, &cp)
	}
	ms.mu.Unlock()
	ms.notify()
	res := cp
	return &res, nil
}

func (ms *MapRuleSet) Delete(id string) bool {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	for i, r := range ms.rules {
		if r.ID == id {
			ms.rules = append(ms.rules[:i], ms.rules[i+1:]...)
			go ms.notify()
			return true
		}
	}
	return false
}

func (ms *MapRuleSet) restore(rules []*MapRule) {
	ms.mu.Lock()
	ms.rules = nil
	var maxID uint64
	for _, r := range rules {
		if r == nil {
			continue
		}
		cp := *r
		ms.rules = append(ms.rules, &cp)
		var n uint64
		if _, err := fmt.Sscanf(cp.ID, "map-%d", &n); err == nil && n > maxID {
			maxID = n
		}
	}
	if maxID > ms.seq.Load() {
		ms.seq.Store(maxID)
	}
	ms.mu.Unlock()
}

func mapRuleMatches(r *MapRule, req *http.Request) bool {
	if r == nil || !r.Enabled || req == nil {
		return false
	}
	if r.MatchHost != "" {
		h := strings.ToLower(stripPort(req.Host))
		if h == "" && req.URL != nil {
			h = strings.ToLower(stripPort(req.URL.Host))
		}
		mh := strings.ToLower(stripPort(r.MatchHost))
		if h != mh && !strings.HasSuffix(h, "."+mh) {
			return false
		}
	}
	if r.MatchPath != "" {
		p := "/"
		if req.URL != nil {
			p = req.URL.RequestURI()
		}
		if !strings.HasPrefix(p, r.MatchPath) && !strings.Contains(p, r.MatchPath) {
			return false
		}
	}
	return true
}

// applyRemote rewrites scheme/host/path for matching Map Remote rules.
func (ms *MapRuleSet) applyRemote(req *http.Request) bool {
	if ms == nil || req == nil {
		return false
	}
	ms.mu.RLock()
	var hit *MapRule
	for _, r := range ms.rules {
		if r.Kind == "remote" && mapRuleMatches(r, req) {
			hit = r
			break
		}
	}
	ms.mu.RUnlock()
	if hit == nil {
		return false
	}
	atomic.AddInt64(&hit.Hits, 1)
	if s := strings.ToLower(strings.TrimSpace(hit.TargetScheme)); s == "http" || s == "https" {
		req.URL.Scheme = s
	}
	if th := strings.TrimSpace(hit.TargetHost); th != "" {
		req.URL.Host = th
		req.Host = th
	}
	if hit.TargetPrefix != "" && hit.MatchPath != "" && strings.HasPrefix(req.URL.Path, hit.MatchPath) {
		req.URL.Path = hit.TargetPrefix + strings.TrimPrefix(req.URL.Path, hit.MatchPath)
	}
	return true
}

// matchLocal builds a synthetic *http.Response when a Map Local rule matches.
func (ms *MapRuleSet) matchLocal(req *http.Request) *http.Response {
	if ms == nil || req == nil {
		return nil
	}
	ms.mu.RLock()
	var hit *MapRule
	for _, r := range ms.rules {
		if r.Kind == "local" && mapRuleMatches(r, req) {
			hit = r
			break
		}
	}
	ms.mu.RUnlock()
	if hit == nil {
		return nil
	}
	atomic.AddInt64(&hit.Hits, 1)
	body := hit.Body
	if fp := strings.TrimSpace(hit.FilePath); fp != "" {
		if data, err := os.ReadFile(fp); err == nil {
			body = string(data)
		}
	}
	status := hit.Status
	if status <= 0 {
		status = http.StatusOK
	}
	ct := hit.ContentType
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	hdr := make(http.Header)
	hdr.Set("Content-Type", ct)
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	hdr.Set("X-Capx-Map-Local", hit.ID)
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
