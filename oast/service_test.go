package oast

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeStore struct {
	mu           sync.Mutex
	tokens       []TokenRecord
	interactions []InteractionRecord
	nextTok      int64
	nextInt      int64
}

func (f *fakeStore) InsertOASTToken(_ context.Context, rec TokenRecord) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextTok++
	rec.ID = f.nextTok
	f.tokens = append(f.tokens, rec)
	return rec.ID, nil
}

func (f *fakeStore) ActiveOASTTokens(context.Context) ([]TokenRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]TokenRecord(nil), f.tokens...), nil
}

func (f *fakeStore) InsertOASTInteraction(_ context.Context, rec InteractionRecord) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextInt++
	rec.ID = f.nextInt
	f.interactions = append(f.interactions, rec)
	return rec.ID, nil
}

func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.interactions)
}

func newTestService(t *testing.T) (*Service, *fakeStore) {
	t.Helper()
	store := &fakeStore{}
	svc := New(Config{Enabled: true, Domain: "oast.lansu.local", PublicIP: "127.0.0.1"}, store)
	return svc, store
}

func TestIssueBindsTokenAndCallback(t *testing.T) {
	svc, store := newTestService(t)
	rec, cb, err := svc.Issue(context.Background(), IssueRequest{TaskID: 7, ExplorationID: 7, IntentID: 42, VulnClass: "blind_ssrf"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID == 0 || len(rec.Token) != tokenLen {
		t.Fatalf("bad token record: %+v", rec)
	}
	if len(store.tokens) != 1 || store.tokens[0].IntentID != 42 {
		t.Fatalf("token not persisted with intent: %+v", store.tokens)
	}
	if cb.Domain != rec.Token+".oast.lansu.local" {
		t.Fatalf("unexpected callback domain: %q", cb.Domain)
	}
	if _, ok := svc.reg.lookup(rec.Token); !ok {
		t.Fatal("token not in live registry")
	}
}

func TestHTTPRecordsMatchedAndFiresSink(t *testing.T) {
	svc, store := newTestService(t)
	rec, _, _ := svc.Issue(context.Background(), IssueRequest{TaskID: 1, ExplorationID: 1, IntentID: 2, VulnClass: "blind_rce"})

	var mu sync.Mutex
	var sunk []TokenRecord
	svc.SetSink(func(_ context.Context, tok TokenRecord, _ InteractionRecord) {
		mu.Lock()
		sunk = append(sunk, tok)
		mu.Unlock()
	})

	r := httptest.NewRequest(http.MethodGet, "/exfil?x=1", nil)
	r.Host = rec.Token + ".oast.lansu.local"
	w := httptest.NewRecorder()
	svc.handleHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if store.count() != 1 {
		t.Fatalf("interaction not recorded: %d", store.count())
	}
	if store.interactions[0].TokenID != rec.ID || store.interactions[0].Protocol != "http" {
		t.Fatalf("bad interaction: %+v", store.interactions[0])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sunk) != 1 {
		t.Fatalf("sink fired %d times", len(sunk))
	}
}

func TestHTTPPathFallbackMatches(t *testing.T) {
	svc, store := newTestService(t)
	rec, _, _ := svc.Issue(context.Background(), IssueRequest{TaskID: 1, ExplorationID: 1})

	r := httptest.NewRequest(http.MethodPost, "/"+rec.Token+"/cb", nil)
	r.Host = "1.2.3.4" // no wildcard DNS: token carried in the path
	w := httptest.NewRecorder()
	svc.handleHTTP(w, r)

	if store.count() != 1 || store.interactions[0].TokenID != rec.ID {
		t.Fatalf("path fallback did not match: %+v", store.interactions)
	}
}

func TestHTTPDropsOutOfScopeUnmatched(t *testing.T) {
	svc, store := newTestService(t)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "example.com"
	w := httptest.NewRecorder()
	svc.handleHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
	if store.count() != 0 {
		t.Fatal("out-of-scope interaction should not be recorded")
	}
}

type fakeDNSWriter struct{ msg *dns.Msg }

func (f *fakeDNSWriter) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (f *fakeDNSWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(9, 9, 9, 9), Port: 5000}
}
func (f *fakeDNSWriter) WriteMsg(m *dns.Msg) error { f.msg = m; return nil }
func (f *fakeDNSWriter) Write([]byte) (int, error) { return 0, nil }
func (f *fakeDNSWriter) Close() error              { return nil }
func (f *fakeDNSWriter) TsigStatus() error         { return nil }
func (f *fakeDNSWriter) TsigTimersOnly(bool)       {}
func (f *fakeDNSWriter) Hijack()                   {}

func TestDNSRecordsMatchedAndAnswers(t *testing.T) {
	svc, store := newTestService(t)
	rec, _, _ := svc.Issue(context.Background(), IssueRequest{TaskID: 1, ExplorationID: 1, IntentID: 3, VulnClass: "jndi"})

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn("x."+rec.Token+".oast.lansu.local"), dns.TypeA)
	w := &fakeDNSWriter{}
	svc.handleDNS(w, req)

	if store.count() != 1 || store.interactions[0].Protocol != "dns" || store.interactions[0].TokenID != rec.ID {
		t.Fatalf("dns interaction not recorded: %+v", store.interactions)
	}
	if w.msg == nil || len(w.msg.Answer) != 1 {
		t.Fatalf("expected one A answer, got %+v", w.msg)
	}
	if a, ok := w.msg.Answer[0].(*dns.A); !ok || a.A.String() != "127.0.0.1" {
		t.Fatalf("bad A answer: %+v", w.msg.Answer[0])
	}
}

func TestDNSDropsOutOfScope(t *testing.T) {
	svc, store := newTestService(t)
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
	w := &fakeDNSWriter{}
	svc.handleDNS(w, req)
	if store.count() != 0 {
		t.Fatal("out-of-scope dns query should not be recorded")
	}
}

func TestMatchSkipsExpiredToken(t *testing.T) {
	svc, _ := newTestService(t)
	past := time.Now().Add(-time.Minute)
	svc.reg.put(TokenRecord{ID: 1, Token: "expiredtoken0001", ExpiresAt: &past})
	if _, ok := svc.reg.matchHost("expiredtoken0001.oast.lansu.local"); ok {
		t.Fatal("expired token must not match")
	}
	future := time.Now().Add(time.Minute)
	svc.reg.put(TokenRecord{ID: 2, Token: "livetoken00000001", ExpiresAt: &future})
	if _, ok := svc.reg.matchHost("livetoken00000001.oast.lansu.local"); !ok {
		t.Fatal("live token must match")
	}
}

func TestHTTPInZoneUnmatchedNotStored(t *testing.T) {
	svc, store := newTestService(t)
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Host = "unknown.oast.lansu.local" // in zone but no live token
	w := httptest.NewRecorder()
	svc.handleHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for in-zone request, got %d", w.Code)
	}
	if store.count() != 0 {
		t.Fatal("in-zone unmatched request must not be stored")
	}
}

func TestConfigValidate(t *testing.T) {
	if err := (Config{Enabled: false}).Validate(); err != nil {
		t.Fatalf("disabled config should be valid: %v", err)
	}
	if err := (Config{Enabled: true, Domain: "", HTTPAddr: "127.0.0.1:8790", DNSAddr: "127.0.0.1:8753"}).Validate(); err == nil {
		t.Fatal("missing domain should be invalid")
	}
	if err := (Config{Enabled: true, Domain: "x", HTTPAddr: "garbage", DNSAddr: "127.0.0.1:8753"}).Validate(); err == nil {
		t.Fatal("bad http_addr should be invalid")
	}
	if err := (Config{Enabled: true, Domain: "x", HTTPAddr: "127.0.0.1:8790", DNSAddr: "127.0.0.1:8753"}).Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestValidateRejectsURLDomain(t *testing.T) {
	base := func(dom string) Config {
		return Config{Enabled: true, Domain: dom, HTTPAddr: "127.0.0.1:8790", DNSAddr: "127.0.0.1:8753"}
	}
	for _, bad := range []string{"https://callbacks.example.com", "callbacks.example.com/x", "oast..local", "oast_lansu.local", "-oast.local"} {
		if err := base(bad).Normalize().Validate(); err == nil {
			t.Fatalf("domain %q must be rejected", bad)
		}
	}
	for _, good := range []string{"oast.lansu.local", "localhost", "a.b.c.example.com"} {
		if err := base(good).Normalize().Validate(); err != nil {
			t.Fatalf("domain %q must be accepted: %v", good, err)
		}
	}
	c := base("oast.lansu.local")
	c.PublicHost = "http://evil/"
	if err := c.Normalize().Validate(); err == nil {
		t.Fatal("public_host URL must be rejected")
	}
}

func TestHTTPMatchedUsesDetachedContext(t *testing.T) {
	svc, store := newTestService(t)
	svc.reg.put(TokenRecord{ID: 1, Token: "livetoken00000abc"})
	var sinkErr error
	done := make(chan struct{})
	svc.SetSink(func(ctx context.Context, _ TokenRecord, _ InteractionRecord) {
		sinkErr = ctx.Err()
		close(done)
	})
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("partial"))
	r.Host = "livetoken00000abc.oast.lansu.local"
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	r = r.WithContext(ctx)
	svc.handleHTTP(httptest.NewRecorder(), r)
	<-done
	if sinkErr != nil {
		t.Fatalf("writeback context must be detached from the canceled request context, got %v", sinkErr)
	}
	if store.count() != 1 {
		t.Fatalf("matched callback must persist, stored=%d", store.count())
	}
}

func TestValidateAcceptsAbsolutePublicHost(t *testing.T) {
	c := Config{Enabled: true, Domain: "oast.lansu.local", PublicHost: "cb.example.com.", HTTPAddr: "127.0.0.1:8790", DNSAddr: "127.0.0.1:8753"}.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("absolute public_host must be accepted: %v", err)
	}
	if c.PublicHost != "cb.example.com" {
		t.Fatalf("trailing root dot must be stripped, got %q", c.PublicHost)
	}
}
