package oast

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config describes the native OAST receiver. It is stored as a settings JSON
// blob and is disabled by default; an operator turns it on and sets the domain
// that targets will resolve. Listening addresses default to loopback so a dev
// box never exposes an open relay by accident.
type Config struct {
	Enabled    bool   `json:"enabled"`
	Domain     string `json:"domain"`      // zone the tokens live under, e.g. "oast.lansu.local"
	HTTPAddr   string `json:"http_addr"`   // HTTP listen address, e.g. "127.0.0.1:8790"
	DNSAddr    string `json:"dns_addr"`    // DNS/UDP listen address, e.g. "127.0.0.1:8753"
	PublicHost string `json:"public_host"` // host targets reach; defaults to Domain
	PublicIP   string `json:"public_ip"`   // A answer handed to resolvers; optional
}

// Normalize fills defaults and lowercases the domain.
func (c Config) Normalize() Config {
	c.Domain = strings.ToLower(strings.Trim(strings.TrimSpace(c.Domain), "."))
	if c.HTTPAddr == "" {
		c.HTTPAddr = "127.0.0.1:8790"
	}
	if c.DNSAddr == "" {
		c.DNSAddr = "127.0.0.1:8753"
	}
	c.PublicHost = strings.TrimSuffix(strings.TrimSpace(c.PublicHost), ".")
	if c.PublicHost == "" {
		c.PublicHost = c.Domain
	}
	return c
}

// IssueRequest binds a new token to a task + intent.
type IssueRequest struct {
	TaskID        int64
	ExplorationID int64
	IntentID      int64
	VulnClass     string
	Note          string
	Worker        string
	TTL           time.Duration // 0 == no expiry
}

// Callback is the set of addresses an agent plants in a payload for one token.
type Callback struct {
	Token     string `json:"token"`
	Domain    string `json:"domain"`        // <token>.<public_host>
	HTTPURL   string `json:"http_url"`      // http://<token>.<public_host>[:port]/
	HTTPPath  string `json:"http_path_url"` // http://<public_host>[:port]/<token> (no-wildcard fallback)
	DNSName   string `json:"dns_name"`      // <token>.<public_host>
	ExpiresAt string `json:"expires_at,omitempty"`
}

// Service ties the token registry, the persistence Store and the HTTP + DNS
// listeners together.
type Service struct {
	cfg   Config
	store Store
	reg   *registry

	mu   sync.Mutex
	sink Sink

	httpLn  net.Listener
	httpSrv *http.Server
	dns     *dnsServer

	closeOnce sync.Once
	closed    chan struct{}
}

// New builds a service from config and store. It does not start listeners.
func New(cfg Config, store Store) *Service {
	return &Service{cfg: cfg.Normalize(), store: store, reg: newRegistry(), closed: make(chan struct{})}
}

// Config returns the effective (normalized) configuration.
func (s *Service) Config() Config { return s.cfg }

// SetSink installs the post-persist hook used for graph/evidence writeback.
func (s *Service) SetSink(sink Sink) {
	s.mu.Lock()
	s.sink = sink
	s.mu.Unlock()
}

// Start loads existing tokens and brings up the listeners. It is a no-op when
// the service is disabled.
func (s *Service) Start(ctx context.Context) error {
	if !s.cfg.Enabled {
		return nil
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	if s.store != nil {
		recs, err := s.store.ActiveOASTTokens(ctx)
		if err != nil {
			return err
		}
		s.reg.load(recs)
	}
	if err := s.startHTTP(); err != nil {
		return err
	}
	if err := s.startDNS(); err != nil {
		_ = s.closeHTTP()
		return err
	}
	log.Printf("[oast] 原生回连服务已启动 domain=%s http=%s dns=%s", s.cfg.Domain, s.cfg.HTTPAddr, s.cfg.DNSAddr)
	return nil
}

// Close stops the listeners. It is safe to call on a nil or never-started
// service.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.closeHTTP()
		if s.dns != nil {
			s.dns.Close()
		}
	})
}

// Issue mints a token, persists it, and adds it to the live registry. It works
// even when the listeners are disabled so an agent can stage a callback and an
// operator can enable the receiver afterwards.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (TokenRecord, Callback, error) {
	if s.store == nil {
		return TokenRecord{}, Callback{}, errors.New("oast: no store configured")
	}
	rec := TokenRecord{
		Token:         newToken(),
		TaskID:        req.TaskID,
		ExplorationID: req.ExplorationID,
		IntentID:      req.IntentID,
		VulnClass:     strings.TrimSpace(req.VulnClass),
		Note:          strings.TrimSpace(req.Note),
		Worker:        strings.TrimSpace(req.Worker),
		CreatedAt:     time.Now().UTC(),
	}
	if req.TTL > 0 {
		exp := rec.CreatedAt.Add(req.TTL)
		rec.ExpiresAt = &exp
	}
	id, err := s.store.InsertOASTToken(ctx, rec)
	if err != nil {
		return TokenRecord{}, Callback{}, err
	}
	rec.ID = id
	s.reg.put(rec)
	return rec, s.callbackFor(rec), nil
}

// callbackFor renders the addresses an agent plants for a token.
func (s *Service) callbackFor(rec TokenRecord) Callback {
	host := s.cfg.PublicHost
	name := rec.Token
	if host != "" {
		name = rec.Token + "." + host
	}
	cb := Callback{
		Token:    rec.Token,
		Domain:   name,
		DNSName:  name,
		HTTPURL:  httpURL(name, s.cfg.HTTPAddr),
		HTTPPath: httpURL(host, s.cfg.HTTPAddr) + rec.Token,
	}
	if rec.ExpiresAt != nil {
		cb.ExpiresAt = rec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return cb
}

// record persists an interaction and fires the sink for matched tokens.
func (s *Service) record(ctx context.Context, rec InteractionRecord, tok TokenRecord, matched bool) {
	if !matched {
		return
	}
	if s.store != nil {
		id, err := s.store.InsertOASTInteraction(ctx, rec)
		if err != nil {
			log.Printf("[oast] 记录回连失败: %v", err)
			return
		}
		rec.ID = id
	}
	s.mu.Lock()
	sink := s.sink
	s.mu.Unlock()
	if sink != nil {
		sink(ctx, tok, rec)
	}
}

// inScope reports whether a hostname belongs to the configured zone. Interactions
// outside the zone and without a matching token are dropped so the receiver does
// not become an open logger for arbitrary internet noise.
func (s *Service) inScope(host string) bool {
	if s.cfg.Domain == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == s.cfg.Domain || strings.HasSuffix(host, "."+s.cfg.Domain)
}

func httpURL(host, listen string) string {
	port := ""
	if _, p, err := net.SplitHostPort(listen); err == nil && p != "" && p != "80" {
		port = ":" + p
	}
	if host == "" {
		return "http://127.0.0.1" + port + "/"
	}
	return "http://" + host + port + "/"
}

// validHostname reports whether h is a usable DNS hostname (not a URL, not an
// empty or over-long label), so a pasted URL in domain/public_host is rejected
// instead of silently producing broken callback addresses.
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if strings.ContainsAny(h, "/:@ \t") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			case c == '-':
				if i == 0 || i == len(label)-1 {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

// Validate rejects an enabled config whose domain or listen addresses are
// unusable, so a mistyped setting leaves the receiver disabled instead of
// half-starting the listeners.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.Domain == "" {
		return errors.New("oast: 启用时必须设置 domain")
	}
	if !validHostname(c.Domain) {
		return fmt.Errorf("oast: domain 不是合法主机名(勿填 URL): %q", c.Domain)
	}
	if c.PublicHost != "" && !validHostname(c.PublicHost) {
		return fmt.Errorf("oast: public_host 不是合法主机名(勿填 URL): %q", c.PublicHost)
	}
	if _, err := net.ResolveTCPAddr("tcp", c.HTTPAddr); err != nil {
		return fmt.Errorf("oast: http_addr 无效: %w", err)
	}
	if _, err := net.ResolveUDPAddr("udp", c.DNSAddr); err != nil {
		return fmt.Errorf("oast: dns_addr 无效: %w", err)
	}
	return nil
}
