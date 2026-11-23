package oast

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// maxBodyPreview caps how much of a callback body we retain as evidence.
const maxBodyPreview = 8 << 10

func (s *Service) startHTTP() error {
	ln, err := net.Listen("tcp", s.cfg.HTTPAddr)
	if err != nil {
		return err
	}
	s.httpLn = ln
	srv := &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	go func() {
		<-s.closed
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	return nil
}

func (s *Service) closeHTTP() error {
	if s.httpLn != nil {
		return s.httpLn.Close()
	}
	return nil
}

func (s *Service) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	firstPath := firstSegment(r.URL.Path)

	tok, matched := s.reg.matchHost(host)
	if !matched {
		// Path-based fallback for environments without wildcard DNS:
		// http://<public_host>/<token>.
		if tok, matched = s.reg.lookup(firstPath); !matched {
			if !s.inScope(host) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
		}
	}

	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyPreview+1))
	truncated := len(body) > maxBodyPreview
	if truncated {
		body = body[:maxBodyPreview]
	}

	rec := InteractionRecord{
		Protocol:   "http",
		RemoteAddr: hostOnly(r.RemoteAddr),
		QueryType:  r.Method,
		Host:       host,
		Path:       r.URL.RequestURI(),
		ReceivedAt: time.Now().UTC(),
		Meta: map[string]any{
			"proto":          r.Proto,
			"tls":            r.TLS != nil,
			"headers":        headerLines(r),
			"body_preview":   string(body),
			"body_truncated": truncated,
		},
	}
	if matched {
		rec.TokenID = tok.ID
		rec.Token = tok.Token
	}
	rec.Raw = fmt.Sprintf("%s %s %s Host=%s from=%s", r.Method, r.URL.RequestURI(), r.Proto, host, rec.RemoteAddr)

	s.record(r.Context(), rec, tok, matched)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Server", "lansu-oast")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func headerLines(r *http.Request) []string {
	out := make([]string, 0, len(r.Header)+1)
	out = append(out, "Host: "+r.Host)
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+": "+strings.Join(r.Header[k], ", "))
	}
	return out
}

func hostOnly(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(strings.TrimSuffix(h, "."))
	}
	return strings.ToLower(strings.TrimSuffix(hostport, "."))
}

func firstSegment(p string) string {
	p = strings.TrimPrefix(p, "/")
	if i := strings.IndexByte(p, '/'); i >= 0 {
		p = p[:i]
	}
	return strings.ToLower(p)
}
