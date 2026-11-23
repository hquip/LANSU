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
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	s.httpSrv = srv
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (s *Service) closeHTTP() error {
	if s.httpSrv == nil {
		return nil
	}
	// Graceful: wait for in-flight callback handlers to finish persisting before
	// the caller tears down the database, so a callback mid-write is not lost.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

func (s *Service) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	firstPath := firstSegment(r.URL.Path)

	tok, matched := s.reg.matchHost(host)
	if !matched {
		// Path-based fallback for environments without wildcard DNS:
		// http://<public_host>/<token>.
		tok, matched = s.reg.lookup(firstPath)
	}
	if !matched {
		// Only a request carrying a live token is persisted. An in-zone request
		// with an unknown token gets a benign 200 and an out-of-zone one a 404,
		// but neither is stored: an unauthenticated client cannot write evidence.
		if !s.inScope(host) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeOASTOK(w)
		return
	}

	body, readErr := io.ReadAll(io.LimitReader(r.Body, maxBodyPreview+1))
	truncated := len(body) > maxBodyPreview
	if truncated {
		body = body[:maxBodyPreview]
	}
	// The token was recognized before the body was read. If the read is cut short
	// (client stall past ReadTimeout, reset) r.Context() is canceled; still keep
	// the interaction with its headers and whatever bytes arrived, marked partial.
	incomplete := readErr != nil

	rec := InteractionRecord{
		Protocol:   "http",
		RemoteAddr: hostOnly(r.RemoteAddr),
		QueryType:  r.Method,
		Host:       host,
		Path:       r.URL.RequestURI(),
		TokenID:    tok.ID,
		Token:      tok.Token,
		ReceivedAt: time.Now().UTC(),
		Meta: map[string]any{
			"proto":           r.Proto,
			"tls":             r.TLS != nil,
			"authority":       r.Host,
			"headers":         headerLines(r),
			"body_preview":    string(body),
			"body_truncated":  truncated,
			"body_incomplete": incomplete,
		},
	}
	rec.Raw = fmt.Sprintf("%s %s %s Host=%s from=%s", r.Method, r.URL.RequestURI(), r.Proto, host, rec.RemoteAddr)

	// Detach from the request context so a read-timeout cancellation cannot abort
	// the insert and lose the whole matched callback.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s.record(ctx, rec, tok, true)
	writeOASTOK(w)
}

func writeOASTOK(w http.ResponseWriter) {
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
