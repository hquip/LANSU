package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"xbai/llm"
)

// SDK credentials are scoped to this loopback relay. The real model key never
// enters the Node/Claude processes or their local session files.
//
// When ctx carries llm.WithStreamFirstByteCap / llm.WithStreamIdleCap, the wait
// for the first body byte uses the first-byte cap and later gaps use the idle
// cap (each falls back to the other when unset). An upstream request that produces no
// headers or body bytes for that long is aborted and onStall receives an
// "llm stream idle timeout" error, mirroring the native stream watchdog.
func startClaudeRelay(ctx context.Context, cfg Config, limiter *RequestLimiter, sessionID string, onStall func(error)) (string, string, func(), error) {
	if cfg.Provider() != "anthropic" {
		return "", "", nil, fmt.Errorf("Claude Agent SDK requires an Anthropic-compatible model profile")
	}
	base, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || base.Host == "" || base.User != nil || (base.Scheme != "https" && base.Scheme != "http") {
		return "", "", nil, fmt.Errorf("invalid model endpoint")
	}
	base.Path = strings.TrimSuffix(strings.TrimRight(base.Path, "/"), "/messages")
	if !strings.HasSuffix(base.Path, "/v1") {
		base.Path += "/v1"
	}
	client, err := quotaAwareHTTPClient(cfg.Proxy, cfg.SessionHeaderKey)
	if err != nil {
		return "", "", nil, err
	}
	if limiter == nil {
		limiter = &RequestLimiter{}
	}
	if err = limiter.configure(cfg.RatePerSecond, cfg.RatePerMinute); err != nil {
		return "", "", nil, err
	}
	client.Transport = rateLimitedTransport{base: client.Transport, limiter: limiter}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return "", "", nil, err
	}
	token := hex.EncodeToString(nonce[:])
	firstByteCap := llm.StreamFirstByteCap(ctx)
	idleCap := llm.StreamIdleCap(ctx)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := r.Header.Get("x-api-key")
		if provided == "" {
			provided = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/v1")
		if r.Method != "POST" || (path != "/messages" && path != "/messages/count_tokens") {
			http.NotFound(w, r)
			return
		}
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
		if e != nil {
			http.Error(w, "model request too large", 413)
			return
		}
		var payload map[string]any
		if json.Unmarshal(body, &payload) != nil {
			http.Error(w, "invalid model request", 400)
			return
		}
		payload["model"] = cfg.Model
		if path == "/messages" && cfg.MaxTokens > 0 {
			if n, ok := payload["max_tokens"].(float64); !ok || n > float64(cfg.MaxTokens) {
				payload["max_tokens"] = cfg.MaxTokens
			}
		}
		body, _ = json.Marshal(payload)
		target := *base
		target.Path += path
		target.RawQuery = ""
		requestCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(r.Context(), cancel)
		defer stop()
		var stalled, started atomic.Bool
		keepAlive := func() {}
		dataArrived := func() {}
		firstWait, idleWait := firstByteCap, idleCap
		if firstWait <= 0 {
			firstWait = idleWait
		}
		if idleWait <= 0 {
			idleWait = firstWait
		}
		if firstWait > 0 {
			watchdog := time.AfterFunc(firstWait, func() {
				stalled.Store(true)
				cancel()
			})
			defer watchdog.Stop()
			// An explicit first-byte cap is a hard deadline from request start:
			// retries and response headers do not extend it; only body data does.
			keepAlive = func() {
				if started.Load() {
					watchdog.Reset(idleWait)
				} else if firstByteCap <= 0 {
					watchdog.Reset(firstWait)
				}
			}
			dataArrived = func() {
				started.Store(true)
				watchdog.Reset(idleWait)
			}
			defer func() {
				if stalled.Load() && ctx.Err() == nil && r.Context().Err() == nil && onStall != nil {
					if started.Load() {
						onStall(fmt.Errorf("llm stream idle timeout: Claude SDK relay received no model data for %s", idleWait))
					} else {
						onStall(fmt.Errorf("llm stream first-byte timeout: Claude SDK relay received no model data within %s", firstWait))
					}
				}
			}()
		}
		var response *http.Response
		var doErr error
		maxRetries := relayRetryAttempts(cfg.Retry)
		for attempt := 0; attempt <= maxRetries; attempt++ {
			keepAlive()
			up, e := http.NewRequestWithContext(requestCtx, "POST", target.String(), bytes.NewReader(body))
			if e != nil {
				http.Error(w, "invalid upstream request", 500)
				return
			}
			for _, name := range []string{"Content-Type", "Accept", "Anthropic-Version", "Anthropic-Beta"} {
				if value := r.Header.Get(name); value != "" {
					up.Header.Set(name, value)
				}
			}
			up.Header.Set("x-api-key", cfg.APIKey)
			if cfg.SessionHeaderKey != "" {
				up.Header.Set(cfg.SessionHeaderKey, sessionID)
			}
			response, doErr = client.Do(up)
			retryable := doErr != nil || isRelayRetryableStatus(response.StatusCode)
			if !retryable || attempt == maxRetries || requestCtx.Err() != nil {
				break
			}
			if response != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				response.Body.Close()
				response = nil
			}
			delay := relayRetryDelay(cfg.Retry, attempt)
			timer := time.NewTimer(delay)
			select {
			case <-requestCtx.Done():
				timer.Stop()
				http.Error(w, "model gateway request cancelled", 502)
				return
			case <-timer.C:
			}
		}
		if doErr != nil {
			http.Error(w, "model gateway request failed", 502)
			return
		}
		defer response.Body.Close()
		keepAlive()
		if contentType := response.Header.Get("Content-Type"); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(response.StatusCode)
		if response.StatusCode >= 400 {
			raw, _ := io.ReadAll(io.LimitReader(response.Body, 65536))
			_, _ = io.WriteString(w, strings.ReplaceAll(string(raw), cfg.APIKey, "[credential]"))
			return
		}
		buffer := make([]byte, 16384)
		for {
			n, e := response.Body.Read(buffer)
			if n > 0 {
				dataArrived()
				if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
					return
				}
				if flush, ok := w.(http.Flusher); ok {
					flush.Flush()
				}
			}
			if e != nil {
				return
			}
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	closeRelay := func() { _ = server.Close(); client.CloseIdleConnections() }
	return "http://" + listener.Addr().String(), token, closeRelay, nil
}

func relayRetryAttempts(cfg RetryConfig) int {
	if cfg.ConnectAttempts < 0 {
		return 0
	}
	if cfg.ConnectAttempts == 0 {
		return 3
	}
	return cfg.ConnectAttempts
}

func relayRetryDelay(cfg RetryConfig, attempt int) time.Duration {
	if cfg.ConnectInterval > 0 {
		return cfg.ConnectInterval
	}
	delay := 300 * time.Millisecond
	for i := 0; i < attempt; i++ {
		delay *= 2
		if delay > 4*time.Second {
			return 4 * time.Second
		}
	}
	return delay
}

func isRelayRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout, 529:
		return true
	}
	return false
}
