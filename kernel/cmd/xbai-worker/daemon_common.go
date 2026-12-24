package main

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

const maxDaemonOutputBytes = 512 << 10

// stripEphemeralLoopbackProxyEnv removes HTTP(S)_PROXY vars pointing to an
// ephemeral docker-exec WorkerProxy loopback port (127.0.0.1:<port>) that will
// close the moment the launching docker exec returns, preventing detached
// background jobs from hitting "connection refused".
func stripEphemeralLoopbackProxyEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			if u, err := url.Parse(strings.TrimSpace(v)); err == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1") {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

// capDaemonOutputMap bounds the "output" field of a ProcessManager snapshot to
// the trailing maxBytes (UTF-8 safe) so background/interactive job reads never
// overflow the sandbox worker JSON transport.
func capDaemonOutputMap(val map[string]any, maxBytes int) map[string]any {
	if val == nil || maxBytes <= 0 {
		return val
	}
	s, ok := val["output"].(string)
	if !ok || len(s) <= maxBytes {
		return val
	}
	tail := s[len(s)-maxBytes:]
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	cp := make(map[string]any, len(val))
	for k, v := range val {
		cp[k] = v
	}
	cp["output"] = "[...earlier output truncated...]\n" + tail
	return cp
}
