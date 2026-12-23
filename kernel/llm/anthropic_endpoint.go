package llm

import (
	"errors"
	"net/url"
	"strings"
)

// anthropicMessagesURL accepts either an API root or a complete Messages URL.
// A bare origin uses Anthropic's /v1 prefix; explicit paths belong to the
// caller's gateway and are preserved. Query and fragment stay URL components.
func anthropicMessagesURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultAnthropicBaseURL
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Hostname() == "" ||
		(u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" {
		// Do not wrap Parse's error: it can echo credentials in the URL.
		return "", errors.New("anthropic base_url must be an http(s) URL without embedded credentials")
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "" {
		path = "/v1"
	} else if strings.HasSuffix(strings.ToLower(path), "/anthropic") {
		// Vendor Anthropic-SDK-compatible bases (e.g. Zhipu /api/anthropic,
		// DeepSeek/MiniMax/Kimi /anthropic) expect the SDK's /v1/messages suffix.
		path += "/v1"
	}
	if !strings.HasSuffix(path, "/messages") {
		path += "/messages"
	}
	u.Path, err = url.PathUnescape(path)
	if err != nil {
		return "", errors.New("anthropic base_url contains an invalid path")
	}
	// Retain escaped separators in gateway prefixes instead of changing routes.
	u.RawPath = path
	return u.String(), nil
}
