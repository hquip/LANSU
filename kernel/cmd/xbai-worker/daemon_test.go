package main

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStripEphemeralLoopbackProxyEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin:/bin",
		"HTTP_PROXY=http://127.0.0.1:41234",
		"https_proxy=http://localhost:41234",
		"ALL_PROXY=socks5h://[::1]:1080",
		"HTTPS_PROXY=http://10.0.0.5:8080",
		"HOME=/tmp",
	}
	got := stripEphemeralLoopbackProxyEnv(in)
	want := []string{
		"PATH=/usr/bin:/bin",
		"HTTPS_PROXY=http://10.0.0.5:8080",
		"HOME=/tmp",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("stripEphemeralLoopbackProxyEnv = %v, want %v", got, want)
	}
}

func TestCapDaemonOutputMapUTF8Tail(t *testing.T) {
	long := strings.Repeat("中", 100) // 300 bytes
	got := capDaemonOutputMap(map[string]any{"id": "1", "output": long}, 10)
	out, _ := got["output"].(string)
	if !strings.HasPrefix(out, "[...earlier output truncated...]\n") {
		t.Fatalf("expected truncation prefix, got %q", out)
	}
	if !utf8.ValidString(out) {
		t.Fatalf("truncated output is invalid UTF-8: %q", out)
	}
	short := capDaemonOutputMap(map[string]any{"id": "1", "output": "ok"}, 100)
	if short["output"] != "ok" {
		t.Fatalf("short output should not be altered: %+v", short)
	}
}
