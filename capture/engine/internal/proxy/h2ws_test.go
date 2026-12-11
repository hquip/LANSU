package proxy

import (
	"encoding/base64"
	"net/http"
	"sync"
	"testing"

	"lansu/captureengine/internal/store"
)

func TestH2WSToH1Request(t *testing.T) {
	r, _ := http.NewRequest(http.MethodConnect, "https://example.com/chat", nil)
	r.Host = "example.com"
	r.Header.Set(":protocol", "websocket")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	r.Header.Set("Sec-WebSocket-Version", "13")
	got := h2WSToH1Request(r, "example.com")
	if got.Method != http.MethodGet {
		t.Fatalf("method = %s", got.Method)
	}
	if got.Header.Get("Upgrade") != "websocket" {
		t.Fatalf("upgrade = %q", got.Header.Get("Upgrade"))
	}
	if got.Header.Get("Sec-WebSocket-Key") != "dGhlIHNhbXBsZSBub25jZQ==" {
		t.Fatalf("unexpected key = %q", got.Header.Get("Sec-WebSocket-Key"))
	}
	if got.Header.Get(":protocol") != "" {
		t.Fatal("pseudo-header leaked")
	}
}

func TestH2WSToH1RequestGeneratesRandomKey(t *testing.T) {
	r, _ := http.NewRequest(http.MethodConnect, "https://example.com/chat", nil)
	r.Host = "example.com"
	r.Header.Set(":protocol", "websocket")

	k1 := h2WSToH1Request(r, "example.com").Header.Get("Sec-WebSocket-Key")
	k2 := h2WSToH1Request(r, "example.com").Header.Get("Sec-WebSocket-Key")
	b1, err1 := base64.StdEncoding.DecodeString(k1)
	b2, err2 := base64.StdEncoding.DecodeString(k2)
	if err1 != nil || len(b1) != 16 || err2 != nil || len(b2) != 16 {
		t.Fatalf("generated keys must be 16-byte base64: k1=%q (%v) k2=%q (%v)", k1, err1, k2, err2)
	}
	if k1 == k2 {
		t.Fatalf("expected distinct random Sec-WebSocket-Key values, both were %q", k1)
	}
}

func TestHTTP3StartStop(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	p, err := New(store.New(100))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.StartHTTP3("127.0.0.1:0"); err != nil {
		t.Fatalf("start http3: %v", err)
	}
	on, addr := p.HTTP3Status()
	if !on || addr == "" {
		t.Fatalf("status on=%v addr=%q", on, addr)
	}
	if err := p.StopHTTP3(); err != nil {
		t.Fatal(err)
	}
	on, _ = p.HTTP3Status()
	if on {
		t.Fatal("still running")
	}
}

func TestHTTP3ConcurrentStatusStartStopRace(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	p, err := New(store.New(100))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = p.HTTP3Status()
			}
		}()
		go func() {
			defer wg.Done()
			_ = p.StartHTTP3("127.0.0.1:0")
			_ = p.StopHTTP3()
		}()
		go func() {
			defer wg.Done()
			_ = p.StartHTTP3Extra("127.0.0.1:0")
			_ = p.StopHTTP3Extra()
		}()
	}
	wg.Wait()
	_ = p.StopHTTP3()
	_ = p.StopHTTP3Extra()
}
