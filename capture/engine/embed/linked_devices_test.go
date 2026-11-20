package embed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLinkedDevicePolicyAndVPNIsolation(t *testing.T) {
	engine, err := NewEmbedded(EmbeddedOptions{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	first := strings.Repeat("a", 32)
	second := strings.Repeat("b", 32)
	options := VPNOptions{ListenAddr: "127.0.0.1:0", Endpoint: "127.0.0.1:0", Routes: []string{"127.0.0.1/32"}, InterceptHTTP: true}
	if _, err = engine.StartLinkedVPN(first, options); err == nil {
		t.Fatal("VPN start bypassed active policy")
	}
	engine.components.SetActive(true)
	if _, err = engine.StartLinkedVPN(first, options); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.StartLinkedVPN(second, options); err != nil {
		t.Fatal(err)
	}
	firstConfig, err := engine.LinkedVPNConfig(first)
	if err != nil {
		t.Fatal(err)
	}
	secondConfig, err := engine.LinkedVPNConfig(second)
	if err != nil {
		t.Fatal(err)
	}
	if firstConfig == secondConfig || !strings.Contains(firstConfig, "PrivateKey") {
		t.Fatal("task VPN credentials were shared")
	}
	if err = engine.StopLinkedDevice(first); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.LinkedVPNConfig(first); err == nil {
		t.Fatal("stopped VPN config was still exposed")
	}
	if _, err = engine.LinkedVPNConfig(second); err != nil {
		t.Fatal("stopping one task stopped another VPN", err)
	}
	if _, err = engine.CallLinkedAction(context.Background(), second, "ios", "", "capx_api", json.RawMessage("{}")); err == nil {
		t.Fatal("generic API escaped task action restrictions")
	}
}

func TestTaskWDAOwnsControllerAndEndpoint(t *testing.T) {
	engine, err := NewEmbedded(EmbeddedOptions{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.components.SetActive(true)
	options := VPNOptions{ListenAddr: "127.0.0.1:0", Endpoint: "127.0.0.1:0", Routes: []string{"127.0.0.1/32"}}
	first, second := strings.Repeat("c", 32), strings.Repeat("d", 32)
	for _, binding := range []string{first, second} {
		if _, err = engine.StartLinkedVPN(binding, options); err != nil {
			t.Fatal(err)
		}
	}
	var posts atomic.Int32
	wda := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var value any
		switch r.URL.Path {
		case "/status":
			value = map[string]any{"ready": true}
		case "/session":
			value = map[string]any{"sessionId": "fixture"}
		case "/session/fixture/window/size":
			value = map[string]any{"width": 100, "height": 200}
		case "/session/fixture/appium/settings":
			value = nil
		case "/session/fixture/wda/tap":
			posts.Add(1)
			value = nil
		default:
			t.Errorf("unexpected WDA request %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{"value": value})
	}))
	defer wda.Close()
	if _, err = engine.ConnectLinkedIOS(first, wda.URL, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.ConnectLinkedIOS(second, wda.URL, ""); err == nil {
		t.Fatal("another task took the same WDA endpoint")
	}
	if _, err = engine.CallLinkedAction(context.Background(), second, "ios", "", "capx_mobile_tap", json.RawMessage("{\"body\":{\"x\":1,\"y\":2}}")); err == nil {
		t.Fatal("unconfigured task operated another task's controller")
	}
	if _, err = engine.CallLinkedAction(context.Background(), first, "ios", "", "capx_mobile_tap", json.RawMessage("{\"body\":{\"x\":\"bad\",\"y\":2}}")); err == nil {
		t.Fatal("invalid coordinates became an unintended tap")
	}
	if _, err = engine.CallLinkedAction(context.Background(), first, "ios", "", "capx_mobile_tap", json.RawMessage("{\"body\":{\"x\":1,\"y\":2}}")); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 1 {
		t.Fatal("wrong task reached WDA")
	}
	engine.StopLinkedDevice(first)
	if _, err = engine.ConnectLinkedIOS(second, wda.URL, ""); err != nil {
		t.Fatal("WDA lease was not released", err)
	}
}
