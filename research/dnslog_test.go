package research

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDNSLogObservationProtocolBoundsAndRedaction(t *testing.T) {
	var calls atomic.Int64
	key := strings.Repeat("K", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-API-Key") != key {
			t.Error("missing private credential")
		}
		if r.URL.Path == "/api/v1/dnslog/check" && r.URL.Query().Get("subdomain") != "owned-label" {
			t.Error("wrong label")
		}
		json.NewEncoder(w).Encode(map[string]any{"hit": true, "api_key": key, "headers": []any{map[string]any{"name": "Authorization", "value": "private"}}, "request": "Cookie: private\nX-API-Key: " + key})
	}))
	defer server.Close()
	cfg := DNSLogConfig{BaseURL: server.URL}
	if _, err := CallDNSLog(context.Background(), cfg, key, DNSLogRequest{Action: "check", Subdomain: "bad.host"}, true); err == nil || calls.Load() != 0 {
		t.Fatal("invalid label sent")
	}
	if _, err := CallDNSLog(context.Background(), cfg, key, DNSLogRequest{Action: "check", Subdomain: "owned-label", Limit: 101}, true); err == nil || calls.Load() != 0 {
		t.Fatal("unbounded query sent")
	}
	if _, err := CallDNSLog(context.Background(), cfg, key, DNSLogRequest{Action: "status"}, false); err == nil {
		t.Fatal("HTTP allowed outside fixture")
	}
	status, err := CallDNSLog(context.Background(), cfg, key, DNSLogRequest{Action: "status"}, true)
	if err != nil || status["configured"] != true || calls.Load() != 0 {
		t.Fatal("status performed network call")
	}
	result, err := CallDNSLog(context.Background(), cfg, key, DNSLogRequest{Action: "check", Subdomain: "owned-label"}, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), key) || strings.Contains(string(raw), "private") || result["verdict"] != "not_assessed" || result["target_request_performed"] != false || calls.Load() != 1 {
		t.Fatal("observation elevated or secret escaped", string(raw))
	}
}
func TestDNSLogNeverFollowsRedirectOrRetries(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/should-not-visit", 302)
	}))
	defer server.Close()
	_, err := CallDNSLog(context.Background(), DNSLogConfig{BaseURL: server.URL}, strings.Repeat("K", 32), DNSLogRequest{Action: "subdomain"}, true)
	if err == nil || calls.Load() != 1 {
		t.Fatal("followed redirect or retried")
	}
}
func TestDNSLogRedirectResponseValidation(t *testing.T) {
	valid := map[string]any{"redirect_url": "https://observation.example/r/owned", "subdomain": "owned", "check_path": "/api/v1/dnslog/check?subdomain=owned&protocol=all", "steps": []any{"one"}}
	if err := validateDNSLogRedirect(valid, 1); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"https://foreign.example/api/v1/dnslog/check?subdomain=owned", "//foreign.example/api/v1/dnslog/check?subdomain=owned", "/api/v1/dnslog/check?subdomain=foreign", "/api/v1/dnslog/check?subdomain=owned&subdomain=other"} {
		valid["check_path"] = path
		if validateDNSLogRedirect(valid, 1) == nil {
			t.Fatal("malformed response accepted", path)
		}
	}
}
