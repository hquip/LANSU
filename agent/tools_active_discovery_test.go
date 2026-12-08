package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"

	actool "xbai/tool"
)

type adContentOut struct {
	Mode            string `json:"mode"`
	Probed          int    `json:"probed"`
	Candidates      int    `json:"candidates"`
	FoundCount      int    `json:"found_count"`
	BackoffApplied  bool   `json:"backoff_applied"`
	BackoffWaitedMs int64  `json:"backoff_waited_ms"`
	Found           []struct {
		URL    string `json:"url"`
		Kind   string `json:"kind"`
		Status int    `json:"status"`
	} `json:"found"`
}

func softNotFound(w http.ResponseWriter, n int64) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(200)
	_, _ = fmt.Fprintf(w, `<html><head><title>Not Found</title></head><body><h1>Not Found</h1><span trace="abc%06d">nothing here</span></body></html>`, n)
}

func TestActiveDiscoveryContentFindsOutliers(t *testing.T) {
	var seq atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		switch r.URL.Path {
		case "/admin/":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"panel":"admin","users":["root","alice"],"ok":true,"version":"3.2.1"}`))
		case "/.env":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("DB_PASSWORD=supersecret\nAPI_KEY=abc123\nDEBUG=true\n"))
		default:
			softNotFound(w, n)
		}
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker") // nil store -> register auto-off
	tool := ts.activeDiscovery()
	args, _ := json.Marshal(map[string]any{"mode": "content", "base_url": srv.URL + "/"})
	res, err := actool.CallResult(context.Background(), tool, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out adContentOut
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v\n%s", err, res.Flatten())
	}
	gotAdmin, gotEnv := false, false
	for _, f := range out.Found {
		if strings.HasSuffix(f.URL, "/admin/") {
			gotAdmin = true
		}
		if strings.HasSuffix(f.URL, "/.env") {
			gotEnv = true
		}
	}
	if !gotAdmin || !gotEnv {
		t.Fatalf("expected /admin/ and /.env among found, got %+v", out.Found)
	}
}

func TestActiveDiscoveryContentHonorsBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		softNotFound(w, 1)
	}))
	defer srv.Close()

	prev := HostBackoffDelay
	HostBackoffDelay = func(host string) time.Duration { return 40 * time.Millisecond }
	defer func() { HostBackoffDelay = prev }()

	ts := NewToolSet(nil, "worker")
	tool := ts.activeDiscovery()
	args, _ := json.Marshal(map[string]any{"mode": "content", "base_url": srv.URL + "/", "max_requests": 5})
	res, err := actool.CallResult(context.Background(), tool, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out adContentOut
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	if !out.BackoffApplied || out.BackoffWaitedMs <= 0 {
		t.Fatalf("expected WAF/rate-limit backoff to be honored, got applied=%v waited=%d", out.BackoffApplied, out.BackoffWaitedMs)
	}
}

func TestActiveDiscoveryParamsOffline(t *testing.T) {
	body := `<form action="/login" method="post"><input name="username"><input name="password"></form>` +
		`<a href="/item?id=7&debug=true">x</a><script>fetch("/api/v1/orders?status=open");</script>`
	ts := NewToolSet(nil, "worker")
	tool := ts.activeDiscovery()
	args, _ := json.Marshal(map[string]any{
		"mode":           "params",
		"response_body":  body,
		"content_type":   "text/html",
		"base_url":       "http://127.0.0.1:9/",
		"use_dictionary": false,
	})
	res, err := actool.CallResult(context.Background(), tool, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out struct {
		Mode           string `json:"mode"`
		ParamsCount    int    `json:"params_count"`
		EndpointsCount int    `json:"endpoints_count"`
		Params         []struct {
			Name     string `json:"name"`
			Location string `json:"location"`
			Type     string `json:"type"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v\n%s", err, res.Flatten())
	}
	names := map[string]string{}
	for _, p := range out.Params {
		names[p.Name] = p.Type
	}
	if _, ok := names["username"]; !ok {
		t.Fatalf("form param not found: %+v", out.Params)
	}
	if names["id"] != "integer" || names["debug"] != "boolean" {
		t.Fatalf("query params not typed: %+v", out.Params)
	}
	if out.EndpointsCount == 0 {
		t.Fatalf("expected hidden endpoints extracted from inline script")
	}
}

func TestActiveDiscoveryParamsFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`<form action="/search"><input name="q"></form><script>fetch("/api/v2/me?id=1");</script>`))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker")
	tool := ts.activeDiscovery()
	args, _ := json.Marshal(map[string]any{"mode": "params", "target_url": srv.URL + "/", "use_dictionary": false})
	res, err := actool.CallResult(context.Background(), tool, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out struct {
		Fetched        bool `json:"fetched"`
		Status         int  `json:"status"`
		ParamsCount    int  `json:"params_count"`
		EndpointsCount int  `json:"endpoints_count"`
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	if !out.Fetched || out.Status != 200 {
		t.Fatalf("expected fetched 200, got fetched=%v status=%d", out.Fetched, out.Status)
	}
	if out.ParamsCount == 0 || out.EndpointsCount == 0 {
		t.Fatalf("expected params+endpoints from fetched page, got %+v", out)
	}
}

func TestActiveDiscoveryScopeGateDenies(t *testing.T) {
	target := "http://127.0.0.1:8080/admin/"
	if err := checkBatchProbeURL(target, nil, nil); err != nil {
		t.Fatalf("no rules should allow, got %v", err)
	}
	block := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"}}
	if err := checkBatchProbeURL(target, block, nil); err == nil {
		t.Fatalf("expected scope gate to deny blocked IP")
	}
}

func TestActiveDiscoveryContentRespectsRequestBudget(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		softNotFound(w, 1)
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker")
	args, _ := json.Marshal(map[string]any{"mode": "content", "base_url": srv.URL + "/", "max_requests": 10})
	res, err := actool.CallResult(context.Background(), ts.activeDiscovery(), args, nil)
	if err != nil || res.IsError {
		t.Fatalf("tool error: %v %s", err, res.Flatten())
	}
	if got := hits.Load(); got > 10 {
		t.Fatalf("baseline+candidates exceeded max_requests=10: %d requests", got)
	}
}

func TestActiveDiscoveryRedirectStaysOnHost(t *testing.T) {
	var offHostHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offHostHits.Add(1)
		w.WriteHeader(200)
	}))
	defer other.Close()
	// Different hostname for the same loopback listener so the guard sees a host change.
	offURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, offURL+"/landing", http.StatusFound)
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker")
	args, _ := json.Marshal(map[string]any{"mode": "params", "target_url": srv.URL + "/", "follow_redirects": true, "use_dictionary": false})
	res, err := actool.CallResult(context.Background(), ts.activeDiscovery(), args, nil)
	if err != nil || res.IsError {
		t.Fatalf("tool error: %v %s", err, res.Flatten())
	}
	if offHostHits.Load() != 0 {
		t.Fatalf("followed redirect off the original host")
	}
}

func TestActiveDiscoveryContentRejectsTinyBudget(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	ts := NewToolSet(nil, "worker")
	args, _ := json.Marshal(map[string]any{"mode": "content", "base_url": srv.URL + "/", "max_requests": 2})
	res, err := actool.CallResult(context.Background(), ts.activeDiscovery(), args, nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected error for max_requests below baseline+1, got %v %s", err, res.Flatten())
	}
	if hits.Load() != 0 {
		t.Fatalf("sent %d requests despite rejected budget", hits.Load())
	}
}
