package tool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	models "xbai/scope"
)

func TestHTTPRequestReportsStructuredRequestParameterNames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	tool := NewPentestHTTPRequestTool("")
	tool.Client, tool.MaxBytes = server.Client(), 1024
	if _, err := tool.Call(context.Background(), `{"method":"POST","url":"`+server.URL+`/api"}`, models.Scope{AllowedDomains: []string{"127.0.0.1"}}); err == nil || !strings.Contains(err.Error(), "evidence_context") {
		t.Fatalf("pentest request accepted missing evidence context: %v", err)
	}
	output, err := tool.Call(context.Background(), `{"method":"POST","url":"`+server.URL+`/api?id=1","headers":{"Content-Type":"application/json","Cookie":"sid=cookie-secret","X-Tenant":"one"},"body":"{\"profile\":{\"name\":\"alice\"},\"roles\":[\"user\"]}","evidence_context":{"identity_role_id":"role-user","business_state_id":"state-open","parameter_case_id":"param-profile","payload_family_id":"payload-authz","payload_variant":"other-user-id"}}`, models.Scope{AllowedDomains: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"id", "profile", "name", "roles", "Cookie", "X-Tenant"} {
		if !strings.Contains(output, name) {
			t.Errorf("request parameter %q missing from output: %s", name, output)
		}
	}
	if strings.Contains(output, "cookie-secret") || strings.Contains(output, "alice") {
		t.Fatalf("request parameter values leaked into response evidence: %s", output)
	}
	if !strings.Contains(output, `"identity_role_id":"role-user"`) || !strings.Contains(output, `"location":"json"`) {
		t.Fatalf("request evidence context/inventory missing: %s", output)
	}
	if !strings.Contains(output, "request_parameter_inventory_complete: true") || !strings.Contains(output, "request_parameter_inventory_errors: []") {
		t.Fatalf("request inventory completeness metadata missing: %s", output)
	}
}

func TestHTTPRequestSupportsHostOverrideAndRepeatedHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "virtual.example.test" {
			t.Errorf("Host = %q, want virtual.example.test", r.Host)
		}
		if got := r.Header.Values("X-Duplicate"); len(got) != 2 || got[0] != "one" || got[1] != "two" {
			t.Errorf("repeated header values = %#v", got)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	tool := NewHTTPRequestTool("")
	tool.Client, tool.MaxBytes = server.Client(), 1024
	out, err := tool.Call(context.Background(), `{"method":"GET","url":"`+server.URL+`/","headers":{"Host":"virtual.example.test","X-Duplicate":["one","two"]}}`, models.Scope{AllowedDomains: []string{"127.0.0.1"}})
	if err != nil || !strings.Contains(out, "status: 200") {
		t.Fatalf("HTTP request with repeated headers failed: out=%q err=%v", out, err)
	}
}

func TestHTTPGetReportsTrustedCompleteRequestInventory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	tool := NewHTTPGetTool()
	tool.Client, tool.MaxBytes = server.Client(), 1024
	output, err := tool.Call(context.Background(), `{"url":"`+server.URL+`/users/42?id=1"}`, models.Scope{AllowedDomains: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"request: GET " + server.URL + "/users/42?id=1",
		`"location":"query","name":"id"`,
		"request_parameter_inventory_complete: true",
		"request_parameter_inventory_errors: []",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("HTTP GET evidence lacks %q: %s", expected, output)
		}
	}
}

func TestOutgoingHTTPRequestParameterInventoryReportsTruncation(t *testing.T) {
	var query strings.Builder
	for i := 0; i < defaultHTTPAnalyzeParameters+2; i++ {
		if i > 0 {
			query.WriteByte('&')
		}
		query.WriteString("p")
		query.WriteString(strconv.Itoa(i))
		query.WriteString("=x")
	}
	request, err := http.NewRequest(http.MethodPost, "https://example.test/?"+query.String(), strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	inventory := outgoingHTTPRequestParameters(context.Background(), request)
	if inventory.Complete || len(inventory.Parameters) != defaultHTTPAnalyzeParameters || !containsString(inventory.ErrorCodes, "parameter_limit_exceeded") {
		t.Fatalf("truncated request inventory was not marked incomplete: complete=%v params=%d errors=%v", inventory.Complete, len(inventory.Parameters), inventory.ErrorCodes)
	}
}

func TestHTTPToolsMarkResponseTruncationAndRedactSensitiveHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "sid=secret-cookie; Path=/")
		w.Header().Set("WWW-Authenticate", "Bearer token=header-secret")
		_, _ = w.Write([]byte("token=body-secret\n" + strings.Repeat("x", 200)))
	}))
	defer server.Close()
	tool := NewHTTPGetTool()
	tool.Client, tool.MaxBytes = server.Client(), 50
	output, err := tool.Call(context.Background(), `{"url":"`+server.URL+`/"}`, models.Scope{AllowedDomains: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "response body truncated") || strings.Contains(output, "secret-cookie") || strings.Contains(output, "header-secret") || strings.Contains(output, "body-secret") {
		t.Fatalf("response bounds/redaction failed: %s", output)
	}
}

func TestHTTPToolsRejectRedirectOutsideAllowedURLPrefix(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("outside")) }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer source.Close()
	tool := NewHTTPGetTool()
	tool.Client, tool.MaxBytes = source.Client(), 1024
	_, err := tool.Call(context.Background(), `{"url":"`+source.URL+`/start"}`, models.Scope{AllowedURLs: []string{source.URL + "/start"}})
	if err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("out-of-scope redirect was followed: %v", err)
	}
}
