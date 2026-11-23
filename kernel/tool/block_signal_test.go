package tool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	models "xbai/scope"
)

func TestClassifyHTTPBlock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		header http.Header
		body   string
		kind   BlockKind
		vendor string
	}{
		{"429", 429, nil, "", RateLimited, ""},
		{"503 retry-after", 503, http.Header{"retry-after": {"30"}}, "", RateLimited, ""},
		{"quota exhausted", 200, http.Header{"X-RateLimit-Remaining": {"0"}}, "", RateLimited, ""},
		{"challenge header", 200, http.Header{"cf-mitigated": {"challenge"}}, "", Challenge, "cloudflare"},
		{"challenge page", 503, http.Header{"Content-Type": {"text/html"}}, "<title>Checking your browser</title>", Challenge, ""},
		{"challenge page behind CDN", 200, http.Header{"Content-Type": {"text/html"}, "cf-ray": {"synthetic"}}, "<title>Checking your browser</title>", Challenge, "cloudflare"},
		{"help page quoting a challenge", 200, http.Header{"Content-Type": {"text/html"}}, "如看到 verify you are human 提示请联系客服", "", ""},
		{"auth header with exhausted quota", 401, http.Header{"WWW-Authenticate": {"Bearer"}, "X-RateLimit-Remaining": {"0"}}, "", AuthDenied, ""},
		{"bare denial with exhausted quota", 403, http.Header{"X-RateLimit-Remaining": {"0"}}, "Access Denied", RateLimited, ""},
		{"AWS challenge", 202, http.Header{"x-amzn-waf-action": {"challenge"}}, "", Challenge, "aws waf"},
		{"AWS block", 403, http.Header{"x-amzn-waf-action": {"block"}}, "", WAFBlocked, "aws waf"},
		{"WAF page", 405, http.Header{"cf-ray": {"synthetic"}}, "您的请求可能对网站造成安全威胁", WAFBlocked, "cloudflare"},
		{"business JSON behind CDN", 403, http.Header{"cf-ray": {"synthetic"}, "Content-Type": {"application/problem+json"}}, `{"title":"Forbidden","status":403}`, AuthDenied, ""},
		{"auth header", 403, http.Header{"WWW-Authenticate": {"Bearer"}}, "Access Denied", AuthDenied, ""},
		{"bare denial", 403, nil, "Access Denied", DeniedUnclassified, ""},
		{"CDN header alone", 403, http.Header{"cf-ray": {"synthetic"}}, "", DeniedUnclassified, ""},
		{"method not allowed", 405, http.Header{"Allow": {"GET"}}, "Method Not Allowed", DeniedUnclassified, ""},
		{"200 with benign security text", 200, http.Header{"Content-Type": {"text/html"}}, "Documentation about CAPTCHA and WAF request blocked errors", "", ""},
		{"404", 404, nil, "", "", ""},
		{"503 invalid retry", 503, http.Header{"Retry-After": {"tomorrow"}}, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signal := ClassifyHTTPBlock(&http.Response{StatusCode: tc.status, Header: tc.header}, []byte(tc.body))
			if signal.Kind != tc.kind || signal.Vendor != tc.vendor || signal.Blocked() != (tc.kind != "") {
				t.Fatalf("classification = %+v, want %q / %q", signal, tc.kind, tc.vendor)
			}
			if tc.kind == "" && !reflect.DeepEqual(signal, BlockSignal{}) {
				t.Fatalf("ordinary response returned nonzero signal: %+v", signal)
			}
		})
	}
}

func TestHTTPBlockFingerprintEvidenceDoesNotIncludeValues(t *testing.T) {
	for _, tc := range []struct{ vendor, key, value string }{
		{"cloudflare", "Cf-Ray", "synthetic-value"},
		{"imperva", "X-Iinfo", "synthetic-value"},
		{"imperva", "Set-Cookie", "incap_ses_1=synthetic-value"},
		{"akamai", "Server", "AkamaiGHost"},
		{"aws waf", "X-Amzn-RequestId", "synthetic-value"},
		{"sucuri", "X-Sucuri-ID", "synthetic-value"},
		{"safedog", "Safedog-Flow-Item", "synthetic-value"},
		{"yunjiasu", "X-Yunjiasu-Synthetic-Value", "1"},
		{"aliyun", "Server", "Tengine"},
		{"wallarm", "Server", "nginx-wallarm"},
		{"fortiweb", "Set-Cookie", "FORTIWAFSID=synthetic-value"},
		{"f5 big-ip asm", "Set-Cookie", "TS01abc=synthetic-value"},
		{"nws", "X-NWS-Log", "synthetic-value"},
		{"safeline", "X-Safeline-Trace", "synthetic-value"},
		{"generic waf", "WZWS-Ray", "synthetic-value"},
	} {
		t.Run(tc.key+"/"+tc.vendor, func(t *testing.T) {
			resp := &http.Response{StatusCode: 403, Header: http.Header{tc.key: {tc.value}}}
			signal := ClassifyHTTPBlock(resp, []byte("Request blocked: synthetic-value"))
			if signal.Kind != WAFBlocked || signal.Confidence != "high" || signal.Vendor != tc.vendor {
				t.Fatalf("unexpected classification for %s: %+v", tc.key, signal)
			}
			if strings.Contains(strings.Join(signal.Evidence, " "), "synthetic-value") {
				t.Fatalf("raw response value in evidence: %v", signal.Evidence)
			}
		})
	}
}

func TestHTTPBlockRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
		valid bool
	}{
		{"30", 30 * time.Second, true},
		{now.Add(time.Minute).Format(http.TimeFormat), time.Minute, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
		{"-10", 0, false},
		{"9223372036854775807", time.Duration(1<<63 - 1), true},
	} {
		if got, valid := parseBlockRetryAfter(tc.value, now); got != tc.want || valid != tc.valid {
			t.Errorf("Retry-After %q = (%v, %v), want (%v, %v)", tc.value, got, valid, tc.want, tc.valid)
		}
	}
}

func TestHTTPToolsReportBlockClassification(t *testing.T) {
	pacer, _ := testBlockPacer()
	previous := targetBlockPacer
	targetBlockPacer = pacer
	t.Cleanup(func() { targetBlockPacer = previous })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("try later"))
	}))
	defer server.Close()

	get, request := NewHTTPGetTool(), NewHTTPRequestTool("")
	get.Client, request.Client = server.Client(), server.Client()
	for _, tc := range []struct {
		tool Tool
		args string
	}{
		{get, `{"url":"` + server.URL + `/"}`},
		{request, `{"method":"GET","url":"` + server.URL + `/"}`},
	} {
		t.Run(tc.tool.Spec().Name, func(t *testing.T) {
			output, err := tc.tool.Call(context.Background(), tc.args, models.Scope{AllowedDomains: []string{"127.0.0.1"}})
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"status: 429\nblock_classification: rate_limited\nblock_confidence: high\nblock_retry_after_seconds: 30\n",
				"block_evidence: [\"HTTP 429\"]\nblock_advice: ",
				"Content-Type: text/plain\nbody (truncated):\ntry later",
			} {
				if !strings.Contains(output, want) {
					t.Errorf("missing %q in %q", want, output)
				}
			}
			if tc.tool.Spec().Name == "http_request" && !strings.Contains(output, "block_backoff_waited_ms: 30000\n") {
				t.Errorf("second tool did not report the shared cooldown: %q", output)
			}
		})
	}
}
