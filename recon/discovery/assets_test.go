package discovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolveProgramScopeGoogleAndExclusions(t *testing.T) {
	prog := ResolveProgramScope(context.Background(), "Google", "", nil, nil, true)
	if prog == nil {
		t.Fatal("expected non-nil Google program scope")
	}
	if !strings.Contains(strings.ToLower(prog.ProgramName), "google") {
		t.Fatalf("unexpected program name: %q", prog.ProgramName)
	}
	roots := map[string]bool{}
	for _, r := range prog.RootDomains {
		roots[r] = true
	}
	for _, want := range []string{"google.com", "youtube.com", "withgoogle.com", "labs.google", "deepmind.google"} {
		if !roots[want] {
			t.Fatalf("missing expected Google VRP root %q in %v", want, prog.RootDomains)
		}
	}
	for _, excluded := range []string{"my-app.appspot.com", "lh3.googleusercontent.com", "svc.run.app", "blog.blogspot.com"} {
		if !IsExcludedHost(excluded, prog.OutOfScope) {
			t.Fatalf("expected %q to be excluded by Google VRP out-of-scope rules %v", excluded, prog.OutOfScope)
		}
	}
	if IsExcludedHost("aistudio.google.com", prog.OutOfScope) {
		t.Fatal("aistudio.google.com must not be excluded")
	}
}

func TestExtractVendorFromText(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"挖Google", "google"},
		{"挖Google的漏洞", "google"},
		{"挖 Google 全部 SRC 资产", "google"},
		{"挖腾讯SRC", "tencent"},
		{"帮我挖阿里巴巴的漏洞", "alibaba"},
		{"挖 Shopify 的漏洞", "Shopify"},
		{"帮我看看当前任务进度", ""},
	}
	for _, tc := range cases {
		if got := ExtractVendorFromText(tc.in); got != tc.want {
			t.Errorf("ExtractVendorFromText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCollectAssetsVendorSRCAndExplicitBoundaries(t *testing.T) {
	// Local fake HTTP target responder for probing test.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "gws-test")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><head><title>Test Studio</title></head><body>__NEXT_DATA__</body></html>"))
	}))
	defer srv.Close()

	// Route probeClient requests for any host to our local test server.
	probeClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			u, _ := clone.URL.Parse(srv.URL)
			clone.URL = u
			clone.Host = req.URL.Host
			return srv.Client().Transport.RoundTrip(clone)
		}),
	}

	report, err := CollectAssets(context.Background(), AssetDiscoveryRequest{
		Mode:                  "vendor_src",
		Vendor:                "Google",
		MaxRoots:              2,
		MaxHosts:              10,
		ProbeLive:             true,
		MaxProbe:              3,
		SkipRemoteBountyFeeds: true,
		SkipPassiveNetwork:    true,
		ProbeClient:           probeClient,
		AssetXLookup: func(_ context.Context, vendor string, _ []string) (*AssetXVendorHit, error) {
			return &AssetXVendorHit{
				VendorID:   1,
				VendorName: "Google",
				Subdomains: []string{
					"api.google.com",
					"evil-user.appspot.com",        // must be excluded by official out-of-scope
					"leak.googleusercontent.com",   // must be excluded by official out-of-scope
					"blocked-internal.google.com",  // will be blocked by AllowHost
					"unrelated.example.org",        // outside targetRoots -> dropped
				},
			}, nil
		},
		AllowHost: func(host string) (bool, string) {
			if host == "blocked-internal.google.com" {
				return false, "asset gate denied"
			}
			return true, ""
		},
		ResolveFunc: func(_ context.Context, host string) ([]string, string, error) {
			return []string{"142.250.1.1"}, "", nil
		},
	})
	if err != nil {
		t.Fatalf("CollectAssets vendor_src failed: %v", err)
	}
	if report.ExcludedCount < 2 {
		t.Fatalf("expected out-of-scope hosts filtered, ExcludedCount=%d", report.ExcludedCount)
	}
	if report.BlockedCount != 1 {
		t.Fatalf("expected 1 blocked host, got %d", report.BlockedCount)
	}
	if report.LiveHTTPCount != 3 {
		t.Fatalf("expected 3 live HTTP hosts probed, got %d", report.LiveHTTPCount)
	}
	for _, h := range report.Hosts {
		if strings.HasSuffix(h.Host, "appspot.com") || strings.HasSuffix(h.Host, "googleusercontent.com") || h.Host == "blocked-internal.google.com" || h.Host == "unrelated.example.org" {
			t.Fatalf("forbidden host leaked into results: %+v", h)
		}
	}
	if report.Hosts[0].Title != "Test Studio" || report.Hosts[0].Server != "gws-test" {
		t.Fatalf("expected probed title/server metadata, got %+v", report.Hosts[0])
	}

	// Verify explicit subdomains mode strictly bounds to requested domains.
	explicitRep, err := CollectAssets(context.Background(), AssetDiscoveryRequest{
		Mode:                  "subdomains",
		Domains:               []string{"aistudio.google.com"},
		MaxHosts:              10,
		ProbeLive:             false,
		SkipRemoteBountyFeeds: true,
		SkipPassiveNetwork:    true,
		SkipDNS:               true,
		AssetXLookup: func(_ context.Context, _ string, domains []string) (*AssetXVendorHit, error) {
			return &AssetXVendorHit{
				Subdomains: []string{
					"api.aistudio.google.com",
					"cloud.google.com", // outside explicit aistudio.google.com -> must NOT leak
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("CollectAssets subdomains failed: %v", err)
	}
	for _, h := range explicitRep.Hosts {
		if h.Host != "aistudio.google.com" && !strings.HasSuffix(h.Host, ".aistudio.google.com") {
			t.Fatalf("explicit subdomains mode leaked out-of-scope host %q", h.Host)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
