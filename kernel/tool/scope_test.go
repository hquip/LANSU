package tool

import (
	"testing"

	models "xbai/scope"
)

func TestURLInScope(t *testing.T) {
	scope := models.Scope{AllowedDomains: []string{"example.com", "*.test.org"}, AllowedURLs: []string{"https://api.acme.io/v1"}}
	for _, test := range []struct {
		url  string
		want bool
	}{
		{"https://example.com/login", true},
		{"http://www.example.com", true},
		{"https://a.b.test.org/x", true},
		{"https://api.acme.io/v1/users", true},
		{"https://api.acme.io/v10", false},
		{"http://api.acme.io/v1", false},
		{"https://api.acme.io:8443/v1", false},
		{"https://api.acme.io/v1/../admin", false},
		{"https://evil.com", false},
		{"https://notexample.com", false},
		{"ftp://example.com", false},
		{"https://example.com.evil.com", false},
	} {
		if _, got := URLInScope(test.url, scope); got != test.want {
			t.Errorf("URLInScope(%q) = %v, want %v", test.url, got, test.want)
		}
	}
}

func TestAllowedURLConstrainsOriginPathAndOptionalQuery(t *testing.T) {
	scope := models.Scope{AllowedURLs: []string{"https://api.example.test:8443/v1/account", "https://fixed.example.test/check?tenant=one"}}
	for _, raw := range []string{
		"https://api.example.test:8443/v1/account",
		"https://api.example.test:8443/v1/account/profile?id=1",
		"https://fixed.example.test/check?tenant=one",
	} {
		if _, ok := URLInScope(raw, scope); !ok {
			t.Errorf("authorized URL rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		"https://api.example.test/v1/account",
		"http://api.example.test:8443/v1/account",
		"https://api.example.test:8443/v1/accounts",
		"https://api.example.test:8443/admin",
		"https://fixed.example.test/check?tenant=two",
	} {
		if _, ok := URLInScope(raw, scope); ok {
			t.Errorf("out-of-prefix URL accepted: %s", raw)
		}
	}
}

func TestURLInScopeEmptyScopeDenies(t *testing.T) {
	if _, ok := URLInScope("https://example.com", models.Scope{}); ok {
		t.Fatal("empty scope must deny")
	}
}

func TestURLInScopeExclusionsOverrideAllowedScope(t *testing.T) {
	scope := models.Scope{
		AllowedDomains:  []string{"example.test"},
		ExcludedTargets: []string{"admin.example.test", "https://api.example.test/private"},
	}
	if _, ok := URLInScope("https://admin.example.test/", scope); ok {
		t.Fatal("excluded subdomain was allowed")
	}
	if _, ok := URLInScope("https://api.example.test/private/export", scope); ok {
		t.Fatal("excluded URL prefix was allowed")
	}
	for _, raw := range []string{
		"https://api.example.test/private%2Fadmin",
		"https://api.example.test/private%5Cadmin",
		"https://api.example.test/private%252Fadmin",
	} {
		if _, ok := URLInScope(raw, scope); ok {
			t.Fatalf("ambiguous encoded exclusion path was allowed: %s", raw)
		}
	}
	if _, ok := URLInScope("https://api.example.test/public", scope); !ok {
		t.Fatal("non-excluded authorized URL was rejected")
	}
}

func TestURLInScopeIPv6LiteralsMatchOnlyTheSelectedAddress(t *testing.T) {
	for _, allowed := range []string{"::1", "[::1]", "http://[::1]"} {
		scope := models.Scope{AllowedDomains: []string{allowed}}
		if _, ok := URLInScope("http://[::1]:8080/fixture", scope); !ok {
			t.Fatalf("selected IPv6 address rejected for %q", allowed)
		}
		if _, ok := URLInScope("http://[::2]:8080/fixture", scope); ok {
			t.Fatalf("different IPv6 address accepted for %q", allowed)
		}
		scope.ExcludedTargets = []string{"::1"}
		if _, ok := URLInScope("http://[::1]:8080/fixture", scope); ok {
			t.Fatal("IPv6 exclusion did not override the allowed address")
		}
	}
}
