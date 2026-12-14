package vulnintel

import (
	"strings"
	"testing"
)

func TestProductTokensReusesLinker(t *testing.T) {
	cases := []struct {
		in       string
		contains []string // tokens that must be present (alias expansion included)
	}{
		{"Apache httpd 2.4.49", []string{"apache", "httpd", "http_server"}},
		{"nginx/1.24", []string{"nginx"}},
		{"Apache Tomcat/9.0.30", []string{"tomcat", "apache_tomcat"}},
		{"ThinkPHP 5.0", []string{"thinkphp"}},
	}
	for _, tc := range cases {
		got := map[string]bool{}
		for _, tok := range ProductTokens(tc.in) {
			got[tok] = true
		}
		for _, want := range tc.contains {
			if !got[want] {
				t.Errorf("ProductTokens(%q) missing %q, got %v", tc.in, want, ProductTokens(tc.in))
			}
		}
	}
}

func TestExtractVersion(t *testing.T) {
	cases := map[string]string{
		"Apache httpd 2.4.49":  "2.4.49",
		"nginx/1.24":           "1.24",
		"Apache Tomcat/9.0.30": "9.0.30",
		"v12 framework":        "12",
		"Tomcat":               "",
		"ThinkPHP":             "",
	}
	for in, want := range cases {
		if got := ExtractVersion(in); got != want {
			t.Errorf("ExtractVersion(%q) = %q want %q", in, got, want)
		}
	}
}

func TestExtractVersionNoFalsePositiveOnProduct(t *testing.T) {
	// 纯产品名/单段数字不应被当成版本（与 isVersionish 的双数字+点/ v 前缀一致）。
	for _, s := range []string{"iis", "weblogic", "log4j"} {
		if v := ExtractVersion(s); v != "" {
			t.Errorf("ExtractVersion(%q) = %q, want empty", s, v)
		}
	}
	if !strings.HasPrefix(ExtractVersion("spring v5.3.18"), "5") {
		t.Errorf("expected version from 'spring v5.3.18'")
	}
}

func TestProductQueriesSeparatesVendorWord(t *testing.T) {
	cases := []struct{ in, versioned, ctx string }{
		{"Apache httpd 2.4.49", "httpd http_server", "apache"},
		{"Apache Tomcat/9.0.30", "tomcat apache_tomcat", "apache"},
		{"nginx/1.24", "nginx", ""},
		{"ThinkPHP 5.0", "thinkphp", ""},
	}
	for _, tc := range cases {
		v, c := ProductQueries(tc.in)
		if strings.Join(v, " ") != tc.versioned || strings.Join(c, " ") != tc.ctx {
			t.Errorf("ProductQueries(%q) = %v / %v, want %q / %q", tc.in, v, c, tc.versioned, tc.ctx)
		}
	}
}
