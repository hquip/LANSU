//go:build windows

package mp

import (
	"strings"
	"testing"
)

func TestNormalizeTargetURL(t *testing.T) {
	cases := []struct {
		in      string
		wantURL string
		wantQ   string
	}{
		{"", HomeURL, ""},
		{"about:blank", "about:blank", ""},
		{"https://mp.weixin.qq.com/s/abc", "https://mp.weixin.qq.com/s/abc", ""},
		{"mp.weixin.qq.com/s/xyz", "https://mp.weixin.qq.com/s/xyz", ""},
		{"小米安全中心", "https://m.sogou.com/web/searchList.jsp?keyword=site%3Amp.weixin.qq.com+%E5%B0%8F%E7%B1%B3%E5%AE%89%E5%85%A8%E4%B8%AD%E5%BF%83", "小米安全中心"},
	}
	for _, tc := range cases {
		gotURL, gotQ := NormalizeTargetURL(tc.in)
		if gotURL != tc.wantURL || gotQ != tc.wantQ {
			t.Fatalf("NormalizeTargetURL(%q) = (%q, %q), want (%q, %q)", tc.in, gotURL, gotQ, tc.wantURL, tc.wantQ)
		}
	}
	if !strings.Contains(wxBridgeInitScript, "WeixinJSBridgeReady") {
		t.Fatalf("bridge script missing WeixinJSBridgeReady")
	}
}
