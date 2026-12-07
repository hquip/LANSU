package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"lansu/egress"
	"lansu/hosttools"
	"lansu/mihomo"
)

func TestPhase1ParseSubscriptionClashAndURI(t *testing.T) {
	clashYAML := `
mixed-port: 7897
proxies:
  - name: "剩余流量: 100 GB"
    type: http
    server: 1.1.1.1
    port: 80
  - name: "HK-HTTP"
    type: http
    server: 203.0.113.10
    port: 8080
  - name: "JP-VLESS"
    type: vless
    server: 203.0.113.20
    port: 443
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - "HK-HTTP"
      - "JP-VLESS"
`
	res := parseSubscriptionText(clashYAML)
	if res.Format != "clash" {
		t.Fatalf("format=%q want clash", res.Format)
	}
	if res.Ignored != 1 {
		t.Fatalf("ignored=%d want 1", res.Ignored)
	}
	if res.DirectNodes != 1 || len(res.Supported) != 1 {
		t.Fatalf("direct=%d supported=%v want 1", res.DirectNodes, res.Supported)
	}
	if res.Unsupported != 1 {
		t.Fatalf("unsupported=%d want 1", res.Unsupported)
	}
	if len(res.Nodes) != 2 || len(res.Groups) != 1 {
		t.Fatalf("nodes=%d groups=%d want 2,1", len(res.Nodes), len(res.Groups))
	}

	uriRes := parseSubscriptionText("http://203.0.113.1:8080\nsocks5://203.0.113.2:1080\nvmess://abc\n")
	if uriRes.Format != "uri" || uriRes.DirectNodes != 2 || uriRes.Unsupported != 1 {
		t.Fatalf("unexpected uri parse: %+v", uriRes)
	}
}

func TestPhase1HandlersSmoke(t *testing.T) {
	s := &Server{
		mihomo:     mihomo.New(t.TempDir()),
		egress:     egress.NewManager(),
		hostRunner: hosttools.NewRunner(),
	}

	// 1. mihomo status
	rr := httptest.NewRecorder()
	s.proxyPoolMihomoStatus(rr, httptest.NewRequest(http.MethodGet, "/api/proxypool/mihomo", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("mihomo status HTTP=%d body=%s", rr.Code, rr.Body.String())
	}
	var mh map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &mh); err != nil || mh["ok"] != true {
		t.Fatalf("unexpected mihomo status payload: %s", rr.Body.String())
	}

	// 2. hostenv status
	rr2 := httptest.NewRecorder()
	s.hostenvStatus(rr2, httptest.NewRequest(http.MethodGet, "/api/hostenv/status", nil))
	if rr2.Code != http.StatusOK {
		t.Fatalf("hostenv status HTTP=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var he struct {
		TotalCount int `json:"total_count"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &he); err != nil || he.TotalCount == 0 {
		t.Fatalf("unexpected hostenv status: %s", rr2.Body.String())
	}

	// 3. egress list without pg returns empty array
	rr3 := httptest.NewRecorder()
	s.listSSHProviders(rr3, httptest.NewRequest(http.MethodGet, "/api/egress/ssh", nil))
	if rr3.Code != http.StatusOK {
		t.Fatalf("egress list HTTP=%d body=%s", rr3.Code, rr3.Body.String())
	}
}
