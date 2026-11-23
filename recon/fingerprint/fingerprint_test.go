package fingerprint

import (
	"slices"
	"strings"
	"testing"
)

func TestFingerprintRules(t *testing.T) {
	headerSignal := func(key, value string) Signals {
		return Signals{Headers: map[string]string{key: value}}
	}
	for _, tc := range []struct {
		name string
		in   Signals
		want []string
	}{
		{"nginx", headerSignal("sErVeR", "NGINX/1"), []string{"nginx"}},
		{"apache", headerSignal("Server", "Apache/2"), []string{"apache"}},
		{"iis", headerSignal("Server", "Microsoft-IIS/10"), []string{"iis"}},
		{"express", headerSignal("X-PoWeReD-By", "Express"), []string{"express", "nodejs"}},
		{"nodejs", headerSignal("X-Powered-By", "Node.js"), []string{"nodejs"}},
		{"php header", headerSignal("X-Powered-By", "PHP/8"), []string{"php"}},
		{"php set-cookie", headerSignal("SeT-cOoKiE", "xx=y; Expires=Wed, 21 Oct 2015 07:28:00 GMT, PHPSESSID=redacted; HttpOnly"), []string{"php"}},
		{"java", Signals{Cookies: []string{"JSESSIONID"}}, []string{"java"}},
		{"spring header", headerSignal("X-APPLICATION-CONTEXT", "service:8080"), []string{"spring"}},
		{"spring body", Signals{Body: "<h1>Whitelabel Error Page</h1>", StatusCode: 404}, []string{"spring"}},
		{"django", headerSignal("Cookie", "visitor=yes; csrftoken=redacted"), []string{"django", "python"}},
		{"laravel", Signals{Cookies: []string{"laravel_session=redacted"}}, []string{"laravel"}},
		{"wordpress path", Signals{Body: `<link href="/wp-content/style.css">`}, []string{"wordpress"}},
		{"wordpress generator", Signals{Body: `<meta content="WordPress 6.x" name=generator>`}, []string{"wordpress"}},
		{"tomcat coyote", headerSignal("Server", "Apache-Coyote/1.1"), []string{"tomcat"}},
		{"tomcat banner", headerSignal("Server", "Apache Tomcat/10"), []string{"tomcat"}},
		{"tomcat title", Signals{Title: "HTTP Status 404 – Apache Tomcat"}, []string{"tomcat"}},
		{"jenkins header", headerSignal("x-JENKINS", "2.x"), []string{"jenkins"}},
		{"jenkins title", Signals{Title: "Dashboard [Jenkins]"}, []string{"jenkins"}},
		{"jenkins favicon", Signals{FaviconMMH3: " 81586312 "}, []string{"jenkins"}},
		{"kubernetes server", headerSignal("Server", "kube-apiserver"), []string{"kubernetes"}},
		{"kubernetes flow", headerSignal("X-Kubernetes-Pf-Flowschema-Uid", "flow-id"), []string{"kubernetes"}},
		{"kubernetes priority", headerSignal("X-Kubernetes-Pf-Prioritylevel-Uid", "priority-id"), []string{"kubernetes"}},
		{"traefik", headerSignal("Server", "Traefik"), []string{"traefik"}},
		{"cloudflare ray", headerSignal("cf-Ray", "ray-id"), []string{"cloudflare"}},
		{"cloudflare server", headerSignal("Server", "cloudflare"), []string{"cloudflare"}},
		{"no incidental match", Signals{
			Headers: map[string]string{"Server": "my-nginx", "Set-Cookie": "other=phpseSSID; JSESSIONID=not-a-cookie", "CF-Ray": ""},
			Body:    `<meta name="description" content="WordPress"> <meta name="generator" content="a different CMS">`,
			Cookies: []string{"not_laravel_session=abc"},
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Tags(Fingerprint(tc.in)); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFingerprintDeterministicPrecedence(t *testing.T) {
	in := Signals{
		Headers: map[string]string{"Server": "cloudflare", "sErVeR": "nginx/1", "CF-RAY": "fixture-marker",
			"X-Powered-By": "php/8", "X-Jenkins": "fixture-marker"},
		Cookies: []string{"PHPSESSID=fixture-marker"},
		Title:   "Dashboard [Jenkins]", FaviconMMH3: "81586312",
	}
	want := []Match{
		{"cloudflare", waf, "header: cf-ray", high},
		{"jenkins", other, "header: x-jenkins", high},
		{"nginx", server, "server: nginx", high},
		{"php", language, "x-powered-by: php", high},
	}
	for i := 0; i < 20; i++ {
		got := Fingerprint(in)
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		for _, m := range got {
			if strings.Contains(m.Evidence, "fixture-marker") {
				t.Fatalf("raw input disclosed in evidence: %+v", m)
			}
		}
	}
}

func TestFingerprintTagsPure(t *testing.T) {
	in := []Match{{Tech: " PHP "}, {Tech: "SPRING"}, {Tech: "php"}, {Tech: ""}}
	before := slices.Clone(in)
	if got := Tags(in); !slices.Equal(got, []string{"php", "spring"}) || !slices.Equal(in, before) {
		t.Fatalf("got %v; input after Tags: %v", got, in)
	}
}
