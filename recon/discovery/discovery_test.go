package discovery

import (
	"strings"
	"testing"
)

func TestCandidatePathsDedupAndKinds(t *testing.T) {
	c := CandidatePaths([]string{"/api/", "api", "/index.php"}, true, true, true, 0)
	if len(c) == 0 || len(c) > MaxCandidates {
		t.Fatalf("unexpected candidate count %d", len(c))
	}
	seen := map[string]bool{}
	kinds := map[string]int{}
	for _, x := range c {
		if seen[x.Path] {
			t.Fatalf("duplicate candidate %q", x.Path)
		}
		seen[x.Path] = true
		kinds[x.Kind]++
	}
	if kinds["dir"] == 0 || kinds["file"] == 0 || kinds["backup"] == 0 {
		t.Fatalf("expected all kinds, got %v", kinds)
	}
	if !seen["index.php.bak"] && !seen["index.php~"] {
		t.Fatalf("expected backup variants of seed file")
	}
	if got := CandidatePaths(nil, true, true, true, 5); len(got) != 5 {
		t.Fatalf("max not honored: %d", len(got))
	}
	if got := CandidatePaths(nil, false, false, false, 0); len(got) != 0 {
		t.Fatalf("all kinds disabled should yield nothing, got %d", len(got))
	}
}

func TestInferType(t *testing.T) {
	cases := map[string]string{"42": "integer", "-3": "integer", "3.14": "number", "true": "boolean", "abc": "string", "": "string"}
	for in, want := range cases {
		if got := InferType(in); got != want {
			t.Errorf("InferType(%q)=%q want %q", in, got, want)
		}
	}
}

func TestExtractParamsHTMLJSONQuery(t *testing.T) {
	html := `<form action="/login" method="post"><input name="username"><input type="hidden" name="csrf_token" value="x"></form><a href="/item?id=7&debug=true">x</a>`
	ps := ExtractParams(html, "text/html")
	byName := map[string]Param{}
	for _, p := range ps {
		byName[p.Name] = p
	}
	if _, ok := byName["username"]; !ok {
		t.Fatalf("form input not extracted: %+v", ps)
	}
	if p, ok := byName["id"]; !ok || p.Location != "query" || p.Type != "integer" {
		t.Fatalf("query id not typed: %+v", byName["id"])
	}
	if p, ok := byName["debug"]; !ok || p.Type != "boolean" {
		t.Fatalf("query debug not typed: %+v", byName["debug"])
	}
	js := ExtractParams(`{"user_id": 12, "price": 1.5, "name": "a"}`, "application/json")
	jm := map[string]string{}
	for _, p := range js {
		jm[p.Name] = p.Type
	}
	if jm["user_id"] != "integer" || jm["price"] != "number" || jm["name"] != "string" {
		t.Fatalf("json keys not typed: %v", jm)
	}
}

func TestExtractEndpointsSameHostOnly(t *testing.T) {
	body := `<script>fetch("/api/v1/users?id=1");axios.get('/api/v1/orders');</script><a href="https://evil.example.com/x">x</a><a href="/about">a</a>`
	eps := ExtractEndpoints(body, "text/html", "http://127.0.0.1:8080/")
	urls := map[string]bool{}
	for _, e := range eps {
		urls[e.URL] = true
		if e.URL == "https://evil.example.com/x" {
			t.Fatalf("cross-host endpoint leaked: %+v", e)
		}
	}
	if !urls["http://127.0.0.1:8080/api/v1/orders"] {
		t.Fatalf("js route not extracted: %v", urls)
	}
	found := false
	for u := range urls {
		if len(u) >= len("http://127.0.0.1:8080/api/v1/users") && u[:len("http://127.0.0.1:8080/api/v1/users")] == "http://127.0.0.1:8080/api/v1/users" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fetch route not extracted: %v", urls)
	}
}

func TestDictionaryParamsNonEmpty(t *testing.T) {
	if len(DictionaryParams()) < 10 {
		t.Fatalf("dictionary too small")
	}
}

func TestExtractEndpointsFormParamsAttachToAction(t *testing.T) {
	body := `<form action="/login" method="post"><input name="username"><input name="password"></form>` +
		`<form action="/search"><input name="q"></form>`
	eps := ExtractEndpoints(body, "text/html", "http://127.0.0.1:8080/home")
	var login, search *Endpoint
	for i := range eps {
		switch {
		case eps[i].Method == "POST" && eps[i].URL == "http://127.0.0.1:8080/login":
			login = &eps[i]
		case eps[i].Method == "GET" && eps[i].URL == "http://127.0.0.1:8080/search":
			search = &eps[i]
		}
	}
	if login == nil || len(login.Params) != 2 || login.Params[0].Location != "body" {
		t.Fatalf("POST form params not attached to action: %+v", eps)
	}
	if search == nil || len(search.Params) != 1 || search.Params[0].Location != "query" {
		t.Fatalf("GET form params not attached to action: %+v", eps)
	}
}

func TestQueryParamsOwnURLOnly(t *testing.T) {
	ps := QueryParams("http://127.0.0.1/item?id=7&debug=true")
	if len(ps) != 2 || ps[0].Name != "debug" || ps[0].Type != "boolean" || ps[1].Name != "id" || ps[1].Type != "integer" {
		t.Fatalf("unexpected own-url params: %+v", ps)
	}
	if QueryParams("http://127.0.0.1/") != nil {
		t.Fatalf("no query should yield nil")
	}
}

func TestExtractEndpointsFormEdgeCases(t *testing.T) {
	body := `<form action=/a method=post><input name="x"></form>` +
		`<form method="post" action="/a"><input name="y"></form>` +
		`<form data-action="/wrong" action="/real?stale=1"><input name="q"></form>` +
		`<form method="dialog" action="/never"><input name="z"></form>` +
		`<form method="put" action="/p"><input name="w"></form>`
	eps := ExtractEndpoints(body, "text/html", "http://127.0.0.1/page")
	byKey := map[string]Endpoint{}
	for _, e := range eps {
		byKey[e.Method+" "+e.URL] = e
	}
	if a := byKey["POST http://127.0.0.1/a"]; len(a.Params) != 2 {
		t.Fatalf("shared-action forms not merged: %+v", eps)
	}
	r, ok := byKey["GET http://127.0.0.1/real"]
	if !ok || len(r.Params) != 1 || r.Params[0].Name != "q" {
		t.Fatalf("GET form should drop action query and ignore data-action: %+v", eps)
	}
	if _, bad := byKey["GET http://127.0.0.1/wrong"]; bad {
		if len(byKey["GET http://127.0.0.1/wrong"].Params) > 0 {
			t.Fatalf("fields attached to data-action URL: %+v", eps)
		}
	}
	for k := range byKey {
		if strings.Contains(k, "/never") && strings.HasPrefix(k, "DIALOG") {
			t.Fatalf("dialog form registered: %s", k)
		}
	}
	if p, ok := byKey["GET http://127.0.0.1/p"]; !ok || len(p.Params) != 1 || p.Params[0].Location != "query" {
		t.Fatalf("invalid method should fall back to GET: %+v", eps)
	}
}

func TestExtractEndpointsGetFormActionQuery(t *testing.T) {
	body := `<form action="?view=list"><input name="q"></form><form action="/real?stale=1"><input name="k"></form>`
	eps := ExtractEndpoints(body, "text/html", "http://127.0.0.1/page?old=1")
	byKey := map[string]Endpoint{}
	for _, e := range eps {
		byKey[e.Method+" "+e.URL] = e
	}
	if p, ok := byKey["GET http://127.0.0.1/page"]; !ok || len(p.Params) != 1 || p.Params[0].Name != "q" {
		t.Fatalf("query-only action should submit to current page: %+v", eps)
	}
	for k := range byKey {
		if strings.Contains(k, "stale=1") || strings.Contains(k, "view=list") {
			t.Fatalf("discarded form query recorded as endpoint %q: %+v", k, eps)
		}
	}
}
