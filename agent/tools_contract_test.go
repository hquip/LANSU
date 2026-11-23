package agent

import (
	"context"
	"encoding/json"
	"testing"

	nativeTool "xbai/tool"

	"lansu/recon/contract"
)

func TestResolveContractURL(t *testing.T) {
	cases := []struct {
		ep       contract.Endpoint
		override string
		want     string
		ok       bool
	}{
		{contract.Endpoint{Method: "GET", Path: "/users", Base: "https://api.example.com"}, "", "https://api.example.com/users", true},
		{contract.Endpoint{Method: "GET", Path: "/users"}, "http://127.0.0.1:8787", "http://127.0.0.1:8787/users", true},
		{contract.Endpoint{Method: "GET", Path: "/x", Base: "{{baseUrl}}"}, "https://h", "https://h/x", true},
		{contract.Endpoint{Method: "GET", Path: "users"}, "https://h/", "https://h/users", true},
		{contract.Endpoint{Method: "GET", Path: "/x"}, "", "", false},
		{contract.Endpoint{Method: "GET", Path: "/x", Base: "{{v}}"}, "", "", false},
		{contract.Endpoint{Method: "GET", Path: "/x", Base: "ftp://h"}, "", "", false},
		{contract.Endpoint{Method: "GET", Path: "/x", Base: "https://{{host}}"}, "", "", false},
		{contract.Endpoint{Method: "GET", Path: "/x", Base: "https://{{host}}"}, "https://fixture.test", "", false},
		{contract.Endpoint{Method: "GET", Path: "/x/{id}", Base: "https://fixture.test"}, "", "https://fixture.test/x/{id}", true},
	}
	for i, c := range cases {
		got, ok := resolveContractURL(c.ep, c.override)
		if got != c.want || ok != c.ok {
			t.Errorf("case %d: got (%q,%v) want (%q,%v)", i, got, ok, c.want, c.ok)
		}
	}
}

func TestContractParams(t *testing.T) {
	ep := contract.Endpoint{
		Parameters: []contract.Parameter{{Name: "id", Location: "path", Type: "string", Required: true}},
		Operations: []contract.Operation{{Name: "q", Parameters: []contract.Parameter{{Name: "f", Location: "query", Type: "int"}}}},
	}
	got := contractParams(ep)
	if len(got) != 2 {
		t.Fatalf("want 2 params, got %d: %v", len(got), got)
	}
	if got[0]["location"] != "path" || got[0]["name"] != "id" || got[0]["required"] != true {
		t.Errorf("unexpected first param: %v", got[0])
	}
	if contractParams(contract.Endpoint{}) != nil {
		t.Errorf("empty endpoint should yield nil params")
	}
}

func callImportContract(t *testing.T, ts *ToolSet, payload any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(payload)
	tool := ts.importAPIContract()
	res, err := nativeTool.CallResult(context.Background(), tool, raw, nil)
	if err != nil {
		t.Fatalf("importAPIContract Call error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	return out
}

func TestImportAPIContractOpenAPI(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE root_domain='contract-test.com' OR domain='contract-test.com'`)

	spec := `{
      "openapi": "3.0.0",
      "info": {"title": "t", "version": "1"},
      "servers": [{"url": "https://contract-test.com"}],
      "paths": {
        "/users/{id}": {
          "get": {"parameters": [{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]},
          "post": {}
        },
        "/health": {"get": {}}
      }
    }`

	out := callImportContract(t, ts, map[string]any{"content": spec, "format": "openapi"})
	if imp, _ := out["imported"].(float64); imp != 3 {
		t.Fatalf("want 3 imported, got %v (out=%v)", out["imported"], out)
	}
	if errs, ok := out["errors"]; ok {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestImportAPIContractNeedsBase(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())

	// Swagger 2.0 with only a relative basePath and no host -> needs override base.
	spec := `{"swagger":"2.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{}}}}`
	out := callImportContract(t, ts, map[string]any{"content": spec})
	if skip, _ := out["skipped"].(float64); skip < 1 {
		t.Fatalf("want endpoint skipped for missing base, out=%v", out)
	}
}

func TestImportAPIContractRespectsHostBlocks(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	for _, r := range [][2]string{{"exact_domain", "blocked-contract.example.test"}, {"cidr", "192.0.2.0/24"}} {
		rule, err := d.CreateAssetInterceptRule(r[0], r[1], "", true)
		if err != nil {
			t.Fatal(err)
		}
		defer d.DeleteAssetInterceptRule(rule.ID)
	}
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	spec := `{"openapi":"3.0.0","servers":[{"url":"https://blocked-contract.example.test"},{"url":"http://192.0.2.8"}],"paths":{"/health":{"get":{}}}}`
	out := callImportContract(t, ts, map[string]any{"content": spec})
	if out["imported"] != float64(0) || out["skipped"] != float64(2) {
		t.Fatalf("blocked endpoints should not be inserted: %v", out)
	}
}

func TestResolveContractURLRelativeAndSchemeless(t *testing.T) {
	cases := []struct {
		base, override, want string
		ok                   bool
	}{
		{"/api/v1", "https://h", "https://h/api/v1/users", true},
		{"/api/v1", "", "", false},
		{"//h.example", "", "https://h.example/users", true},
		{"//h.example", "http://127.0.0.1", "http://h.example/users", true},
	}
	for i, c := range cases {
		got, ok := resolveContractURL(contract.Endpoint{Method: "GET", Path: "/users", Base: c.base}, c.override)
		if got != c.want || ok != c.ok {
			t.Errorf("case %d: got (%q,%v) want (%q,%v)", i, got, ok, c.want, c.ok)
		}
	}
}

func TestContractParamsKeepOperation(t *testing.T) {
	ep := contract.Endpoint{Operations: []contract.Operation{
		{Name: "getUser", Kind: "query", Parameters: []contract.Parameter{{Name: "id", Location: "argument", Type: "ID"}}},
		{Name: "ping", Kind: "query"},
	}}
	got := contractParams(ep)
	if len(got) != 2 || got[0]["operation"] != "getUser" || got[1]["operation"] != "ping" {
		t.Fatalf("operations not preserved: %v", got)
	}
}
