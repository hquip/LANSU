package contract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string, format Format, location string) []Endpoint {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(data, format, location)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func requireInventory(t *testing.T, want, got []Endpoint) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		w, _ := json.Marshal(want)
		g, _ := json.Marshal(got)
		t.Fatalf("want %s\n got %s", w, g)
	}
}

func TestOpenAPI(t *testing.T) {
	requireInventory(t, []Endpoint{
		{Method: "GET", Path: "/items/{id}", Base: "/internal", Source: OpenAPI,
			Parameters: []Parameter{{"id", "path", "integer", true}, {"expanded", "query", "string", false}}},
		{Method: "PATCH", Path: "/items/{id}", Base: "https://catalog.example.test/api", Source: OpenAPI,
			Parameters: []Parameter{
				{"labels", "body", "array<string>", true}, {"locale", "cookie", "string", false},
				{"id", "path", "integer", true}, {"expanded", "query", "boolean", false},
			}, ContentTypes: []string{"application/json"}, AuthHints: []string{"auth:bearer"}},
	}, fixture(t, "openapi.yaml", "", ""))
}

func TestSwagger(t *testing.T) {
	requireInventory(t, []Endpoint{
		{Method: "POST", Path: "/products", Base: "https://catalog.example.test/v2", Source: Swagger,
			Parameters:   []Parameter{{"asset", "body", "file", true}, {"X-Trace", "header", "string", false}},
			ContentTypes: []string{"multipart/form-data"}, AuthHints: []string{"key:apiKey"}},
	}, fixture(t, "swagger.json", "", ""))
}

func TestGraphQL(t *testing.T) {
	requireInventory(t, []Endpoint{
		{Method: "POST", Path: "/gateway", Base: "https://catalog.example.test", Source: GraphQL,
			ContentTypes: []string{"application/json"},
			Parameters: []Parameter{
				{"operationName", "body", "string", false}, {"query", "body", "string", true},
				{"variables", "body", "object", false},
			},
			Operations: []Operation{
				{Name: "update", Kind: "mutation", Parameters: []Parameter{{"dryRun", "body", "Boolean!", false}}},
				{Name: "items", Kind: "query", Parameters: []Parameter{{"ids", "body", "[ID!]!", true}}},
			}},
	}, fixture(t, "graphql.json", "", "https://catalog.example.test/gateway"))
}

func TestPostman(t *testing.T) {
	got := fixture(t, "postman.json", "", "")
	serialized, err := json.Marshal(got)
	if err != nil || strings.Contains(string(serialized), "fixture-secret") {
		t.Fatalf("example values must not appear in the inventory: %s (%v)", serialized, err)
	}
	requireInventory(t, []Endpoint{
		{Method: "GET", Path: "/ping", Base: "https://catalog.example.test", Source: Postman},
		{Method: "POST", Path: "/items/:id", Base: "{{baseUrl}}", Source: Postman,
			Parameters: []Parameter{
				{"enabled", "body", "boolean", false}, {"title", "body", "string", false},
				{"Authorization", "header", "string", false}, {"id", "path", "string", true},
				{"filter", "query", "string", false},
			}, ContentTypes: []string{"application/json"}, AuthHints: []string{"bearer"}},
	}, got)
}

func TestWSDL(t *testing.T) {
	requireInventory(t, []Endpoint{
		{Method: "POST", Path: "/soap", Base: "https://catalog.example.test", Source: WSDL,
			ContentTypes: []string{"text/xml"},
			Operations: []Operation{
				{Name: "Lookup", Kind: "soap", Parameters: []Parameter{
					{"id", "body", "integer", true}, {"label", "body", "array<string>", false},
				}},
				{Name: "Ping", Kind: "soap"},
			}},
	}, fixture(t, "service.wsdl", "", ""))
}

func TestJavaScript(t *testing.T) {
	requireInventory(t, []Endpoint{
		{Method: "DELETE", Path: "/catalog/:id", Source: JS, Parameters: []Parameter{{"id", "path", "string", true}}},
		{Method: "GET", Path: "/panel", Source: JS},
		{Method: "GET", Path: "/panel/item/:itemID", Source: JS, Parameters: []Parameter{{"itemID", "path", "string", true}}},
		{Method: "GET", Path: "/server/:id", Source: JS, Parameters: []Parameter{{"id", "path", "string", true}}},
		{Method: "PATCH", Path: "/settings", Source: JS, ContentTypes: []string{"application/json"},
			Parameters: []Parameter{{"enabled", "body", "boolean", false}, {"Content-Type", "header", "string", false}}},
		{Method: "GET", Path: "/status", Source: JS, Parameters: []Parameter{{"detail", "query", "string", false}}},
		{Method: "POST", Path: "/catalog", Base: "https://catalog.example.test/api", Source: JS,
			Parameters: []Parameter{{"enabled", "body", "boolean", false}, {"page", "query", "number", false}}},
	}, fixture(t, "routes.js", JS, ""))
}

func TestRejectedContracts(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		format      Format
	}{
		{"empty", "", ""},
		{"mismatched", "openapi: 3.0.0", Postman},
		{"multiple documents", "openapi: 3.0.0\n---\nopenapi: 3.0.0", OpenAPI},
		{"wrong xml root", "<config/>", WSDL},
		{"invalid js", "function ()}", JS},
		{"oversize", strings.Repeat(" ", MaxInputBytes+1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := Parse([]byte(tc.input), tc.format, ""); err == nil {
				t.Fatalf("accepted invalid contract: %v", got)
			}
		})
	}
}

func TestDistinctBasesAndDuplicateDeclarations(t *testing.T) {
	got, err := Parse([]byte(`{"openapi":"3.0.0","servers":[{"url":"https://a.example.test"},{"url":"https://a.example.test/"},{"url":"https://b.example.test"}],"paths":{"/items":{"get":{}}}}`), OpenAPI, "")
	if err != nil {
		t.Fatal(err)
	}
	var bases []string
	for _, ep := range got {
		bases = append(bases, ep.Base)
	}
	if !slices.Equal(bases, []string{"https://a.example.test", "https://b.example.test"}) {
		t.Fatalf("unexpected bases: %v", bases)
	}
}
