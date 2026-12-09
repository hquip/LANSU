package tool

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/scope"
)

func TestSurfaceIndexToolParsesOpenAPIHARGraphQLAndJSBundles(t *testing.T) {
	dir := t.TempDir()
	openAPIFile := filepath.Join(dir, "spec.json")
	jsFile := filepath.Join(dir, "app.bundle.js")
	gqlFile := filepath.Join(dir, "schema.graphql")
	harFile := filepath.Join(dir, "capture.har")

	_ = os.WriteFile(openAPIFile, []byte(`{
		"openapi":"3.0.1",
		"servers":[{"url":"https://api.target.test"}],
		"components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}},
		"paths":{
			"/api/v1/orders/{id}":{
				"get":{"summary":"Get order","security":[{"bearerAuth":[]}],"parameters":[{"name":"id","in":"path"}]},
				"delete":{"summary":"Delete order","parameters":[{"name":"id","in":"path"}]}
			}
		}
	}`), 0o600)
	_ = os.WriteFile(jsFile, []byte(`
		const url = "/api/v2/admin/export";
		fetch("/internal/debug/vars", { headers: { "X-Api-Key": token } });
		el.innerHTML = userInput;
	`), 0o600)
	_ = os.WriteFile(gqlFile, []byte("type Query {\n  user(id: ID!): User\n}\ntype Mutation {\n  deleteAccount(id: ID!): Boolean\n}\n"), 0o600)
	_ = os.WriteFile(harFile, []byte(`{"log":{"entries":[{"request":{"method":"POST","url":"https://app.test/api/pay?dry=1","headers":[{"name":"Authorization"}],"queryString":[{"name":"dry"}]},"response":{"status":200}}]}}`), 0o600)

	idx := NewSurfaceIndexTool()
	if !ConcurrencySafe(idx, `{"path":"spec.json"}`) || !PureRead(idx, `{"path":"spec.json"}`) {
		t.Fatalf("IndexAttackSurface must be pure read-only and concurrency-safe")
	}

	ctx := WithExecutionContext(context.Background(), &ExecutionContext{
		WorkingDir: dir,
		ReadRoots:  []string{dir},
	})

	outAPI, err := Invoke(ctx, idx, `{"path":"spec.json"}`, scope.Scope{})
	if err != nil || !strings.Contains(outAPI, "/api/v1/orders/{id}") || !strings.Contains(outAPI, "bearerAuth") {
		t.Fatalf("OpenAPI index failed: out=%q err=%v", outAPI, err)
	}

	outJS, err := Invoke(ctx, idx, `{"path":"app.bundle.js"}`, scope.Scope{})
	if err != nil || !strings.Contains(outJS, "/api/v2/admin/export") || !strings.Contains(outJS, "innerHTML") || !strings.Contains(outJS, "x-api-key") {
		t.Fatalf("JS index failed: out=%q err=%v", outJS, err)
	}

	outGQL, err := Invoke(ctx, idx, `{"path":"schema.graphql"}`, scope.Scope{})
	if err != nil || !strings.Contains(outGQL, "Mutation.deleteAccount") {
		t.Fatalf("GraphQL index failed: out=%q err=%v", outGQL, err)
	}

	outHAR, err := Invoke(ctx, idx, `{"path":"capture.har"}`, scope.Scope{})
	if err != nil || !strings.Contains(outHAR, "POST   https://app.test/api/pay -> 200") {
		t.Fatalf("HAR index failed: out=%q err=%v", outHAR, err)
	}

	// Confined to ReadRoots
	outEscape, _ := Invoke(ctx, idx, `{"path":"../outside.js"}`, scope.Scope{})
	if !strings.Contains(outEscape, "outside permitted read roots") {
		t.Fatalf("expected escape rejection, got %q", outEscape)
	}
}
