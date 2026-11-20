package audit

import (
	"context"
	"strings"
	"testing"
)

func TestJavaScriptInventoryOriginalLocationsMethodsAndUnresolvedValues(t *testing.T) {
	source := []byte("import {run} from './helper';\nexport function api(input: string) {\n fetch('/api/orders?token=private', {method:'POST', body: input});\n fetch('/api/dynamic', options);\n axios.get('/api/users');\n return <div>{input}</div>;\n}\n//# sourceMappingURL=app.js.map\n")
	r, e := InspectJavaScript(context.Background(), "app.tsx", source)
	if e != nil || !r.Parsed || !r.IndexComplete {
		t.Fatalf("AST index unavailable: %v %+v", e, r)
	}
	paths := map[string]JSCall{}
	for _, call := range r.Calls {
		if call.Path != "" {
			paths[call.Path] = call
		}
	}
	if paths["/api/orders"].Method != "POST" || paths["/api/orders"].Line != 3 || paths["/api/dynamic"].Method != "UNKNOWN" || paths["/api/users"].Method != "GET" {
		t.Fatalf("method or original TSX line lost: %+v", paths)
	}
	refs := map[string]bool{}
	for _, ref := range r.References {
		refs[ref.Kind+":"+ref.Reference] = true
		if ref.Kind == "source_map" && ref.Line != 8 {
			t.Fatal("source map reference lost original comment line")
		}
	}
	if !refs["module:./helper"] || !refs["source_map:app.js.map"] {
		t.Fatalf("module/map references missing: %+v", r.References)
	}
	for _, call := range r.Calls {
		if strings.Contains(call.Path, "private") {
			t.Fatal("URL credentials leaked into index")
		}
	}
}
func TestJavaScriptInventoryLargeSourceAndErrorsAreHonest(t *testing.T) {
	source := []byte("/*" + strings.Repeat("x", 5<<20) + "*/\nfetch('/api/end');")
	r, e := InspectJavaScript(context.Background(), "bundle.js", source)
	if e != nil || !r.Parsed || r.Bytes != len(source) {
		t.Fatalf("large bundle failed: %v", e)
	}
	found := false
	for _, call := range r.Calls {
		found = found || call.Path == "/api/end" && call.Line == 2
	}
	if !found {
		t.Fatal("tail of large bundle not parsed")
	}
	r, e = InspectJavaScript(context.Background(), "broken.js", []byte("function {"))
	if e == nil || r.Parsed {
		t.Fatal("invalid syntax reported parsed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = InspectJavaScript(ctx, "app.js", []byte("fetch('/api')")); e == nil {
		t.Fatal("cancel ignored")
	}
}
