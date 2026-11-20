package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMultiLanguageFlowsAndSafeParameterizedCalls(t *testing.T) {
	root := t.TempDir()
	fixtures := map[string]string{
		"handler.go": "package fixture\nfunc handler(r *Request) {\n x:=r.FormValue(\"q\")\n queryUser(x)\n db.Query(\"select ?\",x)\n exec.Command(\"echo\",x)\n exec.Command(\"sh\",\"-c\",x)\n http.Get(x)\n os.ReadFile(x)\n}\n",
		"query.go":   "package fixture\nfunc queryUser(q string) {\n db.Query(\"select \"+q)\n}\n",
		"handler.py": "def query_user(q):\n    cursor.execute(\"select \" + q)\n\ndef handler():\n    x = request.args.get(\"q\")\n    query_user(x)\n    cursor.execute(\"select ?\", (x,))\n    subprocess.run([\"echo\",x], shell=False)\n",
		"handler.js": "function queryUser(q) {\n db.query(\"select \" + q);\n}\nfunction handler(req) {\n const x = req.query.q;\n queryUser(x);\n db.query(\"select ?\", [x]);\n}\n",
	}
	for path, body := range fixtures {
		if e := os.WriteFile(filepath.Join(root, path), []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	r, e := Scan(context.Background(), root)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 6 {
		b, _ := json.MarshalIndent(r, "", "  ")
		t.Fatalf("expected 6 flows, got %d: %s", len(r.Findings), b)
	}
	languages := map[string]bool{}
	crossFile := false
	for _, f := range r.Findings {
		languages[f.Language] = true
		if f.Status != "suspected" || len(f.Flow) < 2 {
			t.Fatal("static finding promoted or missing flow")
		}
		if f.Flow[0].Path == "handler.go" && f.Flow[len(f.Flow)-1].Path == "query.go" {
			crossFile = true
		}
	}
	if len(languages) != 3 || !crossFile {
		t.Fatal("multi-language or cross-file summary missing")
	}
	b, e := ExportSARIF(r)
	if e != nil {
		t.Fatal(e)
	}
	imported, e := ImportSARIF(root, b)
	if e != nil || len(imported.Findings) != 6 {
		t.Fatalf("SARIF round trip %+v %v", imported, e)
	}
	for _, f := range imported.Findings {
		if len(f.OriginalSARIF) == 0 || len(f.Flow) < 2 {
			t.Fatal("SARIF evidence lost")
		}
	}
}

func TestSARIFRejectsExternalAndTraversalPaths(t *testing.T) {
	root := t.TempDir()
	for _, uri := range []string{"../outside.go", "%2e%2e/outside.go", "https://outside.invalid/source.go", "file:///etc/passwd"} {
		b, _ := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"results": []any{map[string]any{"ruleId": "x", "locations": []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": uri}}}}}}}}})
		if _, e := ImportSARIF(root, b); e == nil {
			t.Fatalf("unsafe SARIF artifact accepted: %s", uri)
		}
	}
}
