package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestASTImportsMultilineAndOriginalTypeScriptPositions(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"helper.py": "def query(cursor, value):\n    cursor.execute('SELECT '+value)\n",
		"main.py":   "from helper import query as run_query\ndef handle(request, cursor):\n    value = request.args.get(\n        'name'\n    )\n    run_query(cursor, value)\n",
		"helper.ts": "export function query(db: any, value: string) {\n    return db.query('SELECT '+value);\n}\n",
		"main.ts":   "import {query as runQuery} from './helper';\ninterface Request { query: {name: string} }\nexport const handler = (req: Request, db: any) => {\n const value: string = req.query.name;\n return runQuery(\n    db, value\n );\n};\n",
	}
	for p, s := range files {
		if e := os.WriteFile(filepath.Join(root, p), []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	r, e := Scan(context.Background(), root)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 2 {
		for _, p := range []string{"helper.ts", "main.ts"} {
			f, _ := parseJavaScriptAST(p, files[p])
			for _, v := range f {
				t.Logf("%s fn=%s params=%v body=%+v resolve=%v", p, v.name, v.params, v.body, v.resolve)
			}
		}
		t.Fatalf("expected 2 cross-module AST flows: %+v", r.Findings)
	}
	for _, f := range r.Findings {
		sink := f.Flow[len(f.Flow)-1]
		if sink.Line != 2 || (sink.Path != "helper.py" && sink.Path != "helper.ts") {
			t.Fatalf("source map lost original location: %+v", f.Flow)
		}
	}
}
func TestNumericSanitizerIsContextualAndShadowAware(t *testing.T) {
	root := t.TempDir()
	source := "def handle(request, cursor):\n    value = request.args.get('name')\n    safe = int(value)\n    cursor.execute('SELECT '+str(safe))\n    cursor.execute('SELECT '+value)\n\ndef int(value):\n    return value\n"
	path := filepath.Join(root, "case.py")
	os.WriteFile(path, []byte(source), 0600)
	r, e := Scan(context.Background(), root)
	if e != nil || len(r.Findings) != 2 {
		t.Fatalf("shadowed conversion trusted: %+v %v", r.Findings, e)
	}
	os.WriteFile(path, []byte(source[:len(source)-len("\ndef int(value):\n    return value\n")]), 0600)
	r, e = Scan(context.Background(), root)
	if e != nil || len(r.Findings) != 1 {
		t.Fatalf("numeric SQL conversion not recognized: %+v %v", r.Findings, e)
	}
}
