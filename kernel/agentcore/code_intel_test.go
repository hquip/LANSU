package agentcore

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	models "xbai/scope"
)

func TestGoRenameSymbolUsesASTIdentifiers(t *testing.T) {
	root := t.TempDir()
	src := `package main

func oldName() string {
	return "oldName"
}

func main() {
	println(oldName())
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &GoRenameSymbolTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"old_name":"oldName","new_name":"newName","dry_run":true}`, models.Scope{})
	if err != nil {
		t.Fatalf("dry run rename: %v", err)
	}
	if !strings.Contains(out, `"occurrences": 2`) {
		t.Fatalf("expected two AST identifier occurrences, got: %s", out)
	}
	b, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != src {
		t.Fatalf("dry run changed file:\n%s", b)
	}

	out, err = tool.Call(context.Background(), `{"old_name":"oldName","new_name":"newName"}`, models.Scope{})
	if err != nil {
		t.Fatalf("rename: %v\n%s", err, out)
	}
	b, err = os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, "func newName()") || !strings.Contains(got, "println(newName())") {
		t.Fatalf("identifier rename missing:\n%s", got)
	}
	if !strings.Contains(got, `return "oldName"`) {
		t.Fatalf("string literal should not be renamed:\n%s", got)
	}
}

func TestGoDiagnosticsReportsSyntaxErrors(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "broken.go"), []byte("package main\n\nfunc broken( {\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &GoDiagnosticsTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatalf("diagnostics: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode diagnostics: %v\n%s", err, out)
	}
	if got["ok"] == true {
		t.Fatalf("expected diagnostics to fail ok=false: %#v", got)
	}
	if got["diagnostic_count"].(float64) == 0 {
		t.Fatalf("expected diagnostic count: %#v", got)
	}
	rows, ok := got["diagnostics"].([]any)
	if !ok || len(rows) == 0 {
		t.Fatalf("expected diagnostics rows: %#v", got["diagnostics"])
	}
	first, ok := rows[0].(map[string]any)
	if !ok || first["file"] != "broken.go" || first["line"].(float64) == 0 {
		t.Fatalf("unexpected first diagnostic: %#v", rows[0])
	}
}

func TestWorkspaceDiagnosticsReportsCrossLanguageIssues(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.tsx"), []byte("export const App = () => {\n  return <div>{name}</div>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "worker.py"), []byte("def run()\n    return 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &DiagnosticsTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"max_diagnostics":10}`, models.Scope{})
	if err != nil {
		t.Fatalf("diagnostics: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode diagnostics: %v\n%s", err, out)
	}
	if got["ok"] == true || got["diagnostic_count"].(float64) < 2 {
		t.Fatalf("expected cross-language diagnostics: %#v", got)
	}
	if !strings.Contains(out, `"file": "app.tsx"`) || !strings.Contains(out, `"language": "typescript"`) {
		t.Fatalf("expected TSX diagnostic:\n%s", out)
	}
	if !strings.Contains(out, `"file": "worker.py"`) || !strings.Contains(out, "missing ':'") {
		t.Fatalf("expected Python missing colon diagnostic:\n%s", out)
	}
}

func TestWorkspaceDefinitionFindsCommonCrossLanguageDeclarations(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.tsx"), []byte(`export interface UserCardProps {
  name: string
}

export const UserCard = ({ name }: UserCardProps) => {
  return <div>{name}</div>
}

const helper = function() {
  return "ok"
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "worker.py"), []byte(`async def fetch_user():
    return {}

class UserWorker:
    pass
`), 0o644); err != nil {
		t.Fatal(err)
	}

	tool := &DefinitionTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"symbol":"UserCard","max_results":10}`, models.Scope{})
	if err != nil {
		t.Fatalf("definition UserCard: %v", err)
	}
	if !strings.Contains(out, `"name": "UserCard"`) || !strings.Contains(out, `"kind": "func"`) || !strings.Contains(out, `"language": "typescript"`) {
		t.Fatalf("expected TS arrow function definition:\n%s", out)
	}

	out, err = tool.Call(context.Background(), `{"symbol":"UserCardProps","kind":"interface"}`, models.Scope{})
	if err != nil {
		t.Fatalf("definition UserCardProps: %v", err)
	}
	if !strings.Contains(out, `"name": "UserCardProps"`) || !strings.Contains(out, `"kind": "interface"`) {
		t.Fatalf("expected TS interface definition:\n%s", out)
	}

	out, err = tool.Call(context.Background(), `{"symbol":"fetch_user"}`, models.Scope{})
	if err != nil {
		t.Fatalf("definition fetch_user: %v", err)
	}
	if !strings.Contains(out, `"name": "fetch_user"`) || !strings.Contains(out, `"language": "python"`) {
		t.Fatalf("expected Python async function definition:\n%s", out)
	}
}

func TestCodeIndexUsesExtractedSymbolKinds(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "types.ts"), []byte(`export interface Runner {
  run(): void
}
export const buildRunner = () => ({ run() {} })
`), 0o644); err != nil {
		t.Fatal(err)
	}
	rec, err := buildCodeIndex(root, root, 20, 20, 20)
	if err != nil {
		t.Fatalf("build index: %v", err)
	}
	kinds := map[string]string{}
	for _, sym := range rec.Symbols {
		kinds[sym.Name] = sym.Kind
	}
	if kinds["Runner"] != "interface" || kinds["buildRunner"] != "func" {
		t.Fatalf("unexpected indexed kinds: %#v", kinds)
	}
}

func TestGoImplementsFindsInterfaceImplementations(t *testing.T) {
	root := t.TempDir()
	src := `package main

type Runner interface {
	Run(string) error
}

type Closer interface {
	Close() error
}

type Worker struct{}

func (Worker) Run(name string) error { return nil }

type File struct{}

func (*File) Close() error { return nil }
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &GoImplementsTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"interface":"Runner"}`, models.Scope{})
	if err != nil {
		t.Fatalf("implements Runner: %v", err)
	}
	if !strings.Contains(out, `"interface": "Runner"`) || !strings.Contains(out, `"type": "Worker"`) || !strings.Contains(out, `"receiver": "value"`) {
		t.Fatalf("expected Worker value implementation:\n%s", out)
	}
	out, err = tool.Call(context.Background(), `{"interface":"Closer"}`, models.Scope{})
	if err != nil {
		t.Fatalf("implements Closer: %v", err)
	}
	if !strings.Contains(out, `"type": "File"`) || !strings.Contains(out, `"receiver": "pointer"`) {
		t.Fatalf("expected File pointer implementation:\n%s", out)
	}
	out, err = tool.Call(context.Background(), `{"type":"Worker"}`, models.Scope{})
	if err != nil {
		t.Fatalf("implements by type: %v", err)
	}
	if !strings.Contains(out, `"interface": "Runner"`) || strings.Contains(out, `"interface": "Closer"`) {
		t.Fatalf("expected Worker to implement only Runner:\n%s", out)
	}
}
