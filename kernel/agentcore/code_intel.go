package agentcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	agentloop "xbai/harness"
	"xbai/internal/process"
	"xbai/llm"
	models "xbai/scope"
)

func RegisterCodeIntelTools(reg *agentloop.Registry, root string) {
	registerCodeIntelTools(reg, root, false)
}

func registerCodeIntelTools(reg *agentloop.Registry, root string, reviewMode bool) {
	base := workspaceTool{Root: root, ReviewMode: reviewMode}
	reg.Register(&SymbolsTool{workspaceTool: base})
	reg.Register(&DefinitionTool{workspaceTool: base})
	reg.Register(&ReferencesTool{workspaceTool: base})
	reg.Register(&CallGraphTool{workspaceTool: base})
	reg.Register(&GoOutlineTool{workspaceTool: base})
	reg.Register(&GoDefinitionTool{workspaceTool: base})
	reg.Register(&GoASTCallGraphTool{workspaceTool: base})
	reg.Register(&GoImplementsTool{workspaceTool: base})
	reg.Register(&GoRenameSymbolTool{workspaceTool: base})
	reg.Register(&GoImportGraphTool{workspaceTool: base})
	reg.Register(&GoPackagesTool{workspaceTool: base})
	reg.Register(&GoDiagnosticsTool{workspaceTool: base})
	reg.Register(&DiagnosticsTool{workspaceTool: base})
	reg.Register(&CodeIndexTool{workspaceTool: base})
}

type SymbolsTool struct{ workspaceTool }
type DefinitionTool struct{ workspaceTool }
type ReferencesTool struct{ workspaceTool }
type CallGraphTool struct{ workspaceTool }
type GoOutlineTool struct{ workspaceTool }
type GoDefinitionTool struct{ workspaceTool }
type GoASTCallGraphTool struct{ workspaceTool }
type GoImplementsTool struct{ workspaceTool }
type GoRenameSymbolTool struct{ workspaceTool }
type GoImportGraphTool struct{ workspaceTool }
type GoPackagesTool struct{ workspaceTool }
type GoDiagnosticsTool struct{ workspaceTool }
type DiagnosticsTool struct{ workspaceTool }

func (t *SymbolsTool) Active() bool    { return false }
func (t *DefinitionTool) Active() bool { return false }
func (t *ReferencesTool) Active() bool { return false }
func (t *CallGraphTool) Active() bool  { return false }
func (t *GoOutlineTool) Active() bool  { return false }
func (t *GoDefinitionTool) Active() bool {
	return false
}
func (t *GoASTCallGraphTool) Active() bool {
	return false
}
func (t *GoImplementsTool) Active() bool   { return false }
func (t *GoRenameSymbolTool) Active() bool { return false }
func (t *GoImportGraphTool) Active() bool  { return false }
func (t *GoPackagesTool) Active() bool     { return false }
func (t *GoDiagnosticsTool) Active() bool  { return false }
func (t *DiagnosticsTool) Active() bool    { return false }

func (t *SymbolsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_symbols", Description: "Build a lightweight symbol index for code files: functions, classes, types, methods. Not a full LSP, but useful for navigation.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "query": map[string]any{"type": "string"}, "max_results": map[string]any{"type": "integer"}}}}
}

func (t *SymbolsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path       string `json:"path"`
		Query      string `json:"query"`
		MaxResults int    `json:"max_results"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxResults
	if max <= 0 || max > 2000 {
		max = 300
	}
	query := strings.ToLower(strings.TrimSpace(a.Query))
	var out []map[string]any
	err = walkCodeFiles(t.Root, base, func(rel, path string, text string) bool {
		for _, sym := range extractSymbols(rel, text) {
			if query != "" && !strings.Contains(strings.ToLower(fmt.Sprint(sym["name"])), query) {
				continue
			}
			out = append(out, sym)
			if len(out) >= max {
				return false
			}
		}
		return true
	})
	if err != nil {
		return "", err
	}
	return jsonTool(out, 24000)
}

func (t *DefinitionTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_definition", Description: "Find lightweight symbol definitions across supported code files. Covers Go plus common JS/TS/Python/Java/Rust/PHP/Ruby/C# declaration shapes; use Go-specific tools when AST precision is required.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"symbol": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "kind": map[string]any{"type": "string", "description": "Optional kind filter such as func, class, interface, type, const, method."}, "max_results": map[string]any{"type": "integer"}}, "required": []string{"symbol"}}}
}

func (t *DefinitionTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Symbol     string `json:"symbol"`
		Path       string `json:"path"`
		Kind       string `json:"kind"`
		MaxResults int    `json:"max_results"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	if strings.TrimSpace(a.Symbol) == "" {
		return "", fmt.Errorf("symbol required")
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxResults
	if max <= 0 || max > 1000 {
		max = 120
	}
	rows, err := genericDefinitions(t.Root, base, a.Symbol, a.Kind, max)
	if err != nil {
		return "", err
	}
	return jsonTool(rows, 24000)
}

func (t *ReferencesTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_references", Description: "Find lightweight textual references to a symbol across code files.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"symbol": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "max_results": map[string]any{"type": "integer"}}, "required": []string{"symbol"}}}
}

func (t *ReferencesTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Symbol     string `json:"symbol"`
		Path       string `json:"path"`
		MaxResults int    `json:"max_results"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	if strings.TrimSpace(a.Symbol) == "" {
		return "", fmt.Errorf("symbol required")
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxResults
	if max <= 0 || max > 2000 {
		max = 300
	}
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(a.Symbol) + `\b`)
	var out []string
	err = walkCodeFiles(t.Root, base, func(rel, path string, text string) bool {
		for i, line := range strings.Split(text, "\n") {
			if re.MatchString(line) {
				out = append(out, fmt.Sprintf("%s:%d:%s", rel, i+1, strings.TrimSpace(line)))
				if len(out) >= max {
					return false
				}
			}
		}
		return true
	})
	if err != nil {
		return "", err
	}
	return strings.Join(out, "\n"), nil
}

func (t *CallGraphTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_call_graph", Description: "Build a simple function-to-called-symbol graph from code text. Best-effort, regex-based.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "max_nodes": map[string]any{"type": "integer"}}}}
}

func (t *CallGraphTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path     string `json:"path"`
		MaxNodes int    `json:"max_nodes"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxNodes
	if max <= 0 || max > 1000 {
		max = 200
	}
	var edges []map[string]string
	callRe := regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	_ = walkCodeFiles(t.Root, base, func(rel, path string, text string) bool {
		syms := extractSymbols(rel, text)
		lines := strings.Split(text, "\n")
		for i, sym := range syms {
			start := sym["line"].(int)
			end := len(lines)
			if i+1 < len(syms) {
				end = syms[i+1]["line"].(int) - 1
			}
			name := fmt.Sprint(sym["name"])
			for _, line := range lines[start-1 : end] {
				for _, m := range callRe.FindAllStringSubmatch(line, -1) {
					callee := m[1]
					if callee != name && !keywordCall(callee) {
						edges = append(edges, map[string]string{"from": rel + ":" + name, "to": callee})
						if len(edges) >= max {
							return false
						}
					}
				}
			}
		}
		return true
	})
	return jsonTool(edges, 24000)
}

func (t *GoOutlineTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_outline", Description: "Parse Go files with go/parser and return packages, imports, funcs, methods, types, and line numbers.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "max_files": map[string]any{"type": "integer"}}}}
}

func (t *GoOutlineTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path     string `json:"path"`
		MaxFiles int    `json:"max_files"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxFiles
	if max <= 0 || max > 500 {
		max = 120
	}
	out, err := goOutline(t.Root, base, max)
	if err != nil {
		return "", err
	}
	return jsonTool(out, 30000)
}

func (t *GoDefinitionTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_definition", Description: "Find Go symbol definitions by name using go/parser: funcs, methods, types, vars, and consts.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"symbol": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "max_results": map[string]any{"type": "integer"}}, "required": []string{"symbol"}}}
}

func (t *GoDefinitionTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Symbol     string `json:"symbol"`
		Path       string `json:"path"`
		MaxResults int    `json:"max_results"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	if strings.TrimSpace(a.Symbol) == "" {
		return "", fmt.Errorf("symbol required")
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxResults
	if max <= 0 || max > 1000 {
		max = 100
	}
	rows, err := goDefinitions(t.Root, base, a.Symbol, max)
	if err != nil {
		return "", err
	}
	return jsonTool(rows, 24000)
}

func (t *GoASTCallGraphTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_call_graph_ast", Description: "Parse Go files with go/parser and return best-effort function/method call edges with source lines.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "max_edges": map[string]any{"type": "integer"}}}}
}

func (t *GoASTCallGraphTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path     string `json:"path"`
		MaxEdges int    `json:"max_edges"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxEdges
	if max <= 0 || max > 5000 {
		max = 600
	}
	edges, err := goASTCallGraph(t.Root, base, max)
	if err != nil {
		return "", err
	}
	return jsonTool(edges, 30000)
}

func (t *GoImplementsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_implements", Description: "Parse Go files and find best-effort interface implementation relationships. Provide interface to list implementing types, type to list interfaces it implements, or neither for a limited project map.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "interface": map[string]any{"type": "string", "description": "Interface type name to search implementations for."}, "type": map[string]any{"type": "string", "description": "Concrete type name to search implemented interfaces for."}, "max_results": map[string]any{"type": "integer"}}}}
}

func (t *GoImplementsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path       string `json:"path"`
		Interface  string `json:"interface"`
		Type       string `json:"type"`
		MaxResults int    `json:"max_results"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxResults
	if max <= 0 || max > 2000 {
		max = 300
	}
	rows, err := goImplements(t.Root, base, a.Interface, a.Type, max)
	if err != nil {
		return "", err
	}
	return jsonTool(rows, 30000)
}

func (t *GoRenameSymbolTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_rename_symbol", Description: "Rename a Go identifier using go/parser AST positions across Go files under a path. This is identifier-aware, not plain text replacement. Use dry_run=true to preview.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"old_name": map[string]any{"type": "string"}, "new_name": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "dry_run": map[string]any{"type": "boolean"}, "max_files": map[string]any{"type": "integer"}}, "required": []string{"old_name", "new_name"}}}
}

func (t *GoRenameSymbolTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		OldName  string `json:"old_name"`
		NewName  string `json:"new_name"`
		Path     string `json:"path"`
		DryRun   bool   `json:"dry_run"`
		MaxFiles int    `json:"max_files"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	out, err := t.goRenameSymbol(base, a.OldName, a.NewName, a.DryRun, a.MaxFiles)
	if err != nil {
		return "", err
	}
	return jsonTool(out, 24000)
}

func (t *GoImportGraphTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_import_graph", Description: "Parse Go files and return package/import dependency edges grouped by source package directory.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "max_edges": map[string]any{"type": "integer"}}}}
}

func (t *GoImportGraphTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path     string `json:"path"`
		MaxEdges int    `json:"max_edges"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	max := a.MaxEdges
	if max <= 0 || max > 5000 {
		max = 1000
	}
	edges, err := goImportGraph(t.Root, base, max)
	if err != nil {
		return "", err
	}
	return jsonTool(edges, 30000)
}

func (t *GoPackagesTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_packages", Description: "Run go list -json to build a package-level index with package paths, dirs, files, imports, deps, and errors.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "pattern": map[string]any{"type": "string", "description": "Defaults to ./..."}, "max_packages": map[string]any{"type": "integer"}, "timeout_ms": map[string]any{"type": "integer"}}}}
}

func (t *GoPackagesTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path        string `json:"path"`
		Pattern     string `json:"pattern"`
		MaxPackages int    `json:"max_packages"`
		TimeoutMS   int    `json:"timeout_ms"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	pattern := strings.TrimSpace(a.Pattern)
	if pattern == "" {
		pattern = "./..."
	}
	max := a.MaxPackages
	if max <= 0 || max > 2000 {
		max = 300
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > 2*time.Minute {
		timeout = 30 * time.Second
	}
	rows, err := goListPackages(ctx, base, pattern, max, timeout)
	if err != nil {
		return "", err
	}
	return jsonTool(rows, 30000)
}

func (t *GoDiagnosticsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_go_diagnostics", Description: "Parse Go files and return syntax diagnostics with file, line, column, and summary. Useful before running full tests.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "include_tests": map[string]any{"type": "boolean"}, "max_files": map[string]any{"type": "integer"}, "max_diagnostics": map[string]any{"type": "integer"}}}}
}

func (t *GoDiagnosticsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path           string `json:"path"`
		IncludeTests   bool   `json:"include_tests"`
		MaxFiles       int    `json:"max_files"`
		MaxDiagnostics int    `json:"max_diagnostics"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	out, err := goDiagnostics(t.Root, base, a.IncludeTests, a.MaxFiles, a.MaxDiagnostics)
	if err != nil {
		return "", err
	}
	return jsonTool(out, 24000)
}

func (t *DiagnosticsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_diagnostics", Description: "Run lightweight cross-language syntax diagnostics for code files. Go uses go/parser; JS/TS/Python and other code use delimiter, string, and common syntax heuristics.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "include_tests": map[string]any{"type": "boolean"}, "extensions": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "max_files": map[string]any{"type": "integer"}, "max_diagnostics": map[string]any{"type": "integer"}}}}
}

func (t *DiagnosticsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path           string   `json:"path"`
		IncludeTests   bool     `json:"include_tests"`
		Extensions     []string `json:"extensions"`
		MaxFiles       int      `json:"max_files"`
		MaxDiagnostics int      `json:"max_diagnostics"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	out, err := workspaceDiagnostics(t.Root, base, a.IncludeTests, a.Extensions, a.MaxFiles, a.MaxDiagnostics)
	if err != nil {
		return "", err
	}
	return jsonTool(out, 30000)
}

func goOutline(root, base string, maxFiles int) ([]map[string]any, error) {
	var out []map[string]any
	fset := token.NewFileSet()
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if len(out) >= maxFiles {
			return filepath.SkipAll
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			rel, _ := filepath.Rel(root, path)
			out = append(out, map[string]any{"file": filepath.ToSlash(rel), "error": err.Error()})
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		row := map[string]any{"file": filepath.ToSlash(rel), "package": file.Name.Name}
		var imports, decls []map[string]any
		for _, imp := range file.Imports {
			line := fset.Position(imp.Pos()).Line
			imports = append(imports, map[string]any{"path": strings.Trim(imp.Path.Value, `"`), "name": identName(imp.Name), "line": line})
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				decls = append(decls, map[string]any{"kind": funcKind(d), "name": d.Name.Name, "receiver": recvName(d), "line": fset.Position(d.Pos()).Line, "signature": goFuncSignature(d)})
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						decls = append(decls, map[string]any{"kind": "type", "name": s.Name.Name, "line": fset.Position(s.Pos()).Line, "type": fmt.Sprintf("%T", s.Type)})
					case *ast.ValueSpec:
						for _, name := range s.Names {
							decls = append(decls, map[string]any{"kind": strings.ToLower(d.Tok.String()), "name": name.Name, "line": fset.Position(name.Pos()).Line})
						}
					}
				}
			}
		}
		row["imports"] = imports
		row["decls"] = decls
		out = append(out, row)
		return nil
	})
	return out, err
}

func goDefinitions(root, base, symbol string, maxResults int) ([]map[string]any, error) {
	symbol = strings.TrimSpace(symbol)
	var rows []map[string]any
	fset := token.NewFileSet()
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		add := func(kind, name string, pos token.Pos, detail string) bool {
			if name != symbol {
				return true
			}
			p := fset.Position(pos)
			rows = append(rows, map[string]any{"file": rel, "line": p.Line, "column": p.Column, "kind": kind, "name": name, "detail": detail})
			return len(rows) < maxResults
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !add(funcKind(d), d.Name.Name, d.Name.Pos(), goFuncSignature(d)) {
					return filepath.SkipAll
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !add("type", s.Name.Name, s.Name.Pos(), exprName(s.Type)) {
							return filepath.SkipAll
						}
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if !add(strings.ToLower(d.Tok.String()), name.Name, name.Pos(), exprName(s.Type)) {
								return filepath.SkipAll
							}
						}
					}
				}
			}
		}
		return nil
	})
	return rows, err
}

func goASTCallGraph(root, base string, maxEdges int) ([]map[string]any, error) {
	var edges []map[string]any
	fset := token.NewFileSet()
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			from := goFuncFullName(fd)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if len(edges) >= maxEdges {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := goCallName(call.Fun)
				if callee == "" || keywordCall(callee) {
					return true
				}
				edges = append(edges, map[string]any{"file": rel, "line": fset.Position(call.Pos()).Line, "from": from, "to": callee})
				return true
			})
			if len(edges) >= maxEdges {
				return filepath.SkipAll
			}
		}
		return nil
	})
	sort.SliceStable(edges, func(i, j int) bool {
		if fmt.Sprint(edges[i]["file"]) == fmt.Sprint(edges[j]["file"]) {
			return fmt.Sprint(edges[i]["line"]) < fmt.Sprint(edges[j]["line"])
		}
		return fmt.Sprint(edges[i]["file"]) < fmt.Sprint(edges[j]["file"])
	})
	return edges, err
}

type goMethodInfo struct {
	Name      string
	Key       string
	Params    string
	Results   string
	Signature string
	File      string
	Line      int
}

type goInterfaceInfo struct {
	Name     string
	File     string
	Line     int
	Methods  []goMethodInfo
	Embedded []string
}

type goTypeInfo struct {
	Name           string
	File           string
	Line           int
	Kind           string
	ValueMethods   map[string]goMethodInfo
	PointerMethods map[string]goMethodInfo
}

func goImplements(root, base, interfaceName, typeName string, maxResults int) ([]map[string]any, error) {
	if maxResults <= 0 || maxResults > 2000 {
		maxResults = 300
	}
	interfaces, types, err := collectGoInterfaceIndex(root, base)
	if err != nil {
		return nil, err
	}
	interfaceName = strings.TrimSpace(interfaceName)
	typeName = strings.TrimSpace(typeName)
	var rows []map[string]any
	addMatches := func(iface goInterfaceInfo, typ goTypeInfo) bool {
		ok, receiver, missing := typeImplementsInterface(typ, iface)
		if !ok {
			return true
		}
		rows = append(rows, map[string]any{
			"interface":       iface.Name,
			"interface_file":  iface.File,
			"interface_line":  iface.Line,
			"type":            typ.Name,
			"type_file":       typ.File,
			"type_line":       typ.Line,
			"type_kind":       typ.Kind,
			"receiver":        receiver,
			"method_count":    len(iface.Methods),
			"methods":         methodNames(iface.Methods),
			"embedded":        iface.Embedded,
			"missing_methods": missing,
		})
		return len(rows) < maxResults
	}
	for _, iface := range interfaces {
		if interfaceName != "" && iface.Name != interfaceName {
			continue
		}
		if len(iface.Methods) == 0 {
			continue
		}
		for _, typ := range types {
			if typeName != "" && typ.Name != typeName {
				continue
			}
			if !addMatches(iface, typ) {
				return rows, nil
			}
		}
	}
	if len(rows) == 0 && (interfaceName != "" || typeName != "") {
		var missing []map[string]any
		for _, iface := range interfaces {
			if interfaceName != "" && iface.Name != interfaceName {
				continue
			}
			for _, typ := range types {
				if typeName != "" && typ.Name != typeName {
					continue
				}
				_, receiver, miss := typeImplementsInterface(typ, iface)
				missing = append(missing, map[string]any{"interface": iface.Name, "type": typ.Name, "receiver": receiver, "missing_methods": miss})
				if len(missing) >= maxResults {
					break
				}
			}
		}
		rows = append(rows, map[string]any{"matches": 0, "near_misses": missing})
	}
	return rows, nil
}

func collectGoInterfaceIndex(root, base string) ([]goInterfaceInfo, []goTypeInfo, error) {
	fset := token.NewFileSet()
	typeMap := map[string]*goTypeInfo{}
	var interfaces []goInterfaceInfo
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					pos := fset.Position(ts.Pos())
					if it, ok := ts.Type.(*ast.InterfaceType); ok {
						interfaces = append(interfaces, goInterfaceInfo{Name: ts.Name.Name, File: rel, Line: pos.Line, Methods: interfaceMethods(it), Embedded: interfaceEmbedded(it)})
						continue
					}
					info := ensureGoTypeInfo(typeMap, ts.Name.Name)
					info.File = rel
					info.Line = pos.Line
					info.Kind = goTypeKind(ts.Type)
				}
			case *ast.FuncDecl:
				if d.Recv == nil || len(d.Recv.List) == 0 {
					continue
				}
				recv := recvBaseName(d.Recv.List[0].Type)
				if recv == "" {
					continue
				}
				info := ensureGoTypeInfo(typeMap, recv)
				method := funcDeclMethodInfo(fset, rel, d)
				info.PointerMethods[method.Key] = method
				if !recvIsPointer(d.Recv.List[0].Type) {
					info.ValueMethods[method.Key] = method
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	var types []goTypeInfo
	for _, typ := range typeMap {
		if typ.Kind == "" {
			typ.Kind = "unknown"
		}
		for key, method := range typ.ValueMethods {
			typ.PointerMethods[key] = method
		}
		types = append(types, *typ)
	}
	sort.Slice(interfaces, func(i, j int) bool {
		if interfaces[i].File == interfaces[j].File {
			return interfaces[i].Name < interfaces[j].Name
		}
		return interfaces[i].File < interfaces[j].File
	})
	sort.Slice(types, func(i, j int) bool {
		if types[i].File == types[j].File {
			return types[i].Name < types[j].Name
		}
		return types[i].File < types[j].File
	})
	return interfaces, types, nil
}

func ensureGoTypeInfo(types map[string]*goTypeInfo, name string) *goTypeInfo {
	if types[name] == nil {
		types[name] = &goTypeInfo{Name: name, ValueMethods: map[string]goMethodInfo{}, PointerMethods: map[string]goMethodInfo{}}
	}
	return types[name]
}

func interfaceMethods(it *ast.InterfaceType) []goMethodInfo {
	if it == nil || it.Methods == nil {
		return nil
	}
	var out []goMethodInfo
	for _, field := range it.Methods.List {
		ft, ok := field.Type.(*ast.FuncType)
		if !ok || len(field.Names) == 0 {
			continue
		}
		for _, name := range field.Names {
			out = append(out, funcTypeMethodInfo(name.Name, ft, "", 0))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func interfaceEmbedded(it *ast.InterfaceType) []string {
	if it == nil || it.Methods == nil {
		return nil
	}
	var out []string
	for _, field := range it.Methods.List {
		if len(field.Names) == 0 {
			name := strings.TrimSpace(exprName(field.Type))
			if name != "" && name != "func" {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func funcDeclMethodInfo(fset *token.FileSet, rel string, fd *ast.FuncDecl) goMethodInfo {
	pos := token.Position{}
	if fset != nil && fd != nil {
		pos = fset.Position(fd.Pos())
	}
	if fd == nil {
		return goMethodInfo{}
	}
	return funcTypeMethodInfo(fd.Name.Name, fd.Type, rel, pos.Line)
}

func funcTypeMethodInfo(name string, ft *ast.FuncType, file string, line int) goMethodInfo {
	params := methodTypeListSummary(ft.Params)
	results := methodTypeListSummary(ft.Results)
	key := name + "(" + params + ")" + resultKeySuffix(results)
	return goMethodInfo{Name: name, Key: key, Params: params, Results: results, Signature: key, File: file, Line: line}
}

func methodTypeListSummary(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	var parts []string
	for _, f := range fl.List {
		typ := exprName(f.Type)
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			parts = append(parts, typ)
		}
	}
	return strings.Join(parts, ", ")
}

func resultKeySuffix(results string) string {
	if results == "" {
		return ""
	}
	return " " + results
}

func typeImplementsInterface(typ goTypeInfo, iface goInterfaceInfo) (bool, string, []string) {
	if len(iface.Methods) == 0 {
		return false, "", nil
	}
	if missing := missingMethods(typ.ValueMethods, iface.Methods); len(missing) == 0 {
		return true, "value", nil
	}
	missing := missingMethods(typ.PointerMethods, iface.Methods)
	if len(missing) == 0 {
		return true, "pointer", nil
	}
	return false, bestReceiverLabel(typ), missing
}

func missingMethods(methods map[string]goMethodInfo, required []goMethodInfo) []string {
	var missing []string
	for _, req := range required {
		if _, ok := methods[req.Key]; !ok {
			missing = append(missing, req.Signature)
		}
	}
	return missing
}

func bestReceiverLabel(typ goTypeInfo) string {
	if len(typ.PointerMethods) > len(typ.ValueMethods) {
		return "pointer"
	}
	if len(typ.ValueMethods) > 0 {
		return "value"
	}
	return ""
}

func methodNames(methods []goMethodInfo) []string {
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		out = append(out, m.Signature)
	}
	return out
}

func recvBaseName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return recvBaseName(x.X)
	case *ast.IndexExpr:
		return recvBaseName(x.X)
	case *ast.IndexListExpr:
		return recvBaseName(x.X)
	default:
		return strings.TrimPrefix(exprName(expr), "*")
	}
}

func recvIsPointer(expr ast.Expr) bool {
	_, ok := expr.(*ast.StarExpr)
	return ok
}

func goTypeKind(expr ast.Expr) string {
	switch expr.(type) {
	case *ast.StructType:
		return "struct"
	case *ast.FuncType:
		return "func"
	case *ast.InterfaceType:
		return "interface"
	default:
		return exprName(expr)
	}
}

func (t *GoRenameSymbolTool) goRenameSymbol(base, oldName, newName string, dryRun bool, maxFiles int) (map[string]any, error) {
	oldName = strings.TrimSpace(oldName)
	newName = strings.TrimSpace(newName)
	if !validGoIdentifier(oldName) || !validGoIdentifier(newName) {
		return nil, errors.New("old_name and new_name must be valid non-keyword Go identifiers")
	}
	if oldName == newName {
		return map[string]any{"dry_run": dryRun, "old_name": oldName, "new_name": newName, "changed_files": 0, "occurrences": 0}, nil
	}
	if maxFiles <= 0 || maxFiles > 2000 {
		maxFiles = 500
	}
	type fileChange struct {
		Path        string `json:"path"`
		Occurrences int    `json:"occurrences"`
		Written     bool   `json:"written"`
		BackupID    string `json:"backup_id,omitempty"`
	}
	var changes []fileChange
	total := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		if len(changes) >= maxFiles {
			return filepath.SkipAll
		}
		src, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(src) {
			return nil
		}
		file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return nil
		}
		tf := fset.File(file.Pos())
		var spans [][2]int
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || id.Name != oldName {
				return true
			}
			start := tf.Offset(id.Pos())
			end := tf.Offset(id.End())
			if start >= 0 && end <= len(src) && start < end {
				spans = append(spans, [2]int{start, end})
			}
			return true
		})
		if len(spans) == 0 {
			return nil
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i][0] > spans[j][0] })
		next := append([]byte{}, src...)
		for _, span := range spans {
			next = append(next[:span[0]], append([]byte(newName), next[span[1]:]...)...)
		}
		rel, _ := filepath.Rel(t.Root, path)
		row := fileChange{Path: filepath.ToSlash(rel), Occurrences: len(spans), Written: !dryRun}
		if !dryRun {
			backup, _ := t.savePatchBackup(filepath.ToSlash(rel), string(src), "go-rename-symbol")
			row.BackupID = backup
			if err := os.WriteFile(path, next, 0o644); err != nil {
				return err
			}
		}
		total += len(spans)
		changes = append(changes, row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"dry_run": dryRun, "old_name": oldName, "new_name": newName, "changed_files": len(changes), "occurrences": total, "files": changes}, nil
}

func validGoIdentifier(name string) bool {
	return token.IsIdentifier(name) && token.Lookup(name) == token.IDENT
}

func goImportGraph(root, base string, maxEdges int) ([]map[string]any, error) {
	var edges []map[string]any
	fset := token.NewFileSet()
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(path))
		from := filepath.ToSlash(rel)
		if from == "." {
			from = file.Name.Name
		} else {
			from += " (" + file.Name.Name + ")"
		}
		for _, imp := range file.Imports {
			to := strings.Trim(imp.Path.Value, `"`)
			edges = append(edges, map[string]any{"from": from, "to": to, "file": filepath.ToSlash(strings.TrimPrefix(path, root+string(os.PathSeparator))), "line": fset.Position(imp.Pos()).Line})
			if len(edges) >= maxEdges {
				return filepath.SkipAll
			}
		}
		return nil
	})
	sort.SliceStable(edges, func(i, j int) bool {
		if fmt.Sprint(edges[i]["from"]) == fmt.Sprint(edges[j]["from"]) {
			return fmt.Sprint(edges[i]["to"]) < fmt.Sprint(edges[j]["to"])
		}
		return fmt.Sprint(edges[i]["from"]) < fmt.Sprint(edges[j]["from"])
	})
	return edges, err
}

func goListPackages(ctx context.Context, dir, pattern string, max int, timeout time.Duration) ([]map[string]any, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := backgroundprocess.CommandContext(cctx, "go", "list", "-json", pattern)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("go list failed: %s", msg)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var rows []map[string]any
	for {
		var pkg struct {
			ImportPath  string   `json:"ImportPath"`
			Name        string   `json:"Name"`
			Dir         string   `json:"Dir"`
			Root        string   `json:"Root"`
			Module      any      `json:"Module"`
			GoFiles     []string `json:"GoFiles"`
			CgoFiles    []string `json:"CgoFiles"`
			TestGoFiles []string `json:"TestGoFiles"`
			Imports     []string `json:"Imports"`
			Deps        []string `json:"Deps"`
			Error       any      `json:"Error"`
			DepsErrors  []any    `json:"DepsErrors"`
		}
		if err := dec.Decode(&pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return rows, err
		}
		rows = append(rows, map[string]any{
			"import_path":   pkg.ImportPath,
			"name":          pkg.Name,
			"dir":           pkg.Dir,
			"root":          pkg.Root,
			"module":        pkg.Module,
			"go_files":      pkg.GoFiles,
			"cgo_files":     pkg.CgoFiles,
			"test_go_files": pkg.TestGoFiles,
			"imports":       pkg.Imports,
			"deps_count":    len(pkg.Deps),
			"error":         pkg.Error,
			"deps_errors":   pkg.DepsErrors,
		})
		if len(rows) >= max {
			break
		}
	}
	return rows, nil
}

func goDiagnostics(root, base string, includeTests bool, maxFiles, maxDiagnostics int) (map[string]any, error) {
	if maxFiles <= 0 || maxFiles > 5000 {
		maxFiles = 1000
	}
	if maxDiagnostics <= 0 || maxDiagnostics > 5000 {
		maxDiagnostics = 500
	}
	fset := token.NewFileSet()
	filesChecked := 0
	var diagnostics []map[string]any
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		if !includeTests && strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filesChecked >= maxFiles || len(diagnostics) >= maxDiagnostics {
			return filepath.SkipAll
		}
		filesChecked++
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if _, err := parser.ParseFile(fset, path, nil, parser.AllErrors); err != nil {
			addGoParseDiagnostic(fset, rel, err, &diagnostics, maxDiagnostics)
		}
		if len(diagnostics) >= maxDiagnostics {
			return filepath.SkipAll
		}
		return nil
	})
	return map[string]any{
		"ok":               len(diagnostics) == 0,
		"files_checked":    filesChecked,
		"diagnostic_count": len(diagnostics),
		"diagnostics":      diagnostics,
	}, err
}

func workspaceDiagnostics(root, base string, includeTests bool, extensions []string, maxFiles, maxDiagnostics int) (map[string]any, error) {
	if maxFiles <= 0 || maxFiles > 5000 {
		maxFiles = 1000
	}
	if maxDiagnostics <= 0 || maxDiagnostics > 5000 {
		maxDiagnostics = 500
	}
	extFilter := map[string]bool{}
	for _, ext := range extensions {
		ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
		if ext != "" {
			extFilter[ext] = true
		}
	}
	filesChecked := 0
	countsByLanguage := map[string]int{}
	var diagnostics []map[string]any
	fset := token.NewFileSet()
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))
		if ext == "" || !codeExt("."+ext) {
			return nil
		}
		if len(extFilter) > 0 && !extFilter[ext] {
			return nil
		}
		if !includeTests && (strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".test."+ext) || strings.HasSuffix(path, ".spec."+ext)) {
			return nil
		}
		if filesChecked >= maxFiles || len(diagnostics) >= maxDiagnostics {
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() > defaultMaxSearchBytes {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		lang := languageForExt("." + ext)
		filesChecked++
		countsByLanguage[lang]++
		if ext == "go" {
			if _, err := parser.ParseFile(fset, path, nil, parser.AllErrors); err != nil {
				addGoParseDiagnostic(fset, rel, err, &diagnostics, maxDiagnostics)
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(b) {
			return nil
		}
		diagnostics = append(diagnostics, lightweightSyntaxDiagnostics(rel, lang, string(b), maxDiagnostics-len(diagnostics))...)
		if len(diagnostics) >= maxDiagnostics {
			return filepath.SkipAll
		}
		return nil
	})
	return map[string]any{
		"ok":                 len(diagnostics) == 0,
		"files_checked":      filesChecked,
		"diagnostic_count":   len(diagnostics),
		"counts_by_language": countsByLanguage,
		"diagnostics":        diagnostics,
	}, err
}

type syntaxFrame struct {
	Char   rune
	Line   int
	Column int
}

func lightweightSyntaxDiagnostics(file, language, text string, max int) []map[string]any {
	if max <= 0 {
		return nil
	}
	var out []map[string]any
	var stack []syntaxFrame
	line, col := 1, 0
	var quote rune
	quoteLine, quoteCol := 0, 0
	escaped := false
	lineComment := false
	blockComment := false
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '\n' {
			if quote != 0 && quote != '`' {
				out = append(out, syntaxDiag(file, language, quoteLine, quoteCol, "unterminated string literal"))
				if len(out) >= max {
					return out
				}
				quote = 0
			}
			line++
			col = 0
			lineComment = false
			escaped = false
			continue
		}
		col++
		next := rune(0)
		if i+1 < len(runes) {
			next = runes[i+1]
		}
		if lineComment {
			continue
		}
		if blockComment {
			if r == '*' && next == '/' {
				i++
				col++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
			}
			continue
		}
		if language == "python" && r == '#' {
			lineComment = true
			continue
		}
		if language != "python" && r == '/' && next == '/' {
			lineComment = true
			i++
			col++
			continue
		}
		if language != "python" && r == '/' && next == '*' {
			blockComment = true
			i++
			col++
			continue
		}
		switch r {
		case '\'', '"', '`':
			if r == '`' && language == "python" {
				continue
			}
			quote = r
			quoteLine, quoteCol = line, col
		case '(', '[', '{':
			stack = append(stack, syntaxFrame{Char: r, Line: line, Column: col})
		case ')', ']', '}':
			if len(stack) == 0 {
				out = append(out, syntaxDiag(file, language, line, col, "unmatched closing "+string(r)))
			} else {
				top := stack[len(stack)-1]
				if matchingClose(top.Char) != r {
					out = append(out, syntaxDiag(file, language, line, col, "mismatched closing "+string(r)+" for "+string(top.Char)))
				} else {
					stack = stack[:len(stack)-1]
				}
			}
			if len(out) >= max {
				return out
			}
		}
	}
	if quote != 0 && len(out) < max {
		out = append(out, syntaxDiag(file, language, quoteLine, quoteCol, "unterminated string literal"))
	}
	for i := len(stack) - 1; i >= 0 && len(out) < max; i-- {
		top := stack[i]
		out = append(out, syntaxDiag(file, language, top.Line, top.Column, "unclosed "+string(top.Char)))
	}
	if language == "python" && len(out) < max {
		out = append(out, pythonColonDiagnostics(file, text, max-len(out))...)
	}
	return out
}

func syntaxDiag(file, language string, line, column int, message string) map[string]any {
	return map[string]any{"file": file, "language": language, "line": line, "column": column, "message": message}
}

func matchingClose(r rune) rune {
	switch r {
	case '(':
		return ')'
	case '[':
		return ']'
	case '{':
		return '}'
	default:
		return 0
	}
}

func pythonColonDiagnostics(file, text string, max int) []map[string]any {
	if max <= 0 {
		return nil
	}
	var out []map[string]any
	blockRE := regexp.MustCompile(`^(async\s+def|def|class|if|elif|else|for|while|try|except|finally|with|match|case)\b|^(else|try|finally)\s*$`)
	for i, raw := range strings.Split(text, "\n") {
		line := stripPythonComment(raw)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "@") {
			continue
		}
		if blockRE.MatchString(trimmed) && !strings.HasSuffix(trimmed, ":") && !strings.HasSuffix(trimmed, "\\") {
			out = append(out, syntaxDiag(file, "python", i+1, len(raw), "python block statement likely missing ':'"))
			if len(out) >= max {
				return out
			}
		}
	}
	return out
}

func stripPythonComment(line string) string {
	var quote rune
	escaped := false
	for i, r := range line {
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == '#' {
			return line[:i]
		}
	}
	return line
}

func addGoParseDiagnostic(fset *token.FileSet, rel string, err error, out *[]map[string]any, max int) {
	if err == nil || len(*out) >= max {
		return
	}
	var list scanner.ErrorList
	if errors.As(err, &list) {
		for _, e := range list {
			if len(*out) >= max {
				return
			}
			*out = append(*out, map[string]any{"file": rel, "line": e.Pos.Line, "column": e.Pos.Column, "message": e.Msg})
		}
		return
	}
	pos := token.Position{}
	var scanErr *scanner.Error
	if errors.As(err, &scanErr) {
		pos = scanErr.Pos
	}
	row := map[string]any{"file": rel, "message": err.Error()}
	if pos.IsValid() {
		row["line"] = pos.Line
		row["column"] = pos.Column
	}
	*out = append(*out, row)
}

func identName(id *ast.Ident) string {
	if id == nil {
		return ""
	}
	return id.Name
}

func funcKind(fd *ast.FuncDecl) string {
	if fd != nil && fd.Recv != nil {
		return "method"
	}
	return "func"
}

func recvName(fd *ast.FuncDecl) string {
	if fd == nil || fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	return exprName(fd.Recv.List[0].Type)
}

func goFuncFullName(fd *ast.FuncDecl) string {
	if r := recvName(fd); r != "" {
		return r + "." + fd.Name.Name
	}
	return fd.Name.Name
}

func goFuncSignature(fd *ast.FuncDecl) string {
	if fd == nil {
		return ""
	}
	recv := recvName(fd)
	name := fd.Name.Name
	if recv != "" {
		name = recv + "." + name
	}
	return name + "(" + fieldListSummary(fd.Type.Params) + ")" + resultSummary(fd.Type.Results)
}

func fieldListSummary(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	var parts []string
	for _, f := range fl.List {
		typ := exprName(f.Type)
		if len(f.Names) == 0 {
			parts = append(parts, typ)
			continue
		}
		for _, name := range f.Names {
			parts = append(parts, name.Name+" "+typ)
		}
	}
	return strings.Join(parts, ", ")
}

func resultSummary(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	s := fieldListSummary(fl)
	if len(fl.List) == 1 && len(fl.List[0].Names) == 0 {
		return " " + s
	}
	return " (" + s + ")"
}

func goCallName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		left := exprName(x.X)
		if left == "" {
			return x.Sel.Name
		}
		return left + "." + x.Sel.Name
	case *ast.FuncLit:
		return "func literal"
	default:
		return exprName(expr)
	}
}

func exprName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return "*" + exprName(x.X)
	case *ast.SelectorExpr:
		left := exprName(x.X)
		if left == "" {
			return x.Sel.Name
		}
		return left + "." + x.Sel.Name
	case *ast.ArrayType:
		return "[]" + exprName(x.Elt)
	case *ast.MapType:
		return "map[" + exprName(x.Key) + "]" + exprName(x.Value)
	case *ast.ChanType:
		prefix := "chan "
		if x.Dir == ast.RECV {
			prefix = "<-chan "
		}
		if x.Dir == ast.SEND {
			prefix = "chan<- "
		}
		return prefix + exprName(x.Value)
	case *ast.Ellipsis:
		return "..." + exprName(x.Elt)
	case *ast.IndexExpr:
		return exprName(x.X)
	case *ast.IndexListExpr:
		return exprName(x.X)
	case *ast.InterfaceType:
		return "interface"
	case *ast.StructType:
		return "struct"
	case *ast.FuncType:
		return "func"
	default:
		return fmt.Sprintf("%T", expr)
	}
}

type codeSymbolPattern struct {
	re        *regexp.Regexp
	nameIndex int
	kind      string
	language  string
}

var symbolPatterns = []codeSymbolPattern{
	{re: regexp.MustCompile(`^\s*func\s+\([^)]+\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(`), nameIndex: 1, kind: "method", language: "go"},
	{re: regexp.MustCompile(`^\s*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`), nameIndex: 1, kind: "func", language: "go"},
	{re: regexp.MustCompile(`^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+interface\b`), nameIndex: 1, kind: "interface", language: "go"},
	{re: regexp.MustCompile(`^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|func|\w+)`), nameIndex: 1, kind: "type", language: "go"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`), nameIndex: 1, kind: "func", language: "javascript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`), nameIndex: 1, kind: "class", language: "javascript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`), nameIndex: 1, kind: "interface", language: "typescript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`), nameIndex: 1, kind: "type", language: "typescript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`), nameIndex: 1, kind: "enum", language: "typescript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>`), nameIndex: 1, kind: "func", language: "javascript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?function\b`), nameIndex: 1, kind: "func", language: "javascript"},
	{re: regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`), nameIndex: 1, kind: "const", language: "javascript"},
	{re: regexp.MustCompile(`^\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{`), nameIndex: 1, kind: "method", language: "javascript"},
	{re: regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`), nameIndex: 1, kind: "func", language: "python"},
	{re: regexp.MustCompile(`^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*[\(:]`), nameIndex: 1, kind: "class", language: "python"},
	{re: regexp.MustCompile(`^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)`), nameIndex: 1, kind: "class", language: "java"},
	{re: regexp.MustCompile(`^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`), nameIndex: 1, kind: "func", language: "rust"},
	{re: regexp.MustCompile(`^\s*(?:pub\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b`), nameIndex: 1, kind: "type", language: "rust"},
	{re: regexp.MustCompile(`^\s*(?:public|private|protected)?\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`), nameIndex: 1, kind: "func", language: "php"},
	{re: regexp.MustCompile(`^\s*def\s+([A-Za-z_][A-Za-z0-9_!?=]*)`), nameIndex: 1, kind: "func", language: "ruby"},
}

func genericDefinitions(root, base, symbol, kind string, maxResults int) ([]map[string]any, error) {
	symbol = strings.TrimSpace(symbol)
	kind = strings.ToLower(strings.TrimSpace(kind))
	var out []map[string]any
	err := walkCodeFiles(root, base, func(rel, path, text string) bool {
		for _, sym := range extractSymbols(rel, text) {
			if !matchesDefinitionSymbol(fmt.Sprint(sym["name"]), symbol) {
				continue
			}
			if kind != "" && strings.ToLower(fmt.Sprint(sym["kind"])) != kind {
				continue
			}
			out = append(out, sym)
			if len(out) >= maxResults {
				return false
			}
		}
		return true
	})
	return out, err
}

func matchesDefinitionSymbol(name, query string) bool {
	name = strings.TrimSpace(name)
	query = strings.TrimSpace(query)
	if name == "" || query == "" {
		return false
	}
	if name == query {
		return true
	}
	if strings.Contains(query, ".") {
		parts := strings.Split(query, ".")
		return name == parts[len(parts)-1]
	}
	return false
}

func extractSymbols(rel, text string) []map[string]any {
	var out []map[string]any
	for i, line := range strings.Split(text, "\n") {
		for _, re := range symbolPatterns {
			if m := re.re.FindStringSubmatch(line); len(m) > re.nameIndex {
				out = append(out, map[string]any{
					"file":      rel,
					"line":      i + 1,
					"name":      m[re.nameIndex],
					"kind":      re.kind,
					"language":  symbolLanguage(rel, re.language),
					"signature": strings.TrimSpace(line),
				})
				break
			}
		}
	}
	return out
}

func symbolLanguage(rel, fallback string) string {
	lang := languageForExt(filepath.Ext(rel))
	if lang != "" {
		return lang
	}
	return fallback
}

func walkCodeFiles(root, base string, fn func(rel, path, text string) bool) error {
	return filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !codeExt(filepath.Ext(path)) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > defaultMaxSearchBytes {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(b) {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if !fn(filepath.ToSlash(rel), path, string(b)) {
			return filepath.SkipAll
		}
		return nil
	})
}

func codeExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".go", ".js", ".jsx", ".ts", ".tsx", ".py", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".php", ".rb", ".cs":
		return true
	default:
		return false
	}
}

func keywordCall(s string) bool {
	switch s {
	case "if", "for", "switch", "return", "go", "defer", "func", "print", "println":
		return true
	default:
		return false
	}
}
