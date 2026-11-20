package agentcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type CodeIndexTool struct{ workspaceTool }

type CodeIndexRecord struct {
	WorkspaceRoot string            `json:"workspace_root"`
	Path          string            `json:"path"`
	BuiltAt       time.Time         `json:"built_at"`
	Files         []CodeIndexFile   `json:"files"`
	Symbols       []CodeIndexSymbol `json:"symbols"`
	CallEdges     []CodeIndexEdge   `json:"call_edges,omitempty"`
	ImportEdges   []CodeIndexEdge   `json:"import_edges,omitempty"`
}

type CodeIndexFile struct {
	Path        string    `json:"path"`
	Language    string    `json:"language,omitempty"`
	Size        int64     `json:"size"`
	ModTime     time.Time `json:"mod_time"`
	SHA256      string    `json:"sha256"`
	Summary     string    `json:"summary,omitempty"`
	SymbolCount int       `json:"symbol_count"`
}

type CodeIndexSymbol struct {
	Name      string `json:"name"`
	Kind      string `json:"kind,omitempty"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Signature string `json:"signature,omitempty"`
}

type CodeIndexEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	Kind string `json:"kind,omitempty"`
}

func (t *CodeIndexTool) Active() bool { return false }

func (t *CodeIndexTool) EffectsFor(args string) policy.Effects {
	var input struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return policy.Effects{policy.EffectUnknown}
	}
	switch strings.ToLower(strings.TrimSpace(input.Action)) {
	case "", "read", "search", "stale":
		return policy.Effects{policy.EffectRead}
	case "build":
		return policy.Effects{policy.EffectWrite}
	default:
		return policy.Effects{policy.EffectUnknown}
	}
}

func (t *CodeIndexTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_code_index",
		Description: "Build, read, search, or stale-check a persistent lightweight code index with file summaries, hashes, symbols, and signatures.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":      map[string]any{"type": "string", "description": "build/read/search/stale"},
				"path":        map[string]any{"type": "string", "description": "Relative directory. Defaults to workspace root."},
				"query":       map[string]any{"type": "string"},
				"kind":        map[string]any{"type": "string", "description": "file/symbol/call/import/edge; optional search filter."},
				"max_files":   map[string]any{"type": "integer"},
				"max_symbols": map[string]any{"type": "integer"},
				"max_edges":   map[string]any{"type": "integer"},
				"force":       map[string]any{"type": "boolean"},
			},
		},
	}
}

func (t *CodeIndexTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action     string `json:"action"`
		Path       string `json:"path"`
		Query      string `json:"query"`
		Kind       string `json:"kind"`
		MaxFiles   int    `json:"max_files"`
		MaxSymbols int    `json:"max_symbols"`
		MaxEdges   int    `json:"max_edges"`
		Force      bool   `json:"force"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "read"
	}
	switch action {
	case "build":
		if t.ReviewMode {
			return "", errors.New("review profile cannot persist a code index")
		}
		base, err := t.resolve(a.Path)
		if err != nil {
			return "", err
		}
		rec, err := buildCodeIndex(t.Root, base, a.MaxFiles, a.MaxSymbols, a.MaxEdges)
		if err != nil {
			return "", err
		}
		if err := writeJSONAtomic(codeIndexPath(t.Root), rec); err != nil {
			return "", err
		}
		return jsonTool(rec, 30000)
	case "read":
		rec, err := readCodeIndex(t.Root)
		if err != nil {
			if a.Force || os.IsNotExist(err) {
				base, rerr := t.resolve(a.Path)
				if rerr != nil {
					return "", rerr
				}
				rec, rerr = buildCodeIndex(t.Root, base, a.MaxFiles, a.MaxSymbols, a.MaxEdges)
				if rerr != nil {
					return "", rerr
				}
				if !t.ReviewMode {
					_ = writeJSONAtomic(codeIndexPath(t.Root), rec)
				}
				return jsonTool(rec, 30000)
			}
			return "", err
		}
		return jsonTool(rec, 30000)
	case "search":
		rec, err := readCodeIndex(t.Root)
		if err != nil {
			return "", err
		}
		return jsonTool(searchCodeIndex(rec, a.Query, a.Kind, a.MaxFiles, a.MaxSymbols, a.MaxEdges), 30000)
	case "stale":
		rec, err := readCodeIndex(t.Root)
		if err != nil {
			return "", err
		}
		return jsonTool(staleCodeIndex(t.Root, rec, a.MaxFiles), 24000)
	default:
		return "", fmt.Errorf("unknown code index action %q", a.Action)
	}
}

func buildCodeIndex(root, base string, maxFiles, maxSymbols, maxEdges int) (*CodeIndexRecord, error) {
	if maxFiles <= 0 || maxFiles > 20000 {
		maxFiles = 5000
	}
	if maxSymbols <= 0 || maxSymbols > 100000 {
		maxSymbols = 20000
	}
	if maxEdges <= 0 || maxEdges > 100000 {
		maxEdges = 20000
	}
	rec := &CodeIndexRecord{WorkspaceRoot: root, Path: relToRoot(root, base), BuiltAt: time.Now().UTC()}
	err := walkCodeFiles(root, base, func(rel, path, text string) bool {
		if len(rec.Files) >= maxFiles {
			return false
		}
		info, err := os.Stat(path)
		if err != nil {
			return true
		}
		syms := extractSymbols(rel, text)
		cfile := CodeIndexFile{
			Path:        rel,
			Language:    languageForExt(filepath.Ext(path)),
			Size:        info.Size(),
			ModTime:     info.ModTime().UTC(),
			SHA256:      textSHA256(text),
			Summary:     summarizeCodeFile(rel, text, syms),
			SymbolCount: len(syms),
		}
		rec.Files = append(rec.Files, cfile)
		for _, sym := range syms {
			if len(rec.Symbols) >= maxSymbols {
				break
			}
			rec.Symbols = append(rec.Symbols, CodeIndexSymbol{
				Name:      fmt.Sprint(sym["name"]),
				Kind:      firstNonEmptyString(fmt.Sprint(sym["kind"]), symbolKind(fmt.Sprint(sym["signature"]))),
				File:      rel,
				Line:      intFromAny(sym["line"]),
				Signature: fmt.Sprint(sym["signature"]),
			})
		}
		return len(rec.Symbols) < maxSymbols
	})
	sort.Slice(rec.Files, func(i, j int) bool { return rec.Files[i].Path < rec.Files[j].Path })
	sort.Slice(rec.Symbols, func(i, j int) bool {
		if rec.Symbols[i].File == rec.Symbols[j].File {
			return rec.Symbols[i].Line < rec.Symbols[j].Line
		}
		return rec.Symbols[i].File < rec.Symbols[j].File
	})
	if edges, eerr := goASTCallGraph(root, base, maxEdges); eerr == nil {
		rec.CallEdges = codeIndexEdges(edges, "call")
	}
	if edges, eerr := goImportGraph(root, base, maxEdges); eerr == nil {
		rec.ImportEdges = codeIndexEdges(edges, "import")
	}
	return rec, err
}

func readCodeIndex(root string) (*CodeIndexRecord, error) {
	var rec CodeIndexRecord
	if err := readJSONFile(codeIndexPath(root), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func searchCodeIndex(rec *CodeIndexRecord, query, kind string, maxFiles, maxSymbols, maxEdges int) map[string]any {
	query = strings.ToLower(strings.TrimSpace(query))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if maxFiles <= 0 || maxFiles > 1000 {
		maxFiles = 120
	}
	if maxSymbols <= 0 || maxSymbols > 2000 {
		maxSymbols = 300
	}
	if maxEdges <= 0 || maxEdges > 3000 {
		maxEdges = 500
	}
	var files []CodeIndexFile
	var symbols []CodeIndexSymbol
	var callEdges []CodeIndexEdge
	var importEdges []CodeIndexEdge
	if kind == "" || kind == "file" || kind == "files" {
		for _, f := range rec.Files {
			hay := strings.ToLower(f.Path + " " + f.Language + " " + f.Summary)
			if query == "" || strings.Contains(hay, query) {
				files = append(files, f)
				if len(files) >= maxFiles {
					break
				}
			}
		}
	}
	if kind == "" || kind == "symbol" || kind == "symbols" {
		for _, s := range rec.Symbols {
			hay := strings.ToLower(s.Name + " " + s.Kind + " " + s.File + " " + s.Signature)
			if query == "" || strings.Contains(hay, query) {
				symbols = append(symbols, s)
				if len(symbols) >= maxSymbols {
					break
				}
			}
		}
	}
	if kind == "" || kind == "call" || kind == "calls" || kind == "edge" || kind == "edges" {
		for _, e := range rec.CallEdges {
			hay := strings.ToLower(e.From + " " + e.To + " " + e.File + " " + e.Kind)
			if query == "" || strings.Contains(hay, query) {
				callEdges = append(callEdges, e)
				if len(callEdges) >= maxEdges {
					break
				}
			}
		}
	}
	if kind == "" || kind == "import" || kind == "imports" || kind == "edge" || kind == "edges" {
		for _, e := range rec.ImportEdges {
			hay := strings.ToLower(e.From + " " + e.To + " " + e.File + " " + e.Kind)
			if query == "" || strings.Contains(hay, query) {
				importEdges = append(importEdges, e)
				if len(importEdges) >= maxEdges {
					break
				}
			}
		}
	}
	return map[string]any{"built_at": rec.BuiltAt, "files": files, "symbols": symbols, "call_edges": callEdges, "import_edges": importEdges, "impact": impactSummary(query, symbols, callEdges, importEdges)}
}

func staleCodeIndex(root string, rec *CodeIndexRecord, maxFiles int) map[string]any {
	if maxFiles <= 0 || maxFiles > 5000 {
		maxFiles = 500
	}
	type row struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	var stale []row
	for _, f := range rec.Files {
		if len(stale) >= maxFiles {
			break
		}
		path := filepath.Join(root, filepath.FromSlash(f.Path))
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			stale = append(stale, row{Path: f.Path, Reason: "deleted"})
			continue
		}
		if err != nil {
			continue
		}
		if info.Size() != f.Size || !info.ModTime().UTC().Equal(f.ModTime) {
			stale = append(stale, row{Path: f.Path, Reason: "modified"})
		}
	}
	return map[string]any{"built_at": rec.BuiltAt, "stale_count": len(stale), "stale": stale}
}

func codeIndexEdges(rows []map[string]any, kind string) []CodeIndexEdge {
	out := make([]CodeIndexEdge, 0, len(rows))
	for _, row := range rows {
		edge := CodeIndexEdge{
			From: strings.TrimSpace(fmt.Sprint(row["from"])),
			To:   strings.TrimSpace(fmt.Sprint(row["to"])),
			File: strings.TrimSpace(fmt.Sprint(row["file"])),
			Line: intFromAny(row["line"]),
			Kind: kind,
		}
		if edge.From == "" || edge.To == "" {
			continue
		}
		out = append(out, edge)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File == out[j].File {
			if out[i].Line == out[j].Line {
				return out[i].From < out[j].From
			}
			return out[i].Line < out[j].Line
		}
		return out[i].File < out[j].File
	})
	return out
}

func impactSummary(query string, symbols []CodeIndexSymbol, calls, imports []CodeIndexEdge) map[string]any {
	query = strings.TrimSpace(query)
	files := map[string]bool{}
	for _, sym := range symbols {
		if sym.File != "" {
			files[sym.File] = true
		}
	}
	for _, edge := range calls {
		if edge.File != "" {
			files[edge.File] = true
		}
	}
	for _, edge := range imports {
		if edge.File != "" {
			files[edge.File] = true
		}
	}
	var outFiles []string
	for f := range files {
		outFiles = append(outFiles, f)
	}
	sort.Strings(outFiles)
	if len(outFiles) > 80 {
		outFiles = outFiles[:80]
	}
	return map[string]any{
		"query":               query,
		"symbol_matches":      len(symbols),
		"call_edge_matches":   len(calls),
		"import_edge_matches": len(imports),
		"files":               outFiles,
	}
}

func codeIndexPath(root string) string {
	return filepath.Join(root, ".xbai", "code_index.json")
}

func summarizeCodeFile(rel, text string, syms []map[string]any) string {
	lines := strings.Split(text, "\n")
	var comments []string
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "*") {
			comments = append(comments, strings.TrimSpace(strings.TrimLeft(strings.TrimPrefix(s, "//"), "#* ")))
			if len(strings.Join(comments, " ")) > 280 {
				break
			}
			continue
		}
		if len(comments) > 0 {
			break
		}
	}
	var names []string
	for _, sym := range syms {
		name := strings.TrimSpace(fmt.Sprint(sym["name"]))
		if name != "" {
			names = append(names, name)
		}
		if len(names) >= 12 {
			break
		}
	}
	parts := []string{fmt.Sprintf("%s: %d line(s)", rel, len(lines))}
	if len(names) > 0 {
		parts = append(parts, "symbols: "+strings.Join(names, ", "))
	}
	if len(comments) > 0 {
		parts = append(parts, "notes: "+clampString(strings.Join(comments, " "), 360))
	}
	return clampString(strings.Join(parts, "; "), 700)
}

func textSHA256(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func languageForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".go":
		return "go"
	case ".js", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".c", ".cc", ".cpp", ".h", ".hpp":
		return "cpp"
	case ".rs":
		return "rust"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".cs":
		return "csharp"
	default:
		return strings.TrimPrefix(strings.ToLower(ext), ".")
	}
}

func symbolKind(signature string) string {
	s := strings.TrimSpace(signature)
	switch {
	case strings.HasPrefix(s, "func "):
		return "func"
	case strings.HasPrefix(s, "type "):
		return "type"
	case strings.Contains(s, " class "):
		return "class"
	case strings.HasPrefix(s, "class "):
		return "class"
	case strings.HasPrefix(s, "def "):
		return "func"
	default:
		return "symbol"
	}
}

func intFromAny(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	default:
		return 0
	}
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
