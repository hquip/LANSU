// Package audit provides a bounded, path-insensitive source-to-sink heuristic.
// Go functions use go/parser; Python/JS use a conservative lexical front end.
// Findings require review and never constitute verified exploit evidence.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"xbai/internal/filesystem"
)

type Location struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Message string `json:"message,omitempty"`
}
type Finding struct {
	OriginalSARIF json.RawMessage `json:"original_sarif,omitempty"`
	ID            string          `json:"id"`
	RuleID        string          `json:"rule_id"`
	CWE           string          `json:"cwe"`
	Language      string          `json:"language"`
	Message       string          `json:"message"`
	Status        string          `json:"status"`
	Severity      string          `json:"severity"`
	Flow          []Location      `json:"flow"`
}
type Report struct {
	Frontends   map[string]string `json:"frontends,omitempty"`
	Engine      string            `json:"engine"`
	Files       int               `json:"files"`
	Findings    []Finding         `json:"findings"`
	Limitations []string          `json:"limitations"`
}
type statement struct {
	target, expr string
	line         int
	returns      bool
}
type function struct {
	name, path, language, group string
	params                      []string
	body                        []statement
	resolve                     map[string]string
}
type origin struct {
	safeSQL bool
	param   int
	flow    []Location
}
type taint []origin
type sink struct {
	rule, cwe string
	loc       Location
	taint     taint
}
type summary struct {
	returns taint
	sinks   []sink
}
type lexeme struct {
	text   string
	quoted bool
}

type ScanOptions struct {
	Exclude func(string) bool
	Lexical bool
}

func Scan(ctx context.Context, root string) (Report, error) {
	return ScanWithOptions(ctx, root, ScanOptions{})
}
func ScanWithOptions(ctx context.Context, root string, options ScanOptions) (Report, error) {
	result := Report{Engine: "xbai-source-flow-v2", Findings: []Finding{}, Limitations: []string{"Heuristic, path-insensitive analysis; all findings require manual review.", "Expression flow remains bounded and path-insensitive. Reflection, arbitrary dynamic dispatch and implicit flows are not resolved. Frontend selection is reported explicitly.", "Function summaries resolve only unambiguous local names; cross-language data flow is not modeled."}}
	result.Frontends = map[string]string{"go": "go/parser", "python": "python ast (-I -S)", "javascript_typescript": "esbuild + goja AST"}
	if options.Lexical {
		result.Frontends["python"] = "legacy lexical"
		result.Frontends["javascript_typescript"] = "legacy lexical"
	}
	root, e := filesystem.Canonical(root)
	if e != nil {
		return result, e
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return result, fmt.Errorf("audit root must be an existing directory")
	}
	var functions []function
	total := int64(0)
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if options.Exclude != nil && path != root {
			rel, _ := filepath.Rel(root, path)
			if options.Exclude(filepath.ToSlash(rel)) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		lang := ""
		switch strings.ToLower(filepath.Ext(path)) {
		case ".go":
			lang = "go"
		case ".py":
			lang = "python"
		case ".js", ".jsx", ".ts", ".tsx":
			lang = "javascript"
		default:
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return nil
		}
		if st.Size() > 1<<20 {
			return fmt.Errorf("source file exceeds 1 MiB: %s", path)
		}
		total += st.Size()
		if total > 16<<20 || result.Files >= 1000 {
			return fmt.Errorf("audit source limit exceeded")
		}
		canonical, err := filesystem.Canonical(path)
		if err != nil || !within(root, canonical) {
			return fmt.Errorf("source path redirects outside workspace")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		var parsed []function
		if lang == "go" {
			parsed, err = parseGo(rel, b)
		} else {
			if options.Lexical {
				parsed = parseLexical(rel, lang, string(b))
			} else if lang == "python" {
				parsed, err = parsePythonAST(ctx, rel, string(b))
			} else {
				parsed, err = parseJavaScriptAST(rel, string(b))
			}
		}
		if err != nil {
			return err
		}
		functions = append(functions, parsed...)
		result.Files++
		return nil
	})
	if e != nil {
		return result, e
	}
	counts := map[string]int{}
	for _, f := range functions {
		counts[f.group+":"+f.name]++
	}
	summaries := map[string]summary{}
	for iteration := 0; iteration < 12; iteration++ {
		if e = ctx.Err(); e != nil {
			return result, e
		}
		changed := false
		for _, f := range functions {
			if counts[f.group+":"+f.name] != 1 {
				continue
			}
			value := analyze(f, summaries, counts)
			key := f.group + ":" + f.name
			if summaryKey(value) != summaryKey(summaries[key]) {
				changed = true
			}
			summaries[key] = value
		}
		if !changed {
			break
		}
	}
	seen := map[string]bool{}
	for _, f := range functions {
		value := analyze(f, summaries, counts)
		for _, s := range value.sinks {
			for _, o := range s.taint {
				if o.param >= 0 || len(o.flow) == 0 {
					continue
				}
				flow := appendFlow(o.flow, s.loc)
				raw := s.rule + ":" + s.loc.Path + ":" + strconv.Itoa(s.loc.Line) + ":" + flow[0].Path + ":" + strconv.Itoa(flow[0].Line)
				h := sha256.Sum256([]byte(raw))
				id := hex.EncodeToString(h[:16])
				if seen[id] {
					continue
				}
				seen[id] = true
				result.Findings = append(result.Findings, Finding{ID: id, RuleID: s.rule, CWE: s.cwe, Language: f.language, Message: s.loc.Message + " receives potentially untrusted input", Status: "suspected", Severity: "warning", Flow: flow})
				if len(result.Findings) >= 500 {
					return result, fmt.Errorf("audit finding limit exceeded")
				}
			}
		}
	}
	sort.Slice(result.Findings, func(i, j int) bool { return result.Findings[i].ID < result.Findings[j].ID })
	return result, nil
}
func skipDir(name string) bool {
	switch name {
	case ".git", ".agent", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build":
		return true
	}
	return false
}
func within(root, path string) bool {
	rel, e := filepath.Rel(root, path)
	return e == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
func parseGo(path string, b []byte) ([]function, error) {
	fset := token.NewFileSet()
	file, e := parser.ParseFile(fset, path, b, 0)
	if e != nil {
		return nil, fmt.Errorf("parse %s: %w", path, e)
	}
	var out []function
	text := func(n ast.Node) string {
		if n == nil {
			return ""
		}
		start, end := fset.Position(n.Pos()).Offset, fset.Position(n.End()).Offset
		if start < 0 || end > len(b) {
			return ""
		}
		return string(b[start:end])
	}
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		f := function{name: fd.Name.Name, path: path, language: "go", group: "go:" + filepath.ToSlash(filepath.Dir(path)) + ":" + file.Name.Name}
		if fd.Type.Params != nil {
			for _, p := range fd.Type.Params.List {
				for _, n := range p.Names {
					f.params = append(f.params, n.Name)
				}
			}
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if n == nil {
				return true
			}
			line := fset.Position(n.Pos()).Line
			switch n := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					expr := ""
					if i < len(n.Rhs) {
						expr = text(n.Rhs[i])
					} else if len(n.Rhs) == 1 {
						expr = text(n.Rhs[0])
					}
					f.body = append(f.body, statement{target: text(l), expr: expr, line: line})
				}
				return false
			case *ast.ValueSpec:
				for i, l := range n.Names {
					if i < len(n.Values) {
						f.body = append(f.body, statement{target: l.Name, expr: text(n.Values[i]), line: line})
					}
				}
				return false
			case *ast.ReturnStmt:
				for _, v := range n.Results {
					f.body = append(f.body, statement{expr: text(v), line: line, returns: true})
				}
				return false
			case *ast.ExprStmt:
				f.body = append(f.body, statement{expr: text(n.X), line: line})
				return false
			case *ast.IfStmt:
				f.body = append(f.body, statement{expr: text(n.Cond), line: line})
			}
			return true
		})
		out = append(out, f)
	}
	return out, nil
}

var pyFunction = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)`)
var jsFunction = regexp.MustCompile(`(?:function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>)`)
var assignment = regexp.MustCompile(`^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?::[^=]+)?(?:\+)?=\s*([^=>].*|)$`)

func parseLexical(path, language, body string) []function {
	group := language // only globally unambiguous functions are linked
	out := []function{{name: "<module>:" + path, path: path, language: language, group: group}}
	current := 0
	baseIndent := 0
	braces := 0
	for i, line := range strings.Split(body, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		match := pyFunction.FindStringSubmatch(line)
		name, params := "", ""
		if language == "python" && match != nil {
			name, params = match[1], match[2]
		}
		if language == "javascript" {
			if m := jsFunction.FindStringSubmatch(line); m != nil {
				name, params = m[1], m[2]
				if name == "" {
					name, params = m[3], m[4]
				}
			}
		}
		if name != "" {
			f := function{name: name, path: path, language: language, group: group}
			for _, param := range strings.Split(params, ",") {
				p := strings.TrimSpace(strings.Split(strings.Split(param, ":")[0], "=")[0])
				if p != "" {
					f.params = append(f.params, p)
				}
			}
			out = append(out, f)
			current = len(out) - 1
			baseIndent = len(line) - len(strings.TrimLeft(line, " \t"))
			braces = 0
			if language == "python" {
				if colon := strings.Index(trim, "):"); colon >= 0 && len(trim) > colon+2 {
					trim = strings.TrimSpace(trim[colon+2:])
				} else {
					continue
				}
			} else {
				if brace := strings.Index(trim, "{"); brace >= 0 {
					trim = trim[brace+1:]
					braces = 1
				} else {
					continue
				}
			}
		} else if language == "python" && current > 0 && len(line)-len(strings.TrimLeft(line, " \t")) <= baseIndent {
			current = 0
		}
		parts := splitStatements(trim)
		for _, part := range parts {
			part = strings.TrimSpace(strings.Trim(part, "{}"))
			if part == "" {
				continue
			}
			st := statement{line: i + 1, expr: part}
			if strings.HasPrefix(part, "return ") {
				st.expr = strings.TrimSpace(strings.TrimPrefix(part, "return "))
				st.returns = true
			} else if m := assignment.FindStringSubmatch(part); m != nil {
				st.target, st.expr = m[1], m[2]
			}
			out[current].body = append(out[current].body, st)
		}
		if language == "javascript" && current > 0 {
			for _, t := range lex(trim) {
				if t.quoted {
					continue
				}
				if t.text == "{" {
					braces++
				}
				if t.text == "}" {
					braces--
				}
			}
			if braces <= 0 {
				current = 0
			}
		}
	}
	return out
}
func splitStatements(s string) []string {
	tokens := lex(s)
	var out []string
	var b strings.Builder
	depth := 0
	for _, t := range tokens {
		if !t.quoted {
			if t.text == "(" || t.text == "[" {
				depth++
			}
			if t.text == ")" || t.text == "]" {
				depth--
			}
			if t.text == ";" && depth == 0 {
				out = append(out, b.String())
				b.Reset()
				continue
			}
		}
		if t.quoted {
			b.WriteString(strconv.Quote(t.text))
		} else {
			b.WriteString(t.text)
		}
		b.WriteByte(' ')
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}
func lex(s string) []lexeme {
	var out []lexeme
	r := []rune(s)
	for i := 0; i < len(r); {
		c := r[i]
		if unicode.IsSpace(c) {
			i++
			continue
		}
		if c == '#' || c == '/' && i+1 < len(r) && r[i+1] == '/' {
			break
		}
		if c == '/' && i+1 < len(r) && r[i+1] == '*' {
			i += 2
			for i+1 < len(r) && !(r[i] == '*' && r[i+1] == '/') {
				i++
			}
			i = min(i+2, len(r))
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			q := c
			i++
			var b strings.Builder
			for i < len(r) && r[i] != q {
				if r[i] == '\\' && i+1 < len(r) {
					i++
					b.WriteRune(r[i])
					i++
					continue
				}
				b.WriteRune(r[i])
				i++
			}
			if i < len(r) {
				i++
			}
			out = append(out, lexeme{text: b.String(), quoted: true})
			continue
		}
		if unicode.IsLetter(c) || c == '_' || c == '$' || unicode.IsDigit(c) {
			start := i
			i++
			for i < len(r) && (unicode.IsLetter(r[i]) || unicode.IsDigit(r[i]) || r[i] == '_' || r[i] == '$') {
				i++
			}
			out = append(out, lexeme{text: string(r[start:i])})
			continue
		}
		out = append(out, lexeme{text: string(c)})
		i++
	}
	return out
}
func tokenCode(ts []lexeme) string {
	var b strings.Builder
	for _, t := range ts {
		if !t.quoted {
			b.WriteString(t.text)
		}
	}
	return b.String()
}
func appendFlow(flow []Location, loc Location) []Location {
	out := append([]Location(nil), flow...)
	for _, v := range out {
		if v.Path == loc.Path && v.Line == loc.Line && v.Message == loc.Message {
			return out
		}
	}
	if len(out) < 32 {
		out = append(out, loc)
	}
	return out
}
func merge(a, b taint) taint {
	out := append(taint(nil), a...)
	for _, v := range b {
		key := originKey(v)
		exists := false
		for _, x := range out {
			if originKey(x) == key {
				exists = true
				break
			}
		}
		if !exists && len(out) < 16 {
			out = append(out, v)
		}
	}
	return out
}
func originKey(o origin) string {
	if o.param >= 0 {
		return fmt.Sprintf("param:%d:safeSQL=%t", o.param, o.safeSQL)
	}
	if len(o.flow) == 0 {
		return ""
	}
	return fmt.Sprintf("%s:%d:safeSQL=%t", o.flow[0].Path, o.flow[0].Line, o.safeSQL)
}
func summaryKey(s summary) string {
	var keys []string
	for _, o := range s.returns {
		keys = append(keys, "return:"+originKey(o))
	}
	for _, v := range s.sinks {
		for _, o := range v.taint {
			keys = append(keys, v.rule+v.loc.Path+strconv.Itoa(v.loc.Line)+originKey(o))
		}
	}
	sort.Strings(keys)
	return strings.Join(keys, "|")
}
func analyze(f function, summaries map[string]summary, counts map[string]int) summary {
	env := map[string]taint{}
	for i, name := range f.params {
		env[name] = taint{{param: i}}
	}
	out := summary{}
	for _, st := range f.body {
		loc := Location{Path: f.path, Line: st.line}
		value, sinks := eval(lex(st.expr), env, loc, f.group, summaries, counts, f.resolve, 0)
		out.sinks = append(out.sinks, sinks...)
		if st.target != "" {
			for i := range value {
				value[i].flow = appendFlow(value[i].flow, Location{Path: f.path, Line: st.line, Message: "assigned to " + st.target})
			}
			env[tokenCode(lex(st.target))] = value
		}
		if st.returns {
			out.returns = merge(out.returns, value)
		}
	}
	seen := map[string]bool{}
	bounded := out.sinks[:0]
	for _, sink := range out.sinks {
		key := sink.rule + sink.loc.Path + strconv.Itoa(sink.loc.Line)
		for _, origin := range sink.taint {
			key += originKey(origin)
		}
		if !seen[key] && len(bounded) < 512 {
			seen[key] = true
			bounded = append(bounded, sink)
		}
	}
	out.sinks = bounded
	return out
}
func eval(ts []lexeme, env map[string]taint, loc Location, group string, summaries map[string]summary, counts map[string]int, resolver map[string]string, depth int) (taint, []sink) {
	if depth > 24 {
		return nil, nil
	}
	var value taint
	var sinks []sink

	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.quoted { // interpolation remains tainted if it embeds known identifiers
			if strings.Contains(t.text, "${") || strings.Contains(t.text, "{") {
				for name, v := range env {
					if strings.Contains(t.text, "${"+name) || strings.Contains(t.text, "{"+name+"}") {
						value = merge(value, v)
					}
				}
			}
			continue
		}
		name := t.text
		j := i + 1
		for j+1 < len(ts) && ts[j].text == "." && !ts[j+1].quoted {
			name += "." + ts[j+1].text
			j += 2
		}
		if sourceName(name) {
			value = merge(value, taint{{param: -1, flow: []Location{{Path: loc.Path, Line: loc.Line, Message: "untrusted request input"}}}})
		}
		if j < len(ts) && ts[j].text == "(" {
			end := matching(ts, j)
			if end < 0 {
				continue
			}
			arguments := splitArgs(ts[j+1 : end])
			var values []taint
			for _, arg := range arguments {
				v, nested := eval(arg, env, loc, group, summaries, counts, resolver, depth+1)
				values = append(values, v)
				sinks = append(sinks, nested...)
			}
			if rule, cwe, index, ok := sinkArgument(name, arguments); ok && index < len(values) {
				sinks = append(sinks, sink{rule: rule, cwe: cwe, loc: Location{Path: loc.Path, Line: loc.Line, Message: name + " argument"}, taint: sinkTaint(rule, values[index])})
			}
			resolved := name
			if target, ok := resolver[name]; ok {
				resolved = target
			} else if dot := strings.Index(name, "."); dot >= 0 {
				if prefix, ok := resolver[name[:dot]+".*"]; ok {
					resolved = prefix + name[dot+1:]
				}
			}
			key := group + ":" + resolved
			if counts[key] == 1 {
				summary := summaries[key]
				substitute := func(origins taint) taint {
					var result taint
					for _, o := range origins {
						if o.param >= 0 {
							if o.param < len(values) {
								for _, v := range values[o.param] {
									v.safeSQL = v.safeSQL || o.safeSQL
									v.flow = appendFlow(v.flow, Location{Path: loc.Path, Line: loc.Line, Message: "passed to " + name})
									for _, step := range o.flow {
										v.flow = appendFlow(v.flow, step)
									}
									result = merge(result, taint{v})
								}
							}
						} else {
							result = merge(result, taint{o})
						}
					}
					return result
				}
				value = merge(value, substitute(summary.returns))
				for _, s := range summary.sinks {
					s.taint = sinkTaint(s.rule, substitute(s.taint))
					sinks = append(sinks, s)
				}
			} else {
				for _, v := range values {
					value = merge(value, v)
				}
			}
			_, shadowed := env[name]
			_, bound := resolver[name]
			if !shadowed && !bound && (group == "python" && (name == "int" || name == "float") || group == "javascript" && (name == "Number" || name == "parseInt" || name == "parseFloat")) {
				for i := range value {
					value[i].safeSQL = true
				}
			}
			i = end
			continue
		}
		if v, ok := env[name]; ok {
			value = merge(value, v)
		} else {
			value = merge(value, env[t.text])
		}
		i = j - 1
	}
	return value, sinks
}
func matching(ts []lexeme, start int) int {
	depth := 0
	for i := start; i < len(ts); i++ {
		if ts[i].quoted {
			continue
		}
		if ts[i].text == "(" {
			depth++
		}
		if ts[i].text == ")" {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
func splitArgs(ts []lexeme) [][]lexeme {
	if len(ts) == 0 {
		return nil
	}
	var out [][]lexeme
	start, depth := 0, 0
	for i, t := range ts {
		if t.quoted {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				out = append(out, ts[start:i])
				start = i + 1
			}
		}
	}
	return append(out, ts[start:])
}
func literal(ts []lexeme) string {
	if len(ts) == 1 && ts[0].quoted {
		return ts[0].text
	}
	return ""
}
func sinkArgument(name string, args [][]lexeme) (string, string, int, bool) {
	lower := strings.ToLower(name)
	last := lower
	if p := strings.LastIndex(last, "."); p >= 0 {
		last = last[p+1:]
	}
	index := 0
	sqlReceiver := strings.Contains(lower, "db.") || strings.Contains(lower, "tx.") || strings.Contains(lower, "cursor.") || strings.Contains(lower, "conn.") || strings.Contains(lower, "sql.")
	if sqlReceiver && (last == "query" || last == "queryrow" || last == "exec" || last == "execute" || last == "executemany" || last == "raw" || last == "querycontext" || last == "execcontext" || last == "queryrowcontext") {
		if strings.HasSuffix(last, "context") {
			index = 1
		}
		return "xbai/sql-injection", "CWE-89", index, true
	}
	if lower == "exec.command" || lower == "exec.commandcontext" {
		if last == "commandcontext" {
			index = 1
		}
		if index >= len(args) {
			return "", "", 0, false
		}
		program := literal(args[index])
		if program == "" {
			return "xbai/command-injection", "CWE-78", index, true
		}
		if (program == "sh" || program == "bash" || program == "cmd" || program == "powershell") && index+2 < len(args) {
			flag := literal(args[index+1])
			if flag == "-c" || flag == "/c" || strings.EqualFold(flag, "-command") {
				return "xbai/command-injection", "CWE-78", index + 2, true
			}
		}
		return "", "", 0, false
	}
	if lower == "os.system" || lower == "os.popen" || strings.HasSuffix(lower, "child_process.exec") || strings.HasSuffix(lower, "child_process.execsync") {
		return "xbai/command-injection", "CWE-78", 0, true
	}
	if strings.HasPrefix(lower, "subprocess.") {
		if strings.Contains(tokenCode(flatten(args)), "shell=True") {
			return "xbai/command-injection", "CWE-78", 0, true
		}
		return "", "", 0, false
	}
	if lower == "open" || lower == "os.open" || lower == "os.readfile" || lower == "os.writefile" || strings.HasPrefix(lower, "fs.") && (last == "readfile" || last == "readfilesync" || last == "writefile" || last == "writefilesync") {
		return "xbai/path-traversal", "CWE-22", 0, true
	}
	if lower == "fetch" || lower == "http.get" || strings.HasPrefix(lower, "requests.") || strings.HasPrefix(lower, "axios.") {
		return "xbai/ssrf", "CWE-918", 0, true
	}
	if lower == "http.newrequest" {
		return "xbai/ssrf", "CWE-918", 1, true
	}
	if lower == "http.newrequestwithcontext" {
		return "xbai/ssrf", "CWE-918", 2, true
	}
	return "", "", 0, false
}
func flatten(args [][]lexeme) []lexeme {
	var out []lexeme
	for _, v := range args {
		out = append(out, v...)
	}
	return out
}

func sourceName(name string) bool {
	for _, source := range []string{".FormValue", ".PostFormValue", ".QueryParam", ".GetQuery", ".URL.Query", "r.Body", "req.Body", "request.Body", "request.args", "request.form", "request.json", "request.get_json", "req.query", "req.params", "req.body", "req.cookies", "ctx.query", "ctx.request.body"} {
		if strings.Contains(name, source) {
			return true
		}
	}
	return false
}
func sinkTaint(rule string, value taint) taint {
	var out taint
	for _, o := range value {
		if rule == "xbai/sql-injection" && o.safeSQL {
			continue
		}
		out = append(out, o)
	}
	return out
}
