package audit

import (
	"context"
	"crypto/sha256"
	"fmt"
	jsast "github.com/dop251/goja/ast"
	"net/url"
	"regexp"
	"strings"
)

type JSReference struct {
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
	Line      int    `json:"line"`
}
type JSCall struct {
	Callee    string `json:"callee"`
	Line      int    `json:"line"`
	Arguments int    `json:"arguments"`
	Path      string `json:"path,omitempty"`
	Method    string `json:"method,omitempty"`
}
type JSFunction struct {
	Name string `json:"name"`
	Line int    `json:"line"`
}
type JSInventory struct {
	Parser        string        `json:"parser"`
	SHA256        string        `json:"sha256"`
	Bytes         int           `json:"bytes"`
	Lines         int           `json:"lines"`
	Parsed        bool          `json:"parsed"`
	IndexComplete bool          `json:"index_complete"`
	References    []JSReference `json:"references"`
	Calls         []JSCall      `json:"calls"`
	Functions     []JSFunction  `json:"functions"`
	Limitations   []string      `json:"limitations"`
}

var sourceMapComment = regexp.MustCompile(`(?m)[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)`)

// InspectJavaScript reuses the audit frontend. Transform only parses in-memory
// bytes: it never loads imports, plugins, tsconfig or supplied source maps.
func InspectJavaScript(ctx context.Context, path string, source []byte) (JSInventory, error) {
	r := JSInventory{Parser: "esbuild + goja AST", SHA256: fmt.Sprintf("%x", sha256.Sum256(source)), Bytes: len(source), Lines: strings.Count(string(source), "\n") + 1, References: []JSReference{}, Calls: []JSCall{}, Functions: []JSFunction{}, Limitations: []string{"Static index, not exploit verification. Dynamic values and ambiguous aliases remain unresolved.", "Parser coverage and analyst source-read coverage are independent."}}
	if len(source) > 16<<20 {
		return r, fmt.Errorf("JavaScript exceeds 16 MiB")
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	program, code, mapping, err := javascriptProgram(path, string(source))
	if err != nil {
		return r, err
	}
	r.Parsed = true
	r.IndexComplete = true
	text := func(n jsast.Node) string {
		if n == nil {
			return ""
		}
		a, b := int(n.Idx0())-program.File.Base(), int(n.Idx1())-program.File.Base()
		if a < 0 || b < a || b > len(code) {
			return ""
		}
		return code[a:b]
	}
	line := func(n jsast.Node) int {
		p := program.File.Position(int(n.Idx0()) - program.File.Base())
		if _, _, l, _, ok := mapping.Source(p.Line, max(0, p.Column-1)); ok {
			return l
		}
		return p.Line
	}
	seen := map[string]bool{}
	ref := func(kind, value string, l int) {
		if value == "" || len(value) > 1024 {
			return
		}
		key := kind + ":" + value
		if seen[key] {
			return
		}
		seen[key] = true
		if len(r.References) >= 1024 {
			r.IndexComplete = false
			return
		}
		r.References = append(r.References, JSReference{kind, value, l})
	}
	visited := 0
	walkComplete := walkJSComplete(program, func(n jsast.Node) bool {
		visited++
		if visited >= 99999 {
			r.IndexComplete = false
		}
		if ctx.Err() != nil {
			return false
		}
		switch v := n.(type) {
		case *jsast.CallExpression:
			callee := text(v.Callee)
			if len(callee) > 160 {
				return true
			}
			if len(r.Calls) >= 2048 {
				r.IndexComplete = false
				return true
			}
			call := JSCall{Callee: callee, Line: line(v), Arguments: len(v.ArgumentList)}
			for i, arg := range v.ArgumentList {
				literal, ok := arg.(*jsast.StringLiteral)
				if !ok {
					continue
				}
				value := literal.Value.String()
				if (callee == "require" || callee == "import") && i == 0 {
					ref("module", value, call.Line)
				}
				if i == 0 && (callee == "fetch" || strings.Contains(callee, "axios") || strings.HasSuffix(callee, ".get") || strings.HasSuffix(callee, ".post") || strings.HasSuffix(callee, ".put") || strings.HasSuffix(callee, ".delete") || strings.HasSuffix(callee, ".patch")) {
					call.Path = safeJSPath(value)
					call.Method = "UNKNOWN"
					if callee == "fetch" {
						call.Method = fetchMethod(v.ArgumentList)
					}
					for _, method := range []string{"get", "post", "put", "delete", "patch", "head", "options"} {
						if strings.HasSuffix(callee, "."+method) {
							call.Method = strings.ToUpper(method)
						}
					}
				}
			}
			r.Calls = append(r.Calls, call)
		case *jsast.StringLiteral:
			value := v.Value.String()
			if strings.HasSuffix(strings.SplitN(value, "?", 2)[0], ".js") {
				ref("chunk_candidate", safeJSPath(value), line(v))
			}
		case *jsast.FunctionDeclaration:
			if v.Function.Name != nil && len(r.Functions) < 512 {
				r.Functions = append(r.Functions, JSFunction{v.Function.Name.Name.String(), line(v)})
			} else if len(r.Functions) >= 512 {
				r.IndexComplete = false
			}
		}
		return true
	})
	r.IndexComplete = r.IndexComplete && walkComplete
	for _, m := range sourceMapComment.FindAllStringSubmatchIndex(string(source), 32) {
		reference := string(source[m[2]:m[3]])
		if !strings.HasPrefix(reference, "data:") {
			ref("source_map", safeJSPath(reference), strings.Count(string(source[:m[0]]), "\n")+1)
		} else {
			r.Limitations = append(r.Limitations, "Inline source map present; provide it as a separate saved material for mapping.")
		}
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	return r, nil
}

func fetchMethod(args []jsast.Expression) string {
	if len(args) < 2 {
		return "GET"
	}
	options, ok := args[1].(*jsast.ObjectLiteral)
	if !ok {
		return "UNKNOWN"
	}
	method := "GET"
	for _, property := range options.Value {
		keyed, ok := property.(*jsast.PropertyKeyed)
		if !ok {
			return "UNKNOWN"
		}
		key := ""
		switch keyNode := keyed.Key.(type) {
		case *jsast.Identifier:
			key = keyNode.Name.String()
		case *jsast.StringLiteral:
			key = keyNode.Value.String()
		}
		if keyed.Computed {
			return "UNKNOWN"
		}
		if key == "method" {
			literal, ok := keyed.Value.(*jsast.StringLiteral)
			if !ok {
				return "UNKNOWN"
			}
			method = strings.ToUpper(literal.Value.String())
		}
	}
	return method
}

func safeJSPath(value string) string {
	if len(value) > 2048 {
		return ""
	}
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
