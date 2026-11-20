package audit

import (
	"fmt"
	jsast "github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/evanw/esbuild/pkg/api"
	"github.com/go-sourcemap/sourcemap"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// Transform parses TS/JSX without loading tsconfig, imports, plugins, target
// packages or source maps. goja then walks the resulting JavaScript AST. Only
// the in-memory source map produced here is used for original file positions.
func parseJavaScriptAST(path, source string) ([]function, error) {
	program, code, mapping, e := javascriptProgram(path, source)
	if e != nil {
		return nil, e
	}
	return collectJavaScriptFunctions(path, program, code, mapping), nil
}

func javascriptProgram(path, source string) (*jsast.Program, string, *sourcemap.Consumer, error) {
	loader := api.LoaderJS
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ts":
		loader = api.LoaderTS
	case ".tsx":
		loader = api.LoaderTSX
	case ".jsx":
		loader = api.LoaderJSX
	}
	r := api.Transform(source, api.TransformOptions{Loader: loader, Sourcefile: path, Format: api.FormatCommonJS, Target: api.ES2019, TsconfigRaw: `{"compilerOptions":{"verbatimModuleSyntax":true}}`, Supported: map[string]bool{"template-literal": false}, Sourcemap: api.SourceMapExternal, SourcesContent: api.SourcesContentExclude, LogLevel: api.LogLevelSilent, TreeShaking: api.TreeShakingFalse, IgnoreAnnotations: true, Charset: api.CharsetUTF8})
	if len(r.Errors) > 0 {
		return nil, "", nil, fmt.Errorf("JavaScript/TypeScript AST parse %s: %s", path, r.Errors[0].Text)
	}
	code := string(r.Code)
	program, e := parser.ParseFile(nil, path, code, 0, parser.WithDisableSourceMaps)
	if e != nil {
		return nil, "", nil, fmt.Errorf("JavaScript AST parse %s: %w", path, e)
	}
	mapping, e := sourcemap.Parse("", r.Map)
	if e != nil {
		return nil, "", nil, e
	}
	return program, code, mapping, nil
}

func collectJavaScriptFunctions(path string, program *jsast.Program, code string, mapping *sourcemap.Consumer) []function {
	text := func(node jsast.Node) string {
		if node == nil {
			return ""
		}
		a, b := int(node.Idx0())-program.File.Base(), int(node.Idx1())-program.File.Base()
		if a < 0 || b < a || b > len(code) {
			return ""
		}
		return code[a:b]
	}
	line := func(n jsast.Node) int {
		p := program.File.Position(int(n.Idx0()) - program.File.Base())
		if _, _, original, _, ok := mapping.Source(p.Line, max(0, p.Column-1)); ok {
			return original
		}
		return p.Line
	}
	expressionText := func(n jsast.Node) string {
		if n == nil {
			return ""
		}
		raw := text(n)
		start := int(n.Idx0()) - program.File.Base()
		type edit struct {
			a, b  int
			value string
		}
		var edits []edit
		walkJS(n, func(node jsast.Node) bool {
			if call, ok := node.(*jsast.CallExpression); ok {
				if seq, ok := call.Callee.(*jsast.SequenceExpression); ok && len(seq.Sequence) == 2 && text(seq.Sequence[0]) == "0" {
					a, b := int(seq.Idx0())-program.File.Base(), int(seq.Idx1())-program.File.Base()
					if a > start && code[a-1] == '(' {
						a--
					}
					if b < len(code) && code[b] == ')' {
						b++
					}
					if a >= start && b <= start+len(raw) {
						edits = append(edits, edit{a - start, b - start, text(seq.Sequence[1])})
					}
				}
			}
			return true
		})
		sort.Slice(edits, func(i, j int) bool { return edits[i].a > edits[j].a })
		last := len(raw)
		for _, e := range edits {
			if e.b <= last {
				raw = raw[:e.a] + e.value + raw[e.b:]
				last = e.a
			}
		}
		return raw
	}
	result := astResult{Imports: map[string]astImport{}}
	var collect func(string, *jsast.ParameterList, jsast.Node)
	collect = func(name string, params *jsast.ParameterList, body jsast.Node) {
		f := astFunction{Name: name}
		if params != nil {
			for _, p := range params.List {
				f.Params = append(f.Params, text(p.Target))
			}
		}
		walkJS(body, func(n jsast.Node) bool {
			switch v := n.(type) {
			case *jsast.FunctionDeclaration:
				fn := v.Function
				name := "anonymous"
				if fn.Name != nil {
					name = fn.Name.Name.String()
				}
				collect(name, fn.ParameterList, fn.Body)
				return false
			case *jsast.Binding:
				target := text(v.Target)
				switch fn := v.Initializer.(type) {
				case *jsast.FunctionLiteral:
					collect(target, fn.ParameterList, fn.Body)
					return false
				case *jsast.ArrowFunctionLiteral:
					collect(target, fn.ParameterList, fn.Body)
					return false
				}
				if call, ok := v.Initializer.(*jsast.CallExpression); ok && text(call.Callee) == "require" && len(call.ArgumentList) == 1 {
					if module, ok := call.ArgumentList[0].(*jsast.StringLiteral); ok {
						result.Imports[target+".*"] = astImport{Module: module.Value.String(), Name: "*"}
					}
				}
				f.Body = append(f.Body, astStatement{Target: target, Expr: expressionText(v.Initializer), Line: line(v)})
				return false
			case *jsast.ReturnStatement:
				f.Body = append(f.Body, astStatement{Expr: expressionText(v.Argument), Line: line(v), Returns: true})
				return false
			case *jsast.ExpressionBody:
				f.Body = append(f.Body, astStatement{Expr: expressionText(v.Expression), Line: line(v), Returns: true})
				return false
			case *jsast.ExpressionStatement:
				if assignment, ok := v.Expression.(*jsast.AssignExpression); ok {
					f.Body = append(f.Body, astStatement{Target: text(assignment.Left), Expr: expressionText(assignment.Right), Line: line(v)})
				} else {
					f.Body = append(f.Body, astStatement{Expr: expressionText(v.Expression), Line: line(v)})
				}
				return false
			case *jsast.FunctionLiteral:
				collect(fmt.Sprintf("anonymous@%d", line(v)), v.ParameterList, v.Body)
				return false
			case *jsast.ArrowFunctionLiteral:
				collect(fmt.Sprintf("arrow@%d", line(v)), v.ParameterList, v.Body)
				return false
			}
			return true
		})
		result.Functions = append(result.Functions, f)
	}
	collect("<module>", nil, &jsast.BlockStatement{List: program.Body})
	return qualifyFunctions(path, "javascript", result)
}

func walkJS(root jsast.Node, visit func(jsast.Node) bool) {
	_ = walkJSComplete(root, visit)
}

func walkJSComplete(root jsast.Node, visit func(jsast.Node) bool) bool {
	seen := map[uintptr]bool{}
	count := 0
	complete := true
	var walk func(reflect.Value, int)
	walk = func(v reflect.Value, depth int) {
		if !v.IsValid() {
			return
		}
		if depth > 256 {
			complete = false
			return
		}
		if v.Kind() == reflect.Interface {
			if !v.IsNil() {
				walk(v.Elem(), depth+1)
			}
			return
		}
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return
			}
			p := v.Pointer()
			if seen[p] {
				return
			}
			seen[p] = true
			if v.CanInterface() {
				if node, ok := v.Interface().(jsast.Node); ok {
					count++
					if count > 100000 {
						complete = false
						return
					}
					if !visit(node) {
						return
					}
				}
			}
			walk(v.Elem(), depth+1)
			return
		}
		switch v.Kind() {
		case reflect.Struct:
			t := v.Type()
			for i := 0; i < v.NumField(); i++ {
				name := t.Field(i).Name
				if t.Field(i).PkgPath != "" || name == "DeclarationList" || name == "File" {
					continue
				}
				walk(v.Field(i), depth+1)
			}
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), depth+1)
			}
		}
	}
	walk(reflect.ValueOf(root), 0)
	return complete
}
