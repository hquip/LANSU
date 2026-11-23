package contract

import (
	"errors"
	"reflect"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

func parseJS(input string) ([]Endpoint, error) {
	program, err := parser.ParseFile(nil, "routes.js", input, 0, parser.WithDisableSourceMaps)
	if err != nil {
		return nil, errors.New("invalid JavaScript")
	}
	var result []Endpoint
	visited := 0
	var visit func(reflect.Value, int) bool
	visit = func(v reflect.Value, depth int) bool {
		if !v.IsValid() {
			return true
		}
		if depth > 256 || len(result) > maxEndpoints {
			return false
		}
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return true
			}
			if v.Kind() == reflect.Pointer && v.CanInterface() {
				visited++
				if visited > 100000 {
					return false
				}
				switch node := v.Interface().(type) {
				case *ast.CallExpression:
					if ep, ok := jsCall(node); ok {
						result = append(result, ep)
					}
				case *ast.ObjectLiteral:
					if jsRoute(node, "", &result, 0) {
						return true
					}
				}
			}
			return visit(v.Elem(), depth+1)
		case reflect.Struct:
			t := v.Type()
			for i := 0; i < v.NumField(); i++ {
				field := t.Field(i)
				if field.PkgPath == "" && field.Name != "File" && field.Name != "DeclarationList" && !visit(v.Field(i), depth+1) {
					return false
				}
			}
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				if !visit(v.Index(i), depth+1) {
					return false
				}
			}
		}
		return true
	}
	if !visit(reflect.ValueOf(program), 0) {
		return nil, errors.New("JavaScript route table exceeds inventory limits")
	}
	return result, nil
}

func jsCall(call *ast.CallExpression) (Endpoint, bool) {
	args := call.ArgumentList
	if len(args) == 0 {
		return Endpoint{}, false
	}
	var verb, raw string
	var options map[string]ast.Expression
	var body ast.Expression
	switch callee := call.Callee.(type) {
	case *ast.Identifier:
		switch callee.Name.String() {
		case "fetch":
			verb, raw = "GET", jsString(args[0])
			if len(args) >= 2 {
				options = jsFields(args[1])
			}
		case "axios":
			options = jsFields(args[0])
			verb, raw = "GET", jsString(options["url"])
			if raw == "" {
				raw = jsString(args[0])
				if len(args) >= 2 {
					options = jsFields(args[1])
				}
			}
		}
	case *ast.DotExpression:
		receiver, ok := callee.Left.(*ast.Identifier)
		if !ok {
			return Endpoint{}, false
		}
		verb = callee.Identifier.Name.String()
		switch receiver.Name.String() {
		case "app", "router":
			raw = jsString(args[0])
		case "axios":
			if verb == "request" {
				options = jsFields(args[0])
				verb, raw = "GET", jsString(options["url"])
			} else {
				raw = jsString(args[0])
				index := 1
				switch verb {
				case "post", "put", "patch":
					if len(args) > 1 {
						body, index = args[1], 2
					}
				}
				if len(args) > index {
					options = jsFields(args[index])
				}
			}
		}
	}
	if declared, ok := options["method"]; ok {
		verb = jsString(declared)
	}
	if !method(verb) || raw == "" {
		return Endpoint{}, false
	}
	base, path, params := splitLocation(raw)
	if base == "" {
		base = cleanDeclaredBase(jsString(options["baseURL"]))
	}
	ep := Endpoint{Base: base, Path: path, Method: verb}
	if body == nil {
		body = options["data"]
	}
	if body == nil {
		body = options["body"]
	}
	for _, group := range []struct {
		location string
		fields   map[string]ast.Expression
	}{{"body", jsFields(body)}, {"header", jsFields(options["headers"])}, {"query", jsFields(options["params"])}} {
		for name, expr := range group.fields {
			ep.Parameters = append(ep.Parameters, Parameter{name, group.location, jsType(expr), false})
			if group.location == "header" && strings.EqualFold(name, "content-type") {
				if content, _, _ := strings.Cut(jsString(expr), ";"); strings.Contains(content, "/") {
					ep.ContentTypes = append(ep.ContentTypes, strings.TrimSpace(content))
				}
			}
			if group.location == "header" && strings.EqualFold(name, "authorization") {
				if hint, _, _ := strings.Cut(jsString(expr), " "); safeAuthScheme(hint) {
					ep.AuthHints = append(ep.AuthHints, strings.ToLower(hint))
				}
			}
		}
	}
	if body != nil && jsFields(body) == nil {
		ep.Parameters = append(ep.Parameters, Parameter{"$body", "body", jsType(body), false})
	}
	ep.Parameters = append(ep.Parameters, params...)
	return ep, path != ""
}

func jsRoute(node ast.Expression, parent string, out *[]Endpoint, depth int) bool {
	if depth > 64 || len(*out) > maxEndpoints {
		return false
	}
	fields := jsFields(node)
	path, verb := jsString(fields["path"]), jsString(fields["method"])
	children, _ := fields["children"].(*ast.ArrayLiteral)
	if _, literal := fields["path"].(*ast.StringLiteral); path == "" && !literal {
		return false
	}
	if fields["component"] == nil && fields["components"] == nil && children == nil && !method(verb) {
		return false
	}
	if path == "" && parent == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") && !strings.Contains(path, "://") {
		path = strings.TrimSuffix(parent, "/") + "/" + path
	}
	if verb == "" {
		verb = "GET"
	}
	if method(verb) {
		base, path, params := splitLocation(path)
		*out = append(*out, Endpoint{Base: base, Path: path, Method: verb, Parameters: params})
	}
	if children != nil {
		for _, child := range children.Value {
			jsRoute(child, path, out, depth+1)
		}
	}
	return true
}

func jsFields(value ast.Expression) map[string]ast.Expression {
	lit, ok := value.(*ast.ObjectLiteral)
	if !ok {
		return nil
	}
	fields := map[string]ast.Expression{}
	for _, field := range lit.Value {
		p, ok := field.(*ast.PropertyKeyed)
		if !ok || p.Computed || p.Kind != ast.PropertyKindValue {
			continue
		}
		key := jsString(p.Key)
		if id, ok := p.Key.(*ast.Identifier); ok {
			key = id.Name.String()
		}
		if key != "" {
			fields[key] = p.Value
		}
	}
	return fields
}

func jsString(value ast.Expression) string {
	switch v := value.(type) {
	case *ast.StringLiteral:
		return v.Value.String()
	case *ast.TemplateLiteral:
		if v.Tag == nil && len(v.Expressions) == 0 && len(v.Elements) == 1 {
			return v.Elements[0].Parsed.String()
		}
	}
	return ""
}

func jsType(value ast.Expression) string {
	switch value.(type) {
	case *ast.StringLiteral, *ast.TemplateLiteral:
		return "string"
	case *ast.NumberLiteral:
		return "number"
	case *ast.BooleanLiteral:
		return "boolean"
	case *ast.ArrayLiteral:
		return "array"
	case *ast.ObjectLiteral:
		return "object"
	case *ast.NullLiteral:
		return "null"
	}
	return "unknown"
}
