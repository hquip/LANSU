package contract

import (
	"slices"
	"strconv"
	"strings"
)

func parseOpenAPI(doc map[string]any, format Format) ([]Endpoint, error) {
	var result []Endpoint
	paths := obj(doc["paths"])
	for _, path := range keys(paths) {
		if !strings.HasPrefix(path, "/") {
			continue
		}
		item := resolvePathItem(doc, paths[path])
		for _, verb := range keys(item) {
			if !method(verb) {
				continue
			}
			op := obj(item[verb])
			if op == nil {
				continue
			}
			var ep = Endpoint{Method: verb, Path: path}
			ep.Parameters = append(openParams(doc, op["parameters"]), openParams(doc, item["parameters"])...)
			if format == Swagger {
				for _, content := range arr(inherited("consumes", op, doc)) {
					if t := str(content); t != "" {
						ep.ContentTypes = append(ep.ContentTypes, t)
					}
				}
			} else {
				body := resolve(doc, op["requestBody"])
				content := obj(body["content"])
				ep.ContentTypes = keys(content)
				for _, t := range ep.ContentTypes {
					ep.Parameters = append(ep.Parameters, schemaParams(doc, obj(content[t])["schema"], "body", flag(body["required"]))...)
				}
			}
			schemes := obj(doc["securityDefinitions"])
			if format == OpenAPI {
				schemes = obj(obj(doc["components"])["securitySchemes"])
			}
			for _, rule := range arr(inherited("security", op, doc)) {
				for _, name := range keys(obj(rule)) {
					scheme := resolve(doc, schemes[name])
					detail := str(scheme["scheme"])
					if detail == "" {
						detail = str(scheme["type"])
					}
					if detail != "" {
						name += ":" + detail
					}
					ep.AuthHints = append(ep.AuthHints, name)
				}
			}
			bases := openBases(doc, item, op, format)
			for _, base := range bases {
				copy := ep
				copy.Base = base
				result = append(result, copy)
				if len(result) > maxEndpoints {
					return nil, errTooManyEndpoints
				}
			}
		}
	}
	return result, nil
}

func inherited(key string, scopes ...map[string]any) any {
	for _, scope := range scopes {
		if value, ok := scope[key]; ok {
			return value
		}
	}
	return nil
}

func openBases(doc, item, op map[string]any, format Format) []string {
	var bases []string
	if format == Swagger {
		host := str(doc["host"])
		prefix := strings.TrimSuffix(str(doc["basePath"]), "/")
		for _, scheme := range arr(inherited("schemes", op, doc)) {
			if s := str(scheme); host != "" && (s == "https" || s == "http") {
				bases = append(bases, cleanDeclaredBase(s+"://"+host+prefix))
			}
		}
		if len(bases) == 0 {
			base := prefix
			if host != "" {
				base = "//" + host + prefix
			}
			bases = append(bases, cleanDeclaredBase(base))
		}
	} else {
		for _, value := range arr(inherited("servers", op, item, doc)) {
			server := obj(value)
			base := str(server["url"])
			vars := obj(server["variables"])
			for _, name := range keys(vars) {
				if value, ok := obj(vars[name])["default"].(string); ok {
					base = strings.ReplaceAll(base, "{"+name+"}", value)
				}
			}
			bases = append(bases, cleanDeclaredBase(base))
		}
	}
	if len(bases) == 0 {
		bases = append(bases, "")
	}
	return bases
}

func cleanDeclaredBase(raw string) string {
	base, path, _ := splitLocation(raw)
	return strings.TrimSuffix(base+path, "/")
}

func openParams(doc map[string]any, params any) []Parameter {
	var out []Parameter
	for _, value := range arr(params) {
		p := resolve(doc, value)
		name, location := str(p["name"]), str(p["in"])
		required := flag(p["required"]) || location == "path"
		switch location {
		case "body":
			out = append(out, schemaParams(doc, p["schema"], "body", required)...)
			continue
		case "formData":
			location = "body"
		case "path", "query", "header", "cookie":
		default:
			continue
		}
		schema := p
		if p["schema"] != nil {
			schema = resolve(doc, p["schema"])
		} else if content := obj(p["content"]); len(content) != 0 {
			schema = resolve(doc, obj(content[keys(content)[0]])["schema"])
		}
		if name != "" {
			out = append(out, Parameter{name, location, schemaType(doc, schema, 0), required})
		}
	}
	return out
}

func schemaParams(doc map[string]any, value any, location string, required bool) []Parameter {
	schema := resolve(doc, value)
	properties := map[string][]any{}
	mandatory := map[string]bool{}
	walkSchemaComposition(doc, value, func(schema map[string]any) {
		for name, property := range obj(schema["properties"]) {
			properties[name] = append(properties[name], property)
		}
		for _, field := range arr(schema["required"]) {
			mandatory[str(field)] = true
		}
	})
	var out []Parameter
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		typ, readOnly := propertyConstraints(doc, properties[name])
		if readOnly {
			continue
		}
		out = append(out, Parameter{name, location, typ, required && mandatory[name]})
	}
	if len(out) == 0 {
		out = append(out, Parameter{"$body", location, schemaType(doc, schema, 0), required})
	}
	return out
}

func walkSchemaComposition(doc map[string]any, value any, collect func(map[string]any)) {
	version, openAPI3 := strings.CutPrefix(str(doc["openapi"]), "3.")
	minorText, _, _ := strings.Cut(version, ".")
	minor, err := strconv.Atoi(minorText)
	refSiblings := openAPI3 && err == nil && minor >= 1
	seenRefs := map[string]bool{}
	var visit func(any, int)
	visit = func(value any, depth int) {
		if depth >= 32 {
			return
		}
		schema := obj(value)
		ref := str(schema["$ref"])
		if ref == "" || refSiblings {
			collect(schema)
		}
		if strings.HasPrefix(ref, "#/") && !seenRefs[ref] {
			seenRefs[ref] = true
			visit(resolveLocal(doc, ref), depth+1)
		}
		if ref == "" || refSiblings {
			for _, member := range arr(schema["allOf"]) {
				visit(member, depth+1)
			}
		}
	}
	visit(value, 0)
}

func propertyConstraints(doc map[string]any, properties []any) (typ string, readOnly bool) {
	var types []string
	fallback := "unknown"
	for _, property := range properties {
		if str(obj(property)["$ref"]) != "" {
			fallback = "reference"
		}
		walkSchemaComposition(doc, property, func(schema map[string]any) {
			readOnly = readOnly || flag(schema["readOnly"])
			t := schemaType(doc, schema, 0)
			if t == "unknown" || t == "reference" {
				return
			}
			next := []string{t}
			if !strings.HasPrefix(t, "array<") {
				next = strings.Split(t, "|")
			}
			if types == nil {
				types = next
			} else {
				types = intersectSchemaTypes(types, next)
			}
		})
	}
	if len(types) == 0 {
		if types != nil {
			return "unknown", readOnly
		}
		return fallback, readOnly
	}
	slices.Sort(types)
	return strings.Join(slices.Compact(types), "|"), readOnly
}

func intersectSchemaTypes(a, b []string) []string {
	matches := map[string]any{}
	for _, lhs := range a {
		for _, rhs := range b {
			switch {
			case lhs == rhs:
				matches[lhs] = nil
			case (lhs == "number" && rhs == "integer") || (lhs == "integer" && rhs == "number"):
				matches["integer"] = nil
			case lhs == "array" && strings.HasPrefix(rhs, "array<"):
				matches[rhs] = nil
			case rhs == "array" && strings.HasPrefix(lhs, "array<"):
				matches[lhs] = nil
			}
		}
	}
	result := make([]string, 0, len(matches))
	for name := range matches {
		result = append(result, name)
	}
	return result
}

func schemaType(doc, schema map[string]any, depth int) string {
	if depth >= 16 {
		return "unknown"
	}
	t := str(schema["type"])
	if t == "" {
		var union []string
		for _, v := range arr(schema["type"]) {
			if option := str(v); option != "" {
				union = append(union, option)
			}
		}
		t = strings.Join(union, "|")
	}
	switch {
	case t == "array" && schema["items"] != nil:
		return "array<" + schemaType(doc, resolve(doc, schema["items"]), depth+1) + ">"
	case t != "":
		return t
	case schema["properties"] != nil:
		return "object"
	case str(schema["$ref"]) != "":
		return "reference"
	default:
		return "unknown"
	}
}

func resolve(doc map[string]any, value any) map[string]any {
	m := obj(value)
	seen := map[string]bool{}
	for ref := str(m["$ref"]); strings.HasPrefix(ref, "#/"); ref = str(m["$ref"]) {
		if len(seen) >= 32 || seen[ref] {
			return m
		}
		seen[ref] = true
		m = resolveLocal(doc, ref)
	}
	return m
}

func resolvePathItem(doc map[string]any, value any) map[string]any {
	item := map[string]any{}
	seen := map[string]bool{}
	for m := obj(value); m != nil; {
		for k, v := range m {
			if _, exists := item[k]; !exists && k != "$ref" {
				item[k] = v
			}
		}
		ref := str(m["$ref"])
		if len(seen) >= 32 || seen[ref] || !strings.HasPrefix(ref, "#/") {
			break
		}
		seen[ref] = true
		m = resolveLocal(doc, ref)
	}
	return item
}

func resolveLocal(doc map[string]any, ref string) map[string]any {
	m := doc
	for part := range strings.SplitSeq(ref[2:], "/") {
		m = obj(m[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")])
	}
	return m
}
