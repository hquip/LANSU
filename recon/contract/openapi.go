package contract

import "strings"

func parseOpenAPI(doc map[string]any, format Format) ([]Endpoint, error) {
	var result []Endpoint
	paths := obj(doc["paths"])
	for _, path := range keys(paths) {
		if !strings.HasPrefix(path, "/") {
			continue
		}
		item := resolve(doc, paths[path])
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
	if strings.HasPrefix(raw, "//") {
		return strings.TrimPrefix(cleanDeclaredBase("https:"+raw), "https:")
	}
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
	var out []Parameter
	for _, name := range keys(obj(schema["properties"])) {
		prop := resolve(doc, obj(schema["properties"])[name])
		if flag(prop["readOnly"]) {
			continue
		}
		mandatory := false
		for _, field := range arr(schema["required"]) {
			mandatory = mandatory || str(field) == name
		}
		out = append(out, Parameter{name, location, schemaType(doc, prop, 0), required && mandatory})
	}
	if len(out) == 0 {
		out = append(out, Parameter{"$body", location, schemaType(doc, schema, 0), required})
	}
	return out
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
		m = doc
		for part := range strings.SplitSeq(ref[2:], "/") {
			m = obj(m[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")])
		}
	}
	return m
}
