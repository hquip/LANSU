package contract

import (
	"encoding/json"
	"strings"
)

func graphSchema(doc map[string]any) map[string]any {
	if wrapped := obj(obj(doc["data"])["__schema"]); wrapped != nil {
		return wrapped
	}
	return obj(doc["__schema"])
}

func parseGraphQL(doc map[string]any, location string) []Endpoint {
	schema := graphSchema(doc)
	if location == "" {
		location = "/graphql"
	}
	base, path, params := splitLocation(location)
	ep := Endpoint{
		Method: "POST", Base: base, Path: path, ContentTypes: []string{"application/json"},
		Parameters: append(params, Parameter{"query", "body", "string", true},
			Parameter{"variables", "body", "object", false}, Parameter{"operationName", "body", "string", false}),
	}
	types := map[string]map[string]any{}
	for _, t := range arr(schema["types"]) {
		types[str(obj(t)["name"])] = obj(t)
	}
	for _, kind := range []string{"query", "mutation", "subscription"} {
		root := str(obj(schema[kind+"Type"])["name"])
		if root == "" {
			continue
		}
		for _, value := range arr(types[root]["fields"]) {
			f := obj(value)
			if name := str(f["name"]); name != "" && !strings.HasPrefix(name, "__") {
				op := Operation{Name: name, Kind: kind}
				for _, value := range arr(f["args"]) {
					arg := obj(value)
					t := obj(arg["type"])
					if name := str(arg["name"]); name != "" {
						required := str(t["kind"]) == "NON_NULL" && arg["defaultValue"] == nil
						op.Parameters = append(op.Parameters, Parameter{name, "body", graphType(t, 0), required})
					}
				}
				ep.Operations = append(ep.Operations, op)
			}
		}
	}
	return []Endpoint{ep}
}

func graphType(t map[string]any, depth int) string {
	if depth >= 32 {
		return "unknown"
	}
	switch str(t["kind"]) {
	case "NON_NULL":
		return graphType(obj(t["ofType"]), depth+1) + "!"
	case "LIST":
		return "[" + graphType(obj(t["ofType"]), depth+1) + "]"
	default:
		if name := str(t["name"]); name != "" {
			return name
		}
		return "unknown"
	}
}

func parsePostman(doc map[string]any) []Endpoint {
	var result []Endpoint
	var scan func([]any, string, int)
	scan = func(items []any, auth string, depth int) {
		if depth >= 64 {
			return
		}
		for _, entry := range items {
			item := obj(entry)
			itemAuth := postmanAuth(item, auth)
			if children := arr(item["item"]); children != nil {
				scan(children, itemAuth, depth+1)
			}
			request := obj(item["request"])
			if raw, ok := item["request"].(string); ok && raw != "" {
				request = map[string]any{"url": raw, "method": "GET"}
			}
			if request == nil {
				continue
			}
			address := obj(request["url"])
			raw := str(request["url"])
			if raw == "" {
				raw = str(address["raw"])
			}
			if raw == "" {
				raw = postmanURL(address)
			}
			if raw == "" {
				continue
			}
			base, path, query := splitLocation(raw)
			ep := Endpoint{Base: base, Path: path, Method: str(request["method"])}
			if hint := postmanAuth(request, itemAuth); hint != "" {
				ep.AuthHints = []string{hint}
			}
			for _, value := range arr(request["header"]) {
				h := obj(value)
				if name := str(h["key"]); name != "" && !flag(h["disabled"]) {
					ep.Parameters = append(ep.Parameters, Parameter{name, "header", "string", false})
					if strings.EqualFold(name, "content-type") {
						if contentType, _, _ := strings.Cut(str(h["value"]), ";"); strings.Contains(contentType, "/") {
							ep.ContentTypes = append(ep.ContentTypes, strings.TrimSpace(contentType))
						}
					} else if strings.EqualFold(name, "authorization") {
						if auth, _, _ := strings.Cut(str(h["value"]), " "); safeAuthScheme(auth) {
							ep.AuthHints = append(ep.AuthHints, strings.ToLower(auth))
						}
					}
				}
			}
			disabled := map[string]bool{}
			for _, value := range arr(address["query"]) {
				p := obj(value)
				if name := str(p["key"]); name != "" {
					if flag(p["disabled"]) {
						disabled[name] = true
						continue
					}
					ep.Parameters = append(ep.Parameters, Parameter{name, "query", "string", false})
				}
			}
			for _, p := range query {
				if !disabled[p.Name] {
					ep.Parameters = append(ep.Parameters, p)
				}
			}
			for _, value := range arr(address["variable"]) {
				p := obj(value)
				if name := str(p["key"]); name != "" && !flag(p["disabled"]) {
					ep.Parameters = append(ep.Parameters, Parameter{name, "path", "string", true})
				}
			}
			body := obj(request["body"])
			if !flag(body["disabled"]) {
				switch mode := str(body["mode"]); mode {
				case "raw", "graphql":
					if mode == "graphql" || str(obj(obj(body["options"])["raw"])["language"]) == "json" {
						ep.ContentTypes = append(ep.ContentTypes, "application/json")
					}
					var data any
					if mode == "graphql" {
						data = obj(body["graphql"])
					} else if json.Unmarshal([]byte(str(body["raw"])), &data) != nil && str(body["raw"]) != "" {
						data = str(body["raw"])
					}
					ep.Parameters = append(ep.Parameters, inferredBody(data)...)
				case "formdata", "urlencoded":
					content := "application/x-www-form-urlencoded"
					if mode == "formdata" {
						content = "multipart/form-data"
					}
					ep.ContentTypes = append(ep.ContentTypes, content)
					for _, value := range arr(body[mode]) {
						p := obj(value)
						if name := str(p["key"]); name != "" && !flag(p["disabled"]) {
							t := "string"
							if str(p["type"]) == "file" {
								t = "file"
							}
							ep.Parameters = append(ep.Parameters, Parameter{name, "body", t, false})
						}
					}
				case "file":
					ep.Parameters = append(ep.Parameters, Parameter{"$body", "body", "file", false})
				}
			}
			result = append(result, ep)
		}
	}
	scan(arr(doc["item"]), postmanAuth(doc, ""), 0)
	return result
}

func postmanURL(address map[string]any) string {
	list := func(value any, sep string) string {
		if s, ok := value.(string); ok {
			return s
		}
		var fields []string
		for _, v := range arr(value) {
			fields = append(fields, str(v))
		}
		return strings.Join(fields, sep)
	}
	host := list(address["host"], ".")
	if port := str(address["port"]); host != "" && port != "" {
		host += ":" + port
	}
	if scheme := str(address["protocol"]); host != "" && scheme != "" {
		host = scheme + "://" + host
	}
	path := strings.TrimPrefix(list(address["path"], "/"), "/")
	if host == "" && path == "" {
		return ""
	}
	return host + "/" + path
}

func safeAuthScheme(s string) bool {
	switch strings.ToLower(s) {
	case "apikey", "awsv4", "basic", "bearer", "digest", "edgegrid", "hawk", "ntlm", "oauth", "oauth1", "oauth2", "jwt", "asap":
		return true
	}
	return false
}

func postmanAuth(scope map[string]any, fallback string) string {
	if t := str(obj(scope["auth"])["type"]); t == "noauth" {
		return ""
	} else if safeAuthScheme(t) {
		return t
	}
	return fallback
}

func inferredBody(value any) []Parameter {
	if value == nil {
		return nil
	}
	if fields := obj(value); fields != nil {
		var out []Parameter
		for _, name := range keys(fields) {
			out = append(out, Parameter{name, "body", exampleType(fields[name]), false})
		}
		return out
	}
	return []Parameter{{"$body", "body", exampleType(value), false}}
}

func exampleType(value any) string {
	switch value.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64, int, int64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case nil:
		return "null"
	default:
		return "unknown"
	}
}
