package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"xbai/permission"
)

const (
	SurfaceIndexToolName   = "IndexAttackSurface"
	maxSurfaceIndexFileLen = 8 << 20 // 8 MiB deterministic local parse cap
	maxSurfaceEntries      = 120
)

var (
	reJSEndpoint = regexp.MustCompile(`(?:"|'|` + "`" + `)(/(?:api|v[0-9]+|admin|auth|oauth|graphql|internal|upload|export|download|webhook|user|account|order|pay|debug|actuator)[a-zA-Z0-9_./{}:?=&-]{1,120})(?:"|'|` + "`" + `)`)
	reJSFetch    = regexp.MustCompile(`(?:fetch|axios\.(?:get|post|put|patch|delete|request))\s*\(\s*(?:"|'|` + "`" + `)([^"'` + "`" + `\n]{2,140})(?:"|'|` + "`" + `)`)
	reJSSink     = regexp.MustCompile(`\b(eval|new\s+Function|innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|child_process|execSync|spawnSync|postMessage|__proto__|constructor\.prototype|localStorage\.getItem|sessionStorage\.getItem)\b`)
	reAuthHeader = regexp.MustCompile(`(?i)\b(authorization|x-api-key|x-auth-token|x-csrf-token|x-forwarded-for|x-original-url|x-rewrite-url|cookie)\b`)
	reGQLOp      = regexp.MustCompile(`(?m)^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(\([^)]*\))?\s*:\s*([^\n{#]+)`)
)

// NewSurfaceIndexTool creates a fast, pure-Go deterministic preflight indexer
// that condenses large OpenAPI/Swagger JSON, HAR archives, GraphQL schemas, or
// JS/TS bundles into a compact attack-surface summary (~500–1500 tokens) in one
// read-only concurrent tool call instead of burning 5–10 rounds of Read/Grep.
func NewSurfaceIndexTool() Tool {
	return Define(Definition{
		Name: SurfaceIndexToolName,
		Description: "Deterministically parse large OpenAPI/Swagger JSON, HAR traffic exports, GraphQL schemas, or JS/TS source bundles on disk and return a compact attack-surface index (endpoints, parameters, auth headers, dangerous sinks) instead of reading raw megabytes into context.",
		Schema: map[string]any{
			"type":     "object",
			"required": []string{"path"},
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "path to the file inside the workspace (OpenAPI/Swagger .json, .har, .graphql/.gql, or .js/.ts/.mjs/.jsx/.tsx)",
				},
				"kind": map[string]any{
					"type":        "string",
					"description": "optional parser override: auto | openapi | har | graphql | js",
				},
				"max_entries": map[string]any{
					"type":        "integer",
					"description": "maximum indexed routes/entries to return (default 80, max 120)",
				},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
			return permission.Permit()
		},
		Execute: func(_ context.Context, raw json.RawMessage, execCtx *ExecutionContext) (Result, error) {
			var in struct {
				Path       string `json:"path"`
				Kind       string `json:"kind"`
				MaxEntries int    `json:"max_entries"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return Errorf("invalid arguments: " + err.Error()), nil
			}
			target := strings.TrimSpace(in.Path)
			if target == "" {
				return Errorf("path is required"), nil
			}
			if !filepath.IsAbs(target) && execCtx != nil && strings.TrimSpace(execCtx.WorkingDir) != "" {
				target = filepath.Join(execCtx.WorkingDir, target)
			}
			target = filepath.Clean(target)
			if execCtx != nil && len(execCtx.ReadRoots) > 0 {
				allowed := false
				for _, root := range execCtx.ReadRoots {
					if root == "" {
						continue
					}
					if rel, err := filepath.Rel(filepath.Clean(root), target); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
						allowed = true
						break
					}
				}
				if !allowed {
					return Errorf(fmt.Sprintf("path %q is outside permitted read roots", in.Path)), nil
				}
			}
			info, err := os.Stat(target)
			if err != nil {
				return Errorf(fmt.Sprintf("stat %s: %v", in.Path, err)), nil
			}
			if info.IsDir() {
				return Errorf(fmt.Sprintf("%s is a directory; pass a concrete file path", in.Path)), nil
			}
			if info.Size() > maxSurfaceIndexFileLen {
				return Errorf(fmt.Sprintf("file %s (%d bytes) exceeds %d byte parser cap", in.Path, info.Size(), maxSurfaceIndexFileLen)), nil
			}
			data, err := os.ReadFile(target)
			if err != nil {
				return Errorf(fmt.Sprintf("read %s: %v", in.Path, err)), nil
			}
			limit := in.MaxEntries
			if limit <= 0 {
				limit = 80
			}
			if limit > maxSurfaceEntries {
				limit = maxSurfaceEntries
			}
			kind := strings.ToLower(strings.TrimSpace(in.Kind))
			if kind == "" || kind == "auto" {
				kind = detectSurfaceKind(target, data)
			}
			var summary string
			switch kind {
			case "openapi":
				summary, err = indexOpenAPI(data, limit)
			case "har":
				summary, err = indexHAR(data, limit)
			case "graphql":
				summary, err = indexGraphQL(string(data), limit)
			default:
				summary = indexJSBundle(string(data), limit)
			}
			if err != nil {
				return Errorf(fmt.Sprintf("parse %s as %s: %v", in.Path, kind, err)), nil
			}
			return Text(fmt.Sprintf("[IndexAttackSurface kind=%s file=%s raw_bytes=%d]\n%s", kind, filepath.Base(target), len(data), summary)), nil
		},
	})
}

func detectSurfaceKind(path string, data []byte) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".har":
		return "har"
	case ".graphql", ".gql":
		return "graphql"
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx":
		return "js"
	}
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		var probe map[string]json.RawMessage
		if json.Unmarshal(data, &probe) == nil {
			if _, ok := probe["openapi"]; ok {
				return "openapi"
			}
			if _, ok := probe["swagger"]; ok {
				return "openapi"
			}
			if _, ok := probe["paths"]; ok {
				return "openapi"
			}
			if _, ok := probe["log"]; ok {
				return "har"
			}
		}
	}
	if strings.Contains(trimmed, "type Query") || strings.Contains(trimmed, "type Mutation") {
		return "graphql"
	}
	return "js"
}

func indexOpenAPI(data []byte, limit int) (string, error) {
	var doc struct {
		OpenAPI    string `json:"openapi"`
		Swagger    string `json:"swagger"`
		BasePath   string `json:"basePath"`
		Servers    []struct{ URL string `json:"url"` } `json:"servers"`
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			SecuritySchemes map[string]any `json:"securitySchemes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	var routes []string
	var paths []string
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		methods := doc.Paths[p]
		for method, rawOp := range methods {
			m := strings.ToUpper(strings.TrimSpace(method))
			switch m {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			default:
				continue
			}
			var op struct {
				Summary     string `json:"summary"`
				Security    []any  `json:"security"`
				Parameters  []struct {
					Name string `json:"name"`
					In   string `json:"in"`
				} `json:"parameters"`
				RequestBody map[string]any `json:"requestBody"`
			}
			_ = json.Unmarshal(rawOp, &op)
			var params []string
			for _, pr := range op.Parameters {
				if pr.Name != "" {
					params = append(params, pr.In+":"+pr.Name)
				}
			}
			if op.RequestBody != nil {
				params = append(params, "body")
			}
			authTag := ""
			if len(op.Security) > 0 {
				authTag = " [auth]"
			}
			line := fmt.Sprintf("%-6s %s%s", m, p, authTag)
			if len(params) > 0 {
				line += " params=(" + strings.Join(params, ", ") + ")"
			}
			if s := strings.TrimSpace(op.Summary); s != "" {
				if len(s) > 60 {
					s = s[:60] + "..."
				}
				line += " — " + s
			}
			routes = append(routes, line)
			if len(routes) >= limit {
				break
			}
		}
		if len(routes) >= limit {
			break
		}
	}
	var b strings.Builder
	if len(doc.Servers) > 0 {
		fmt.Fprintf(&b, "servers: %s\n", doc.Servers[0].URL)
	} else if doc.BasePath != "" {
		fmt.Fprintf(&b, "basePath: %s\n", doc.BasePath)
	}
	if len(doc.Components.SecuritySchemes) > 0 {
		var names []string
		for k := range doc.Components.SecuritySchemes {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprintf(&b, "securitySchemes: %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(&b, "endpoints (%d shown / %d paths total):\n%s", len(routes), len(doc.Paths), strings.Join(routes, "\n"))
	return b.String(), nil
}

func indexHAR(data []byte, limit int) (string, error) {
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method      string `json:"method"`
					URL         string `json:"url"`
					Headers     []struct{ Name string `json:"name"` } `json:"headers"`
					QueryString []struct{ Name string `json:"name"` } `json:"queryString"`
					PostData    struct {
						MimeType string `json:"mimeType"`
						Params   []struct{ Name string `json:"name"` } `json:"params"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status int `json:"status"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &har); err != nil {
		return "", err
	}
	seen := map[string]bool{}
	var rows []string
	for _, e := range har.Log.Entries {
		u := e.Request.URL
		if q := strings.IndexByte(u, '?'); q >= 0 {
			u = u[:q]
		}
		key := e.Request.Method + " " + u
		if seen[key] {
			continue
		}
		seen[key] = true
		var auth []string
		for _, h := range e.Request.Headers {
			if reAuthHeader.MatchString(h.Name) {
				auth = append(auth, h.Name)
			}
		}
		var params []string
		for _, q := range e.Request.QueryString {
			if q.Name != "" {
				params = append(params, "q:"+q.Name)
			}
		}
		for _, p := range e.Request.PostData.Params {
			if p.Name != "" {
				params = append(params, "body:"+p.Name)
			}
		}
		line := fmt.Sprintf("%-6s %s -> %d", e.Request.Method, u, e.Response.Status)
		if len(auth) > 0 {
			line += " auth=[" + strings.Join(auth, ",") + "]"
		}
		if len(params) > 0 {
			line += " params=(" + strings.Join(params, ",") + ")"
		}
		rows = append(rows, line)
		if len(rows) >= limit {
			break
		}
	}
	return fmt.Sprintf("unique endpoints (%d shown / %d HAR entries):\n%s", len(rows), len(har.Log.Entries), strings.Join(rows, "\n")), nil
}

func indexGraphQL(src string, limit int) (string, error) {
	var ops []string
	section := ""
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "type Query"):
			section = "Query"
			continue
		case strings.HasPrefix(trimmed, "type Mutation"):
			section = "Mutation"
			continue
		case strings.HasPrefix(trimmed, "type Subscription"):
			section = "Subscription"
			continue
		case trimmed == "}":
			section = ""
			continue
		}
		if section == "" || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := reGQLOp.FindStringSubmatch(trimmed); len(m) >= 4 {
			ops = append(ops, fmt.Sprintf("%s.%s%s -> %s", section, m[1], m[2], strings.TrimSpace(m[3])))
			if len(ops) >= limit {
				break
			}
		}
	}
	return fmt.Sprintf("graphql operations (%d):\n%s", len(ops), strings.Join(ops, "\n")), nil
}

func indexJSBundle(src string, limit int) string {
	epSet := map[string]bool{}
	var endpoints []string
	addEP := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" || epSet[ep] || len(endpoints) >= limit {
			return
		}
		epSet[ep] = true
		endpoints = append(endpoints, ep)
	}
	for _, m := range reJSEndpoint.FindAllStringSubmatch(src, limit*3) {
		if len(m) > 1 {
			addEP(m[1])
		}
	}
	for _, m := range reJSFetch.FindAllStringSubmatch(src, limit*2) {
		if len(m) > 1 {
			addEP(m[1])
		}
	}
	sort.Strings(endpoints)

	var sinks []string
	headerSet := map[string]bool{}
	for lineNo, line := range strings.Split(src, "\n") {
		for _, hm := range reAuthHeader.FindAllString(line, 4) {
			headerSet[strings.ToLower(hm)] = true
		}
		if len(sinks) < limit/2+10 && reJSSink.MatchString(line) {
			snippet := strings.TrimSpace(line)
			if len(snippet) > 120 {
				snippet = snippet[:120] + "..."
			}
			sinks = append(sinks, fmt.Sprintf("L%d: %s", lineNo+1, snippet))
		}
	}
	var headers []string
	for h := range headerSet {
		headers = append(headers, h)
	}
	sort.Strings(headers)

	var b strings.Builder
	fmt.Fprintf(&b, "endpoints (%d):\n", len(endpoints))
	if len(endpoints) > 0 {
		b.WriteString("  " + strings.Join(endpoints, "\n  ") + "\n")
	}
	if len(headers) > 0 {
		fmt.Fprintf(&b, "auth/security headers referenced: %s\n", strings.Join(headers, ", "))
	}
	fmt.Fprintf(&b, "dangerous sinks (%d):\n", len(sinks))
	if len(sinks) > 0 {
		b.WriteString("  " + strings.Join(sinks, "\n  "))
	}
	return strings.TrimSpace(b.String())
}
