// Package discovery provides deterministic (non-LLM) active content and
// parameter discovery primitives: low-noise wordlists for directory/file/backup
// probing, a common parameter dictionary, and pure extractors that mine
// parameter names and endpoint paths from already-fetched HTML/JS/JSON
// responses. Nothing here performs network I/O or executes source — callers
// drive requests through the agent's scope-gated, rate-limited probe client.
package discovery

import (
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MaxCandidates caps generated probe candidates so a single discovery run stays
// low-noise regardless of how many seed paths it is given.
const MaxCandidates = 400

// CommonDirs is a curated, low-noise directory wordlist: high-signal paths that
// commonly expose admin surfaces, API roots, source control, or config, while
// avoiding large noisy fuzzing lists.
var CommonDirs = []string{
	"admin", "administrator", "api", "api/v1", "api/v2", "graphql", "graphiql",
	"login", "logout", "register", "signup", "signin", "auth", "oauth",
	"dashboard", "console", "manage", "management", "panel",
	"user", "users", "account", "accounts", "profile", "settings",
	"config", "configuration", "conf", "backup", "backups", "bak",
	"upload", "uploads", "files", "file", "download", "downloads",
	"static", "assets", "public", "images", "img", "js", "css",
	"docs", "doc", "documentation", "swagger", "swagger-ui", "openapi", "redoc",
	"actuator", "health", "status", "metrics", "debug", "trace",
	"test", "tests", "dev", "staging", "internal", "private", "tmp", "temp",
	".git", ".svn", ".hg", ".idea", ".vscode", ".well-known",
}

// CommonFiles is a curated, low-noise file wordlist of commonly leaked config,
// metadata, and documentation endpoints.
var CommonFiles = []string{
	"robots.txt", "sitemap.xml", "security.txt", ".well-known/security.txt",
	"crossdomain.xml", "clientaccesspolicy.xml", "humans.txt",
	".env", ".env.local", ".env.production", ".git/config", ".git/HEAD",
	".gitignore", ".dockerignore", ".DS_Store", ".htaccess", ".htpasswd",
	"web.config", "config.json", "config.yaml", "config.yml", "settings.json",
	"package.json", "package-lock.json", "composer.json", "composer.lock",
	"yarn.lock", "Gemfile", "requirements.txt",
	"swagger.json", "swagger.yaml", "openapi.json", "openapi.yaml", "api-docs",
	"phpinfo.php", "info.php", "server-status", "actuator/env", "actuator/health",
	"README.md", "CHANGELOG.md", "LICENSE",
	"backup.sql", "backup.zip", "dump.sql", "db.sql",
}

// BackupSuffixes are appended to seed paths to probe for editor/backup/archive
// leftovers of real files.
var BackupSuffixes = []string{
	".bak", ".old", "~", ".save", ".orig", ".swp", ".swo",
	".backup", ".copy", ".tmp", ".1", ".zip", ".tar.gz", ".tgz", ".rar",
}

// CommonParams is a curated dictionary of frequently-accepted parameter names
// used for parameter-name discovery when a target reflects or branches on them.
var CommonParams = []string{
	"id", "uid", "user_id", "userid", "account_id", "order_id", "pid", "oid",
	"page", "limit", "offset", "size", "count", "per_page", "start", "end",
	"q", "query", "search", "keyword", "term", "s",
	"sort", "order", "orderby", "dir", "direction",
	"filter", "type", "category", "cat", "tag", "status", "state", "mode",
	"name", "username", "email", "phone",
	"token", "access_token", "key", "api_key", "apikey", "secret", "sign", "signature",
	"format", "output", "callback", "jsonp", "fields", "include", "expand",
	"redirect", "redirect_uri", "url", "next", "return", "return_url", "continue", "dest",
	"lang", "locale", "lang_id", "l",
	"debug", "test", "admin", "is_admin", "role",
	"action", "op", "method", "cmd", "func", "do",
	"file", "filename", "path", "dir", "folder", "template", "view", "tpl", "page_id",
	"from", "to", "date", "year", "month", "day",
}

// Candidate is a generated probe target relative path and what kind of
// discovery produced it.
type Candidate struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // "dir" | "file" | "backup"
}

// Param is a discovered parameter with an inferred request location and type.
type Param struct {
	Name     string `json:"name"`
	Location string `json:"location"` // query | body | path | header | cookie
	Type     string `json:"type"`     // string | integer | number | boolean
	Source   string `json:"source"`   // dictionary | form | querystring | json | js
}

// Endpoint is a path/URL mined from a response, with a guessed method and any
// parameters observed alongside it.
type Endpoint struct {
	Method string  `json:"method"`
	URL    string  `json:"url"`
	Params []Param `json:"params,omitempty"`
	Source string  `json:"source"` // html | form | js
}

// CandidatePaths builds a deduped, bounded list of relative probe candidates
// from the built-in directory/file wordlists, plus backup-suffix variants of
// any caller-supplied seed paths (e.g. paths already known on the target).
// Enabled kinds are interleaved round-robin so a small request budget still
// covers directories, files and backups instead of being consumed by one list.
func CandidatePaths(seedPaths []string, includeDirs, includeFiles, includeBackups bool, max int) []Candidate {
	if max <= 0 || max > MaxCandidates {
		max = MaxCandidates
	}
	norm := func(p string) string { return strings.TrimLeft(strings.TrimSpace(p), "/") }
	var lists [][]Candidate
	if includeDirs {
		l := make([]Candidate, 0, len(CommonDirs))
		for _, d := range CommonDirs {
			l = append(l, Candidate{Path: norm(d + "/"), Kind: "dir"})
		}
		lists = append(lists, l)
	}
	if includeFiles {
		l := make([]Candidate, 0, len(CommonFiles))
		for _, f := range CommonFiles {
			l = append(l, Candidate{Path: norm(f), Kind: "file"})
		}
		lists = append(lists, l)
	}
	if includeBackups {
		var l []Candidate
		for _, sp := range seedPaths {
			base := norm(strings.TrimRight(strings.TrimSpace(sp), "/"))
			if base == "" {
				continue
			}
			for _, suf := range BackupSuffixes {
				l = append(l, Candidate{Path: base + suf, Kind: "backup"})
			}
		}
		lists = append(lists, l)
	}
	seen := map[string]bool{}
	var out []Candidate
	for i := 0; len(out) < max; i++ {
		progressed := false
		for _, l := range lists {
			if i >= len(l) {
				continue
			}
			progressed = true
			c := l[i]
			if c.Path == "" || seen[c.Kind+"\x00"+c.Path] {
				continue
			}
			seen[c.Kind+"\x00"+c.Path] = true
			out = append(out, c)
			if len(out) >= max {
				break
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

// DictionaryParams returns the built-in common parameter dictionary as query
// Params (type string, source dictionary).
func DictionaryParams() []Param {
	out := make([]Param, 0, len(CommonParams))
	for _, n := range CommonParams {
		out = append(out, Param{Name: n, Location: "query", Type: "string", Source: "dictionary"})
	}
	return out
}

var (
	reInputName = regexp.MustCompile(`(?is)<(?:input|select|textarea|button)\b[^>]*\bname\s*=\s*["']?([a-zA-Z_][a-zA-Z0-9_\-\.\[\]]*)`)
	reFormTag   = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	reFormBlock = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reFormAct   = regexp.MustCompile(`(?is)(?:^|\s)action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	reFormMeth  = regexp.MustCompile(`(?is)(?:^|\s)method\s*=\s*["']?([a-zA-Z]+)`)
	reQueryPair = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_\-\.\[\]]{0,63})=([^&"'<>\s]*)`)
	reJSONPair  = regexp.MustCompile(`"([a-zA-Z_][a-zA-Z0-9_]{0,63})"\s*:\s*("?)([^,}\]\n]*)`)
	reURLAttr   = regexp.MustCompile(`(?is)\b(?:href|src|data-url|data-href)\s*=\s*["']([^"'#>\s]+)["']`)
	reJSFetch   = regexp.MustCompile(`(?is)(?:fetch|\.open|axios(?:\.[a-z]+)?|\.(?:get|post|put|delete|patch|ajax)|url)\s*\(?\s*["'\x60]([^"'\x60\s]+)["'\x60]`)
	reJSPathLit = regexp.MustCompile(`["'\x60](/(?:[a-zA-Z0-9_\-./]|\{[a-zA-Z0-9_]+\}|:[a-zA-Z0-9_]+)*)["'\x60]`)
	reParamName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_\-\.\[\]]{0,63}$`)
	reIntNum    = regexp.MustCompile(`^-?[0-9]+$`)
	reFloatNum  = regexp.MustCompile(`^-?[0-9]+\.[0-9]+$`)
)

// InferType guesses a parameter type from a sample value.
func InferType(sample string) string {
	s := strings.TrimSpace(sample)
	if s == "" {
		return "string"
	}
	switch strings.ToLower(s) {
	case "true", "false":
		return "boolean"
	}
	if reIntNum.MatchString(s) {
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return "integer"
		}
	}
	if reFloatNum.MatchString(s) {
		return "number"
	}
	return "string"
}

// ExtractParams mines parameter names from an already-fetched response body.
// HTML form controls become body params; query-string pairs in links/scripts
// become query params with an inferred type; JSON object keys become body
// params. Results are deduped by name+location and bounded.
func ExtractParams(body, contentType string) []Param {
	const maxParams = 200
	seen := map[string]bool{}
	var out []Param
	add := func(name, loc, typ, src string) {
		name = strings.TrimSpace(name)
		if !reParamName.MatchString(name) {
			return
		}
		k := loc + "\x00" + name
		if seen[k] || len(out) >= maxParams {
			return
		}
		seen[k] = true
		if typ == "" {
			typ = "string"
		}
		out = append(out, Param{Name: name, Location: loc, Type: typ, Source: src})
	}

	lc := strings.ToLower(contentType)
	isJSON := strings.Contains(lc, "json")
	isHTML := strings.Contains(lc, "html") || (!isJSON && reFormTag.MatchString(body))

	if isHTML {
		for _, m := range reInputName.FindAllStringSubmatch(body, -1) {
			add(m[1], "body", "string", "form")
		}
	}
	if isJSON {
		for _, m := range reJSONPair.FindAllStringSubmatch(body, 2*maxParams) {
			typ := "string"
			if m[2] != "\"" {
				typ = InferType(strings.TrimSpace(m[3]))
			}
			add(m[1], "body", typ, "json")
		}
	}
	// Query-string params appear in both HTML links and JS regardless of type.
	for _, m := range reQueryPair.FindAllStringSubmatch(body, 4*maxParams) {
		add(m[1], "query", InferType(m[2]), "querystring")
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func stripQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

// QueryParams returns the typed query parameters carried by rawURL itself.
func QueryParams(rawURL string) []Param {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.RawQuery == "" {
		return nil
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		if reParamName.MatchString(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]Param, 0, len(keys))
	for _, k := range keys {
		typ := "string"
		if vs := q[k]; len(vs) > 0 {
			typ = InferType(vs[0])
		}
		out = append(out, Param{Name: k, Location: "query", Type: typ, Source: "querystring"})
	}
	return out
}

// ExtractEndpoints mines endpoint URLs/paths from an already-fetched response.
// HTML url-bearing attributes and JS fetch/route literals are resolved against
// base; only http(s) targets on the same host as base are kept (callers still
// apply the scope gate). Results are deduped by method+URL and bounded.
func ExtractEndpoints(body, contentType, base string) []Endpoint {
	const maxEndpoints = 300
	baseURL, err := url.Parse(strings.TrimSpace(base))
	if err != nil || baseURL.Host == "" {
		return nil
	}
	baseHost := strings.ToLower(baseURL.Hostname())
	seen := map[string]int{}
	var out []Endpoint
	add := func(raw, method, src string, extra []Param) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "tel:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		resolved := baseURL.ResolveReference(ref)
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			return
		}
		if strings.ToLower(resolved.Hostname()) != baseHost {
			return
		}
		resolved.Fragment = ""
		full := resolved.String()
		params := append(QueryParams(full), extra...)
		key := method + "\x00" + full
		if idx, ok := seen[key]; ok {
			have := map[string]bool{}
			for _, p := range out[idx].Params {
				have[p.Location+"\x00"+p.Name] = true
			}
			for _, p := range params {
				if !have[p.Location+"\x00"+p.Name] {
					have[p.Location+"\x00"+p.Name] = true
					out[idx].Params = append(out[idx].Params, p)
				}
			}
			return
		}
		if len(out) >= maxEndpoints {
			return
		}
		seen[key] = len(out)
		out = append(out, Endpoint{Method: method, URL: full, Params: params, Source: src})
	}

	lc := strings.ToLower(contentType)
	isJS := strings.Contains(lc, "javascript") || strings.Contains(lc, "ecmascript")
	isHTML := strings.Contains(lc, "html")
	if !isJS && !isHTML {
		// Fall back to treating it as mixed text: run both extractors.
		isHTML, isJS = true, true
	}

	if isHTML {
		// Forms first so their inputs attach to the action endpoint they submit to.
		for _, fm := range reFormBlock.FindAllStringSubmatch(body, -1) {
			action := base
			if m := reFormAct.FindStringSubmatch(fm[1]); m != nil {
				if a := strings.TrimSpace(m[1] + m[2] + m[3]); a != "" {
					action = a
				}
			}
			// Browsers only submit GET/POST; dialog sends nothing, anything else falls back to GET.
			method := "GET"
			if m := reFormMeth.FindStringSubmatch(fm[1]); m != nil {
				switch strings.ToUpper(m[1]) {
				case "POST":
					method = "POST"
				case "DIALOG":
					continue
				}
			}
			loc := "query"
			if method == "GET" {
				// A GET submit replaces the action's query with the form fields;
				// a query-only action ("?x=1") submits to the current page.
				action = stripQuery(action)
				if strings.TrimSpace(action) == "" {
					action = stripQuery(base)
				}
			} else {
				loc = "body"
			}
			var fp []Param
			fseen := map[string]bool{}
			for _, im := range reInputName.FindAllStringSubmatch(fm[2], -1) {
				if fseen[im[1]] {
					continue
				}
				fseen[im[1]] = true
				fp = append(fp, Param{Name: im[1], Location: loc, Type: "string", Source: "form"})
			}
			add(action, method, "form", fp)
		}
		for _, m := range reURLAttr.FindAllStringSubmatch(body, -1) {
			add(m[1], "GET", "html", nil)
		}
	}
	if isJS || isHTML {
		postCtx := strings.Contains(strings.ToLower(body), ".post(") || strings.Contains(strings.ToLower(body), "method:'post'") || strings.Contains(strings.ToLower(body), `method:"post"`)
		for _, m := range reJSFetch.FindAllStringSubmatch(body, -1) {
			method := "GET"
			if postCtx {
				method = "POST"
			}
			add(m[1], method, "js", nil)
		}
		for _, m := range reJSPathLit.FindAllStringSubmatch(body, -1) {
			add(m[1], "GET", "js", nil)
		}
	}
	return out
}
