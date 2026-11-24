// Package controlplane classifies existing HTTP captures without sending requests.
package controlplane

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const maxSnippet = 32 << 10

type Outcome string

const (
	UnauthExposed Outcome = "unauth_exposed"
	AuthRequired  Outcome = "auth_required"
	LoginPage     Outcome = "login_page"
	NotDetected   Outcome = "not_detected"
	Inconclusive  Outcome = "inconclusive"
)

type ProbeResult struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	// Nil means the complete original request headers are unavailable.
	RequestHeaders map[string]string `json:"request_headers"`
}

type Evidence struct {
	Method    string  `json:"method"`
	URL       string  `json:"url"`
	Status    int     `json:"status"`
	Service   string  `json:"service,omitempty"`
	Outcome   Outcome `json:"outcome"`
	Sensitive bool    `json:"sensitive,omitempty"`
	Snippet   string  `json:"snippet"`
}

type Report struct {
	Outcomes []Outcome  `json:"outcomes"`
	Evidence []Evidence `json:"evidence"`
}

func parseHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, errors.New("invalid HTTP(S) URL")
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return nil, errors.New("invalid URL query")
	}
	return u, nil
}

// Classify does not independently attest the provenance of supplied captures.
func Classify(targetURL string, results []ProbeResult) (Report, error) {
	target, err := parseHTTPURL(targetURL)
	if err != nil {
		return Report{}, err
	}
	report := Report{Evidence: []Evidence{}}
	for _, r := range results {
		u, err := parseHTTPURL(r.URL)
		if err != nil {
			return Report{}, err
		}
		method := strings.ToUpper(r.Method)
		if method != "GET" && method != "HEAD" {
			return Report{}, errors.New("only GET and HEAD captures are supported")
		}
		e := Evidence{Method: method, URL: evidenceURL(u), Status: r.Status, Outcome: Inconclusive}
		p, sameTarget := endpointPath(target, u)
		route := dockerPath(p)
		anonymousRequest := anonymous(u, r.RequestHeaders)
		if sameTarget && anonymousRequest {
			e.Outcome, e.Service, e.Sensitive = classifyResponse(u, route, method, r)
			if route != p && e.Service != "" && e.Service != "docker" {
				e.Outcome, e.Service, e.Sensitive = classifyResponse(u, p, method, r)
			}
		}
		switch {
		case !sameTarget:
			e.Snippet = "[response is outside the supplied target]"
		case !anonymousRequest && r.RequestHeaders != nil:
			e.Snippet = "[non-anonymous response body omitted]"
		case e.Sensitive || sensitiveResponse(route):
			e.Snippet = "[response body omitted; may contain sensitive data]"
		case kubeconfigMaterial.MatchString(r.Body):
			e.Snippet = "[kubeconfig material omitted]"
		case !utf8.ValidString(r.Body) || strings.ContainsRune(r.Body, 0):
			e.Snippet = "[non-text response body omitted]"
		default:
			snippet := redact(r.Body)
			if len(snippet) > maxSnippet {
				snippet = strings.ToValidUTF8(snippet[:maxSnippet], "")
			}
			e.Snippet = snippet
		}
		report.Evidence = append(report.Evidence, e)
		if !slices.Contains(report.Outcomes, e.Outcome) {
			report.Outcomes = append(report.Outcomes, e.Outcome)
		}
	}
	if len(results) == 0 {
		report.Outcomes = []Outcome{Inconclusive}
	}
	return report, nil
}

func endpointPath(target, u *url.URL) (string, bool) {
	if u.Scheme != target.Scheme || !strings.EqualFold(u.Host, target.Host) {
		return "", false
	}
	if slices.Contains(strings.Split(u.Path, "/"), "..") || slices.Contains(strings.Split(u.Path, "/"), ".") {
		return "", false
	}
	p := strings.TrimSuffix(u.Path, "/")
	base := strings.TrimSuffix(target.Path, "/")
	if p != base {
		relative, ok := strings.CutPrefix(p, base)
		if !ok || !strings.HasPrefix(relative, "/") {
			return "", false
		}
		return relative, true
	}
	return p, true
}

func anonymous(u *url.URL, headers map[string]string) bool {
	if u.User != nil || u.RawQuery != "" || headers == nil {
		return false
	}
	for key, value := range headers {
		switch strings.ToLower(key) {
		case "host":
			if !strings.EqualFold(value, u.Host) {
				return false
			}
		case "accept", "accept-encoding", "user-agent", "connection", "cache-control", "pragma", "date":
		default:
			return false
		}
	}
	return true
}

func header(headers map[string]string, name string) string {
	var value string
	found := false
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			if found {
				return ""
			}
			value = strings.TrimSpace(v)
			found = true
		}
	}
	return value
}

func classifyResponse(u *url.URL, p, method string, r ProbeResult) (Outcome, string, bool) {
	if r.Status >= 300 && r.Status < 400 {
		loc := strings.ToLower(header(r.Headers, "Location"))
		if strings.Contains(loc, "/login") || strings.Contains(loc, "/signin") || strings.Contains(loc, "/oauth") ||
			strings.Contains(loc, "/saml") || strings.Contains(loc, "/sso") {
			return LoginPage, "", false
		}
		return Inconclusive, "", false
	}
	if r.Status == 401 || r.Status == 403 {
		var body object
		_ = json.Unmarshal([]byte(r.Body), &body)
		if kubeStatus(body, r.Status) && kubeAPIPath(p) {
			return AuthRequired, "kubernetes", false
		}
		return AuthRequired, "", false
	}
	if r.Status == 404 {
		return NotDetected, "", false
	}
	if r.Status != 200 {
		return Inconclusive, "", false
	}
	prefix := strings.ToLower(r.Body[:min(len(r.Body), maxSnippet)])
	if strings.Contains(strings.ToLower(header(r.Headers, "Content-Type")), "html") ||
		strings.HasPrefix(strings.TrimSpace(prefix), "<") {
		if strings.Contains(prefix, "<form") && (strings.Contains(prefix, "password") ||
			strings.Contains(prefix, "sign in") || strings.Contains(prefix, "login")) {
			return LoginPage, "", false
		}
		return NotDetected, "", false
	}
	if method != "GET" {
		return Inconclusive, "", false
	}
	if actuatorEndpoint(p) == "heapdump" && strings.HasPrefix(r.Body, "JAVA PROFILE 1.0.") &&
		strings.Contains(strings.ToLower(header(r.Headers, "Content-Type")), "application/octet-stream") {
		return UnauthExposed, "actuator", true
	}
	body := strings.TrimSpace(r.Body)
	if (strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") ||
		strings.Contains(strings.ToLower(header(r.Headers, "Content-Type")), "json")) && !json.Valid([]byte(body)) {
		return Inconclusive, "", false
	}
	service, sensitive := detect(u.Port(), p, r)
	if service == "" {
		return NotDetected, "", false
	}
	return UnauthExposed, service, sensitive
}

var (
	dockerVersion      = regexp.MustCompile(`^v[0-9]+\.[0-9]+$`)
	namedSecret        = regexp.MustCompile(`(?i)((?:secret|token|password|(?:client[-_])?key|client[-_]certificate[-_]data)[[:alnum:]_-]*["']?\s*(?:[:=]|>)\s*)(?:"((?:\\.|[^"\\\r\n])*)"|'((?:\\.|[^'\\\r\n])*)'|([^\s"'<>;,}&]+))`)
	authValue          = regexp.MustCompile(`(?i)(\b(?:Bearer|Basic)[ \t]+)([a-z0-9._~+/=-]+)`)
	pem                = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	kubeconfigMaterial = regexp.MustCompile(`(?i)(?:client[-_]key(?:[-_]data)?|client[-_]certificate[-_]data|current[-_]context)["']?\s*:`)
	accessKey          = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	longSecret         = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
)

func dockerPath(p string) string {
	version, route, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if ok && dockerVersion.MatchString(version) {
		switch route {
		case "version", "containers/json", "info":
			return "/" + route
		}
	}
	return p
}

func mask(s string) string {
	r := []rune(s)
	if len(r) <= 4 {
		return "****"
	}
	return "****" + string(r[len(r)-4:])
}

func redact(s string) string {
	s = pem.ReplaceAllString(s, "[private key omitted]")
	s = authValue.ReplaceAllStringFunc(s, func(m string) string {
		parts := authValue.FindStringSubmatch(m)
		return parts[1] + mask(parts[2])
	})
	s = namedSecret.ReplaceAllStringFunc(s, func(m string) string {
		parts := namedSecret.FindStringSubmatch(m)
		switch {
		case parts[2] != "":
			return parts[1] + "\"" + mask(parts[2]) + "\""
		case parts[3] != "":
			return parts[1] + "'" + mask(parts[3]) + "'"
		case parts[4] != "":
			return parts[1] + mask(parts[4])
		}
		return m
	})
	return longSecret.ReplaceAllStringFunc(accessKey.ReplaceAllStringFunc(s, mask), mask)
}

func evidenceURL(u *url.URL) string {
	safe := *u
	safe.User, safe.Fragment, safe.RawFragment = nil, "", ""
	safe.Host, safe.Path, safe.RawPath = redact(u.Host), redact(u.Path), ""
	q := make(url.Values)
	for key, values := range u.Query() {
		for _, value := range values {
			q.Add(redact(key), mask(value))
		}
	}
	safe.RawQuery = q.Encode()
	return safe.String()
}
