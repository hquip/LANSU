// Package fingerprint classifies technologies from supplied response observations.
// It does not contact targets or execute anything in the observations.
package fingerprint

import (
	"regexp"
	"slices"
	"strings"
)

type Signals struct {
	Headers     map[string]string `json:"headers"`
	Cookies     []string          `json:"cookies"`
	Body        string            `json:"body"`
	Title       string            `json:"title"`
	FaviconMMH3 string            `json:"favicon_mmh3"`
	StatusCode  int               `json:"status_code"`
}

type Match struct {
	Tech       string `json:"tech"`
	Category   string `json:"category"`
	Evidence   string `json:"evidence"`
	Confidence string `json:"confidence"`
}

type observation struct {
	headers map[string][]string
	cookies map[string]bool
	body    string
	title   string
	favicon string
}

type rule struct {
	match Match
	test  func(observation) bool
}

const (
	framework  = "framework"
	language   = "language"
	server     = "server"
	middleware = "middleware"
	cms        = "cms"
	waf        = "waf"
	other      = "other"

	high   = "high"
	medium = "medium"
	low    = "low"
)

var rules = []rule{
	{Match{"nginx", server, "server: nginx", high}, product("server", "nginx")},
	{Match{"apache", server, "server: apache", high}, func(o observation) bool {
		return slices.ContainsFunc(o.headers["server"], func(value string) bool {
			return isProduct(value, "apache") && !isProduct(value, "apache tomcat")
		})
	}},
	{Match{"iis", server, "server: microsoft-iis", high}, product("server", "microsoft-iis")},
	{Match{"express", framework, "x-powered-by: express", high}, product("x-powered-by", "express")},
	{Match{"nodejs", other, "x-powered-by: node.js", high}, product("x-powered-by", "node.js", "nodejs", "node")},
	{Match{"nodejs", other, "express runtime", medium}, product("x-powered-by", "express")},
	{Match{"php", language, "x-powered-by: php", high}, product("x-powered-by", "php")},
	{Match{"php", language, "cookie: PHPSESSID", medium}, cookie("phpsessid")},
	{Match{"java", language, "cookie: JSESSIONID", medium}, cookie("jsessionid")},
	{Match{"spring", framework, "header: x-application-context", high}, header("x-application-context")},
	{Match{"spring", framework, "body: Spring Boot error page marker", medium}, bodyContains("whitelabel error page", "spring boot")},
	{Match{"django", framework, "cookie: csrftoken", medium}, cookie("csrftoken")},
	{Match{"python", language, "Django cookie convention", low}, cookie("csrftoken")},
	{Match{"laravel", framework, "cookie: laravel_session", medium}, cookie("laravel_session")},
	{Match{"wordpress", cms, "body: WordPress generator meta tag", high}, wordpressGenerator},
	{Match{"wordpress", cms, "body: wp-content path", medium}, bodyContains("/wp-content/")},
	{Match{"tomcat", server, "server: Tomcat or Apache-Coyote", high}, product("server", "apache-coyote", "tomcat", "apache tomcat")},
	{Match{"tomcat", server, "title: Apache Tomcat", medium}, titleContains("apache tomcat")},
	{Match{"jenkins", other, "header: x-jenkins", high}, header("x-jenkins")},
	{Match{"jenkins", other, "title: Jenkins UI", medium}, titleContains("[jenkins]")},
	{Match{"jenkins", other, "favicon: Jenkins default MMH3", low}, func(o observation) bool { return o.favicon == "81586312" }},
	{Match{"kubernetes", other, "server: kube-apiserver", high}, product("server", "kube-apiserver", "kubernetes")},
	{Match{"kubernetes", other, "header: x-kubernetes-pf-flowschema-uid", high}, header("x-kubernetes-pf-flowschema-uid")},
	{Match{"kubernetes", other, "header: x-kubernetes-pf-prioritylevel-uid", high}, header("x-kubernetes-pf-prioritylevel-uid")},
	{Match{"traefik", middleware, "server: traefik", high}, product("server", "traefik")},
	{Match{"cloudflare", waf, "header: cf-ray", high}, header("cf-ray")},
	{Match{"cloudflare", waf, "server: cloudflare", high}, product("server", "cloudflare")},
}

// Fingerprint returns at most one match per technology, ordered by Tech. When
// several signals agree, it keeps the strongest (then the first declared).
// Evidence is a rule label, never a raw response or cookie value.
func Fingerprint(s Signals) []Match {
	o := normalize(s)
	best := map[string]Match{}
	for _, r := range rules {
		if existing := best[r.match.Tech]; rank(existing.Confidence) >= rank(r.match.Confidence) {
			continue
		}
		if r.test(o) {
			best[r.match.Tech] = r.match
		}
	}
	result := make([]Match, 0, len(best))
	for _, m := range best {
		result = append(result, m)
	}
	slices.SortFunc(result, func(a, b Match) int { return strings.Compare(a.Tech, b.Tech) })
	return result
}

// Tags returns the normalized unique technology names for memory filtering.
func Tags(matches []Match) []string {
	tags := make([]string, 0, len(matches))
	for _, m := range matches {
		if tech := strings.ToLower(strings.TrimSpace(m.Tech)); tech != "" {
			tags = append(tags, tech)
		}
	}
	slices.Sort(tags)
	return slices.Compact(tags)
}

func rank(confidence string) int {
	switch confidence {
	case high:
		return 3
	case medium:
		return 2
	case low:
		return 1
	default:
		return 0
	}
}

func normalize(s Signals) observation {
	o := observation{
		headers: make(map[string][]string, len(s.Headers)),
		cookies: make(map[string]bool),
		body:    strings.ToLower(s.Body),
		title:   strings.ToLower(s.Title),
		favicon: strings.TrimSpace(s.FaviconMMH3),
	}
	for k, v := range s.Headers {
		key := strings.ToLower(strings.TrimSpace(k))
		value := strings.TrimSpace(strings.ToLower(v))
		if value == "" {
			continue
		}
		o.headers[key] = append(o.headers[key], value)
		switch key {
		case "set-cookie":
			for part := range strings.FieldsFuncSeq(value, func(r rune) bool { return r == ',' || r == '\n' }) {
				readCookies(o.cookies, part, true)
			}
		case "cookie":
			readCookies(o.cookies, value, false)
		}
	}
	for _, line := range s.Cookies {
		readCookies(o.cookies, strings.ToLower(line), false)
	}
	return o
}

func readCookies(out map[string]bool, value string, firstOnly bool) {
	for part := range strings.SplitSeq(value, ";") {
		name, _, equal := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if name != "" && (equal || (!firstOnly && !strings.ContainsAny(name, " \t\r\n"))) {
			out[name] = true
		}
		if firstOnly {
			return
		}
	}
}

func header(key string) func(observation) bool {
	return func(o observation) bool { return len(o.headers[key]) != 0 }
}

func product(key string, names ...string) func(observation) bool {
	return func(o observation) bool {
		return slices.ContainsFunc(o.headers[key], func(value string) bool {
			return slices.ContainsFunc(names, func(name string) bool { return isProduct(value, name) })
		})
	}
}

func isProduct(value, name string) bool {
	rest, ok := strings.CutPrefix(value, name)
	return ok && (rest == "" || strings.ContainsRune("/;,( \t", rune(rest[0])))
}

func cookie(name string) func(observation) bool {
	return func(o observation) bool { return o.cookies[name] }
}

func bodyContains(markers ...string) func(observation) bool {
	return func(o observation) bool {
		return slices.ContainsFunc(markers, func(marker string) bool { return strings.Contains(o.body, marker) })
	}
}

func titleContains(marker string) func(observation) bool {
	return func(o observation) bool { return strings.Contains(o.title, marker) }
}

var (
	metaTag       = regexp.MustCompile(`<meta\b[^>]*>`)
	generatorAttr = regexp.MustCompile(`\sname\s*=\s*(?:"generator"|'generator'|generator(?:\s|/?>))`)
	contentAttr   = regexp.MustCompile(`\scontent\s*=\s*["']?wordpress(?:[\s"'/]|>)`)
)

func wordpressGenerator(o observation) bool {
	for _, meta := range metaTag.FindAllString(o.body, -1) {
		if generatorAttr.MatchString(meta) && contentAttr.MatchString(meta) {
			return true
		}
	}
	return false
}
