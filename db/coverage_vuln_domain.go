package db

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// 黑盒漏洞域维度：不依赖源码台账，按已发现授权端点的路由/方法/参数特征推导适用漏洞域。
// 某端点上某域「已测」= 该端点锚定的 confirmed fact 标注了该 vuln_domain（证真或排除都算），
// 或该端点上已有对应漏洞类别的 finding。纯读取，不改授权闸门；agent 总能用 record_fact 收口，不会死锁。
var blackboxVulnDomains = []string{
	"sqli", "xss", "idor", "path_traversal", "open_redirect", "ssrf", "auth_bypass", "info_disclosure",
}

var vulnDomainAliases = map[string]string{
	"sql_injection": "sqli", "sql-injection": "sqli", "sqlinjection": "sqli", "sql": "sqli",
	"cross_site_scripting": "xss",
	"bola":                 "idor",
	"traversal":            "path_traversal", "path-traversal": "path_traversal", "lfi": "path_traversal",
	"open-redirect": "open_redirect", "redirect": "open_redirect",
	"auth-bypass": "auth_bypass", "authbypass": "auth_bypass", "unauth": "auth_bypass",
	"info-disclosure": "info_disclosure", "information_disclosure": "info_disclosure", "info_leak": "info_disclosure",
}

// NormalizeVulnDomain 把 record_fact.vuln_domain 归一到黑盒漏洞域键；未知值返回小写原值。
func NormalizeVulnDomain(s string) string {
	k := strings.ToLower(strings.TrimSpace(s))
	if c, ok := vulnDomainAliases[k]; ok {
		return c
	}
	return k
}

var (
	reVDAPI        = regexp.MustCompile(`(?i)(/api/|/graphql|/rest/|/rpc/|/v\d+/)`)
	reVDStatic     = regexp.MustCompile(`(?i)\.(css|js|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|mp4)$`)
	reVDInfoRoute  = regexp.MustCompile(`(?i)(/debug|/status|/config|/env\b|/\.env|/metrics|/actuator|/swagger|/openapi|/api-docs|/health|/info\b|/trace|/heapdump|/phpinfo|/server-status|/version|/\.git)`)
	reVDAuthRoute  = regexp.MustCompile(`(?i)(/admin|/internal|/manage|/dashboard|/account|/users?(/|$)|/private|/settings|/profile|/orders?(/|$))`)
	reVDIDORParam  = regexp.MustCompile(`(?i)^(id|uid|uuid|[a-z]+_?id)$`)
	reVDTravRoute  = regexp.MustCompile(`(?i)(/upload|/download|/files?(/|$)|/export|/import|/template|/attachment|/static|/media|/read|/view|/docs?(/|$)|/image)`)
	reVDTravParam  = regexp.MustCompile(`(?i)^(file|filepath|file_path|filename|file_name|path|template|doc|document|attachment|dir|folder|page|include)$`)
	reVDRedirRoute = regexp.MustCompile(`(?i)(/login|/logout|/oauth|/authorize|/callback|/sso|/redirect|/auth|/signin|/out)`)
	reVDRedirParam = regexp.MustCompile(`(?i)^(redirect_uri|redirect_url|redirect|returnurl|return_url|return|next|fwd|continue|goto|callback_url|target_url|dest|url)$`)
	reVDSSRFParam  = regexp.MustCompile(`(?i)^(url|uri|src|target|endpoint|callback|webhook|feed|image_url|imageurl|proxy|link|host|fetch)$`)
	reVDSSRFRoute  = regexp.MustCompile(`(?i)(/proxy|/fetch|/webhook|/import|/render|/screenshot|/preview|/_next/image|/thumbnail)`)
)

type vdParam struct{ loc, name string }

func parseVDParams(paramsJSON string) []vdParam {
	var arr []map[string]any
	_ = json.Unmarshal([]byte(paramsJSON), &arr)
	out := []vdParam{}
	for _, m := range arr {
		loc, _ := m["location"].(string)
		name, _ := m["name"].(string)
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, vdParam{loc: strings.ToLower(strings.TrimSpace(loc)), name: name})
		}
	}
	return out
}

func vdPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.Path
	}
	return raw
}

// applicableVulnDomains 按端点特征推导适用的黑盒漏洞域（通用启发式，不含任何靶场路径）。
func applicableVulnDomains(rawURL, method string, params []vdParam) []string {
	p := vdPath(rawURL)
	m := strings.ToUpper(strings.TrimSpace(method))
	isAPI := reVDAPI.MatchString(p)
	set := map[string]bool{}
	anyParam := func(re *regexp.Regexp) bool {
		for _, x := range params {
			if re.MatchString(x.name) {
				return true
			}
		}
		return false
	}
	hasQuery := false
	for _, x := range params {
		switch x.loc {
		case "query":
			hasQuery = true
			set["sqli"] = true
		case "body", "path", "cookie", "":
			set["sqli"] = true
		}
	}
	if (m == "" || m == "GET") && hasQuery && !isAPI && !reVDStatic.MatchString(p) {
		set["xss"] = true
	}
	if isAPI && anyParam(reVDIDORParam) {
		set["idor"] = true
	}
	if reVDTravRoute.MatchString(p) && anyParam(reVDTravParam) {
		set["path_traversal"] = true
	}
	if reVDRedirRoute.MatchString(p) && anyParam(reVDRedirParam) {
		set["open_redirect"] = true
	}
	if anyParam(reVDSSRFParam) || (reVDSSRFRoute.MatchString(p) && len(params) > 0) {
		set["ssrf"] = true
	}
	if isAPI || reVDAuthRoute.MatchString(p) {
		set["auth_bypass"] = true
	}
	if reVDInfoRoute.MatchString(p) {
		set["info_disclosure"] = true
	}
	out := []string{}
	for _, d := range blackboxVulnDomains {
		if set[d] {
			out = append(out, d)
		}
	}
	return out
}

// findingVulnDomains 把 finding.vulnclass（自由文本，中英）映射到黑盒漏洞域。
func findingVulnDomains(vulnclass string) []string {
	s := strings.ToLower(strings.TrimSpace(vulnclass))
	if s == "" {
		return nil
	}
	if d := NormalizeVulnDomain(s); containsStr(blackboxVulnDomains, d) {
		return []string{d}
	}
	has := func(subs ...string) bool {
		for _, x := range subs {
			if strings.Contains(s, x) {
				return true
			}
		}
		return false
	}
	set := map[string]bool{
		"sqli":            has("sql"),
		"xss":             has("xss", "cross-site script", "cross site script", "跨站脚本"),
		"idor":            has("idor", "bola", "越权", "insecure direct object", "对象引用"),
		"path_traversal":  has("traversal", "目录遍历", "路径穿越", "路径遍历", "lfi", "任意文件读", "任意文件下载", "file read"),
		"open_redirect":   has("redirect", "重定向", "任意跳转", "url跳转", "url 跳转"),
		"ssrf":            has("ssrf", "服务端请求伪造", "server-side request"),
		"auth_bypass":     has("auth bypass", "authentication bypass", "authorization bypass", "auth_bypass", "认证绕过", "鉴权绕过", "未授权", "未鉴权", "unauthorized", "unauthenticated"),
		"info_disclosure": has("disclosure", "信息泄露", "信息泄漏", "信息暴露", "敏感信息", "exposure", "info_leak", "leak"),
	}
	out := []string{}
	for _, d := range blackboxVulnDomains {
		if set[d] {
			out = append(out, d)
		}
	}
	return out
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
