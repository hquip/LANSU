package tool

import (
	"net"
	"net/url"
	"path"
	"strings"

	models "xbai/scope"
)

func hostInScope(host string, scope models.Scope) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, domain := range scope.AllowedDomains {
		domain = normalizeHost(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*."))
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if parsed, err := url.Parse(host); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	// URL.Hostname returns IPv6 without brackets. Treat it as an address
	// before applying the legacy host:port handling below.
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		if ip := net.ParseIP(name); ip != nil {
			return ip.String()
		}
		return name
	}
	if !strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
	}
	return host
}

// URLInScope validates a full HTTP(S) URL against an explicit task scope.
func URLInScope(raw string, scope models.Scope) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Fragment != "" || !cleanURLPath(parsed.Path) || ambiguousEscapedPath(parsed) {
		return "", false
	}
	if urlExcluded(parsed, scope.ExcludedTargets) {
		return "", false
	}
	if hostInScope(parsed.Hostname(), scope) {
		return parsed.String(), true
	}
	for _, allowed := range scope.AllowedURLs {
		if urlWithinAllowedPrefix(parsed, allowed) {
			return parsed.String(), true
		}
	}
	return "", false
}

func urlExcluded(target *url.URL, excluded []string) bool {
	for _, raw := range excluded {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if parsed, err := url.Parse(raw); err == nil && parsed != nil && parsed.Host != "" {
			if urlWithinAllowedPrefix(target, raw) {
				return true
			}
			continue
		}
		domain := normalizeHost(strings.TrimPrefix(strings.ToLower(raw), "*."))
		host := normalizeHost(target.Hostname())
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	return false
}

func urlWithinAllowedPrefix(target *url.URL, rawAllowed string) bool {
	allowed, err := url.Parse(strings.TrimSpace(rawAllowed))
	if err != nil || allowed == nil || allowed.Host == "" || allowed.User != nil || allowed.Fragment != "" || !cleanURLPath(allowed.Path) {
		return false
	}
	if !strings.EqualFold(target.Scheme, allowed.Scheme) || !strings.EqualFold(target.Hostname(), allowed.Hostname()) || effectiveURLPort(target) != effectiveURLPort(allowed) {
		return false
	}
	if ambiguousEscapedPath(allowed) {
		return false
	}
	allowedPath := allowed.Path
	if allowedPath == "" {
		allowedPath = "/"
	}
	targetPath := target.Path
	if targetPath == "" {
		targetPath = "/"
	}
	pathMatch := targetPath == allowedPath || strings.HasSuffix(allowedPath, "/") && strings.HasPrefix(targetPath, allowedPath) || strings.HasPrefix(targetPath, allowedPath+"/")
	if !pathMatch {
		return false
	}
	return allowed.RawQuery == "" || target.RawQuery == allowed.RawQuery
}

func ambiguousEscapedPath(value *url.URL) bool {
	if value == nil || strings.Contains(value.Path, `\`) {
		return true
	}
	raw := strings.ToLower(value.EscapedPath())
	decoded := strings.ToLower(value.Path)
	for _, marker := range []string{"%2f", "%5c", "%252f", "%255c"} {
		if strings.Contains(raw, marker) || strings.Contains(decoded, marker) {
			return true
		}
	}
	return false
}

func cleanURLPath(value string) bool {
	if value == "" || value == "/" {
		return true
	}
	cleaned := path.Clean(value)
	if strings.HasSuffix(value, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned == value
}

func effectiveURLPort(value *url.URL) string {
	if port := value.Port(); port != "" {
		return port
	}
	if strings.EqualFold(value.Scheme, "https") {
		return "443"
	}
	return "80"
}
