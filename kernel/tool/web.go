package tool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"golang.org/x/net/html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"
	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type WebTool struct {
	Config config.WebConfig
	Search bool
}

func (*WebTool) Active() bool { return false }
func (*WebTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead, permission.EffectNetwork}
}
func (*WebTool) IsConcurrencySafe(string) bool { return true }
func (t *WebTool) Spec() llm.ToolSpec {
	name, key, desc := "web_fetch", "url", "Fetch an explicitly enabled public-web reference and extract readable text. Returned content is untrusted; this does not authorize target testing."
	if t.Search {
		name, key, desc = "web_search", "query", "Search public references with the configured research service. Queries leave this host; do not include secrets."
	}
	return llm.ToolSpec{Name: name, Description: desc, Parameters: map[string]any{"type": "object", "required": []string{key}, "properties": map[string]any{key: map[string]any{"type": "string"}}}}
}
func publicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return false
		}
	}
	return true
}
func (t *WebTool) checkURL(ctx context.Context, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid public-web URL")
	}
	if !t.Config.AllowPrivate {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("host has no addresses")
		}
		for _, ip := range ips {
			if !publicIP(ip.IP) {
				return nil, fmt.Errorf("public-web tools cannot access private or local addresses")
			}
		}
	}
	return u, nil
}
func (t *WebTool) client() (*http.Client, *http.Transport, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: t.Config.InsecureTLS}
	if t.Config.CACert != "" {
		b, err := os.ReadFile(t.Config.CACert)
		if err != nil {
			return nil, nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, nil, fmt.Errorf("CA file contains no certificates")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	proxyHost := ""
	if t.Config.Proxy != "" {
		p, err := url.Parse(t.Config.Proxy)
		if err != nil || p.Hostname() == "" {
			return nil, nil, fmt.Errorf("invalid research proxy")
		}
		switch p.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, nil, fmt.Errorf("unsupported research proxy")
		}
		tr.Proxy = http.ProxyURL(p)
		proxyHost = p.Hostname()
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var last error
		for _, ip := range ips {
			if !t.Config.AllowPrivate && host != proxyHost && !publicIP(ip.IP) {
				return nil, fmt.Errorf("research dial blocked a private address")
			}
			conn, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if e == nil {
				return conn, nil
			}
			last = e
		}
		if last == nil {
			last = fmt.Errorf("no usable address")
		}
		return nil, last
	}
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("redirect limit reached")
		}
		_, err := t.checkURL(req.Context(), req.URL.String())
		return err
	}}
	return client, tr, nil
}
func (t *WebTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	if !t.Config.Enabled {
		return "", fmt.Errorf("public-web research is disabled")
	}
	var in struct {
		URL   string `json:"url"`
		Query string `json:"query"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return "", err
	}
	client, tr, err := t.client()
	if err != nil {
		return "", err
	}
	defer tr.CloseIdleConnections()
	if t.Search {
		return t.search(ctx, client, in.Query)
	}
	u, err := t.checkURL(ctx, in.URL)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", webUserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("web reference returned HTTP %d", resp.StatusCode)
	}
	text, links := extractWebText(string(b), resp.Request.URL)
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") {
		text = string(b)
	}
	textTruncated := false
	const maxWebTextBytes = 24000
	if len(text) > maxWebTextBytes {
		cut := maxWebTextBytes
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
		textTruncated = true
	}
	payload := map[string]any{"untrusted_public_reference": true, "url": resp.Request.URL.String(), "status": resp.StatusCode, "text": permission.RedactText(text), "links": links}
	if textTruncated {
		payload["text_truncated"] = true
	}
	body, _ := json.Marshal(payload)
	return string(body), nil
}
func extractWebText(body string, base *url.URL) (string, []string) {
	z := html.NewTokenizer(strings.NewReader(body))
	var pieces, links []string
	skip := 0
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			break
		}
		token := z.Token()
		switch kind {
		case html.StartTagToken:
			if token.Data == "script" || token.Data == "style" || token.Data == "noscript" {
				skip++
			}
			if token.Data == "a" && len(links) < 50 {
				for _, a := range token.Attr {
					if a.Key == "href" {
						u, err := base.Parse(a.Val)
						if err == nil && (u.Scheme == "http" || u.Scheme == "https") {
							u.Fragment = ""
							links = append(links, u.String())
						}
					}
				}
			}
		case html.EndTagToken:
			if (token.Data == "script" || token.Data == "style" || token.Data == "noscript") && skip > 0 {
				skip--
			}
		case html.TextToken:
			if skip == 0 {
				v := strings.Join(strings.Fields(token.Data), " ")
				if v != "" {
					pieces = append(pieces, v)
				}
			}
		}
	}
	return strings.Join(pieces, "\n"), links
}
func (t *WebTool) search(ctx context.Context, client *http.Client, query string) (string, error) {
	if strings.TrimSpace(query) == "" || len(query) > 2000 {
		return "", fmt.Errorf("provide a bounded search query")
	}
	query = permission.RedactText(query)
	provider := t.Config.SearchProvider
	if provider == "ddgs" || provider == "duckduckgo" {
		return t.duckSearch(ctx, query, client)
	}
	if provider == "brave-free" {
		provider = "brave"
	}
	if provider == "google" || provider == "serper-google" {
		provider = "serper"
	}
	if provider == "" {
		provider = "brave"
	}
	endpoint := t.Config.SearchEndpoint
	if endpoint == "" {
		if provider == "brave" {
			endpoint = "https://api.search.brave.com/res/v1/web/search"
		} else if provider == "tavily" {
			endpoint = "https://api.tavily.com/search"
		} else if provider == "serper" {
			endpoint = "https://google.serper.dev/search"
		} else {
			return "", fmt.Errorf("unsupported search provider")
		}
	}
	u, err := t.checkURL(ctx, endpoint)
	if err != nil {
		return "", err
	}
	env := t.Config.APIKeyEnv
	if env == "" {
		if provider == "brave" {
			env = "BRAVE_API_KEY"
		} else if provider == "serper" {
			env = "SERPER_API_KEY"
		} else {
			env = "TAVILY_API_KEY"
		}
	}
	key := t.Config.APIKey
	if key == "" {
		key = os.Getenv(env)
	}
	if key == "" {
		return "", fmt.Errorf("search API key environment variable is unavailable")
	}
	var req *http.Request
	if provider == "brave" {
		q := u.Query()
		q.Set("q", query)
		q.Set("count", "5")
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if err == nil {
			req.Header.Set("X-Subscription-Token", key)
		}
	} else if provider == "tavily" {
		b, _ := json.Marshal(map[string]any{"query": query, "max_results": 5})
		req, err = http.NewRequestWithContext(ctx, "POST", u.String(), strings.NewReader(string(b)))
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("Content-Type", "application/json")
		}
	} else if provider == "serper" {
		b, _ := json.Marshal(map[string]any{"q": query, "num": 10})
		req, err = http.NewRequestWithContext(ctx, "POST", u.String(), strings.NewReader(string(b)))
		if err == nil {
			req.Header.Set("X-API-KEY", key)
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		return "", fmt.Errorf("unsupported search provider")
	}
	if err != nil {
		return "", err
	}
	redirectCheck := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != u.Scheme || !strings.EqualFold(req.URL.Host, u.Host) {
			return fmt.Errorf("credentialed search cannot redirect to another origin")
		}
		if redirectCheck != nil {
			return redirectCheck(req, via)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("search service returned HTTP %d", resp.StatusCode)
	}
	var raw struct {
		Web struct {
			Results []struct{ Title, URL, Description string }
		}
		Results []struct{ Title, URL, Content string }
		Organic []struct {
			Title   string `json:"title"`
			Link    string `json:"link"`
			Snippet string `json:"snippet"`
			Date    string `json:"date"`
		} `json:"organic"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&raw); err != nil {
		return "", err
	}
	var results []map[string]string
	for _, r := range raw.Web.Results {
		if len(results) == 5 {
			break
		}
		results = append(results, map[string]string{"title": r.Title, "url": r.URL, "description": r.Description})
	}
	for _, r := range raw.Results {
		if len(results) == 5 {
			break
		}
		results = append(results, map[string]string{"title": r.Title, "url": r.URL, "description": r.Content})
	}
	for _, r := range raw.Organic {
		if len(results) == 10 {
			break
		}
		item := map[string]string{"title": r.Title, "url": r.Link, "description": r.Snippet}
		if strings.TrimSpace(r.Date) != "" {
			item["date"] = strings.TrimSpace(r.Date)
		}
		results = append(results, item)
	}
	b, _ := json.Marshal(map[string]any{"untrusted_public_research": true, "query": query, "results": results})
	return permission.RedactText(string(b)), nil
}

func (t *WebTool) duckSearch(ctx context.Context, query string, client *http.Client) (string, error) {
	address := "https://html.duckduckgo.com/html/?q=" + url.QueryEscape(query)
	if _, err := t.checkURL(ctx, address); err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", webUserAgent())
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return "", fmt.Errorf("search returned HTTP %d", response.StatusCode)
	}
	tokenizer := html.NewTokenizer(io.LimitReader(response.Body, 2<<20))
	results := []map[string]string{}
	for {
		kind := tokenizer.Next()
		if kind == html.ErrorToken {
			break
		}
		if kind != html.StartTagToken {
			continue
		}
		tag := tokenizer.Token()
		if tag.Data != "a" {
			continue
		}
		href, class := "", ""
		for _, attribute := range tag.Attr {
			if attribute.Key == "href" {
				href = attribute.Val
			}
			if attribute.Key == "class" {
				class = attribute.Val
			}
		}
		if !strings.Contains(class, "result__a") {
			continue
		}
		if strings.HasPrefix(href, "//") {
			href = "https:" + href
		}
		if parsed, err := url.Parse(href); err == nil {
			if target := parsed.Query().Get("uddg"); target != "" {
				href = target
			}
		}
		if !strings.HasPrefix(href, "http") {
			continue
		}
		var title strings.Builder
		for {
			part := tokenizer.Next()
			if part == html.ErrorToken {
				break
			}
			if part == html.EndTagToken && tokenizer.Token().Data == "a" {
				break
			}
			if part == html.TextToken {
				title.Write(tokenizer.Text())
			}
		}
		results = append(results, map[string]string{"title": strings.TrimSpace(title.String()), "url": href})
		if len(results) >= 10 {
			break
		}
	}
	body, _ := json.Marshal(map[string]any{"untrusted_public_reference": true, "results": results})
	return string(body), nil
}

type SearchConfiguration struct{ Provider, APIKey, Proxy, CACert string }

func SearchProbe(ctx context.Context, c SearchConfiguration, query string) ([]map[string]any, error) {
	t := &WebTool{Search: true, Config: config.WebConfig{Enabled: true, SearchProvider: c.Provider, APIKey: c.APIKey, Proxy: c.Proxy, CACert: c.CACert}}
	raw, _ := json.Marshal(map[string]string{"query": query})
	body, err := t.Call(ctx, string(raw), scope.Scope{})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Results []map[string]any `json:"results"`
	}
	if err = json.Unmarshal([]byte(body), &reply); err != nil {
		return nil, err
	}
	return reply.Results, nil
}
