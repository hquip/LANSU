package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type DNSLogConfig struct {
	BaseURL string `json:"base_url"`
	EnvFile string `json:"env_file"`
}
type DNSLogRequest struct {
	Action    string `json:"action"`
	Subdomain string `json:"subdomain,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Since     int    `json:"since,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Page      int    `json:"page,omitempty"`
	PageSize  int    `json:"page_size,omitempty"`
	URL       string `json:"url,omitempty"`
	Hops      int    `json:"hops,omitempty"`
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
var dnsKey = regexp.MustCompile(`^[A-Za-z0-9_-]{32,64}$`)

func DNSLogConfiguration(dataDir string) (DNSLogConfig, string, error) {
	cfg := DNSLogConfig{BaseURL: "https://codexmercury.com", EnvFile: "E:/src-6k-skill/claude/.claude/skills/ssrf-dnslog/.env"}
	body, err := os.ReadFile(filepath.Join(dataDir, "runtime", "observations", "config.json"))
	if err == nil {
		if len(body) > 65536 {
			return cfg, "", errors.New("oversized observation configuration")
		}
		if json.Unmarshal(body, &cfg) != nil {
			return cfg, "", errors.New("invalid observation configuration")
		}
	} else if !os.IsNotExist(err) {
		return cfg, "", err
	}
	values := map[string]string{}
	if body, err = os.ReadFile(cfg.EnvFile); err == nil {
		if len(body) > 1<<20 {
			return cfg, "", errors.New("oversized credential reference")
		}
		for _, line := range strings.Split(strings.TrimPrefix(string(body), "\ufeff"), "\n") {
			p := strings.SplitN(line, "=", 2)
			if len(p) == 2 {
				key := strings.TrimSpace(p[0])
				if key == "DNSLOG_API_KEY" || key == "DNSLOG_BASE_URL" {
					values[key] = strings.Trim(strings.TrimSpace(p[1]), "\"'")
				}
			}
		}
	}
	if base := os.Getenv("DNSLOG_BASE_URL"); base != "" {
		cfg.BaseURL = base
	} else if values["DNSLOG_BASE_URL"] != "" {
		cfg.BaseURL = values["DNSLOG_BASE_URL"]
	}
	key := os.Getenv("DNSLOG_API_KEY")
	if key == "" {
		key = values["DNSLOG_API_KEY"]
	}
	return cfg, key, nil
}
func privateObservationField(s string) bool {
	switch strings.ToLower(s) {
	case "api_key", "apikey", "x-api-key", "authorization", "token", "access_token", "refresh_token", "password", "cookie", "set-cookie":
		return true
	}
	return false
}
func ScrubObservation(value any, key string) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		header, _ := v["name"].(string)
		for name, item := range v {
			if privateObservationField(name) || (privateObservationField(header) && strings.EqualFold(name, "value")) {
				out[name] = "[REDACTED]"
			} else {
				out[name] = ScrubObservation(item, key)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = ScrubObservation(item, key)
		}
		return out
	case string:
		if key != "" {
			v = strings.ReplaceAll(v, key, "[REDACTED]")
		}
		lines := strings.Split(v, "\n")
		for i, line := range lines {
			p := strings.SplitN(line, ":", 2)
			if len(p) == 2 && privateObservationField(strings.TrimSpace(p[0])) {
				lines[i] = p[0] + ": [REDACTED]"
			}
		}
		return strings.Join(lines, "\n")
	}
	return value
}
func CallDNSLog(ctx context.Context, cfg DNSLogConfig, key string, input DNSLogRequest, allowFixture bool) (map[string]any, error) {
	base, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil {
		return nil, errors.New("invalid observation origin")
	}
	ip := net.ParseIP(base.Hostname())
	local := allowFixture && ip != nil && ip.IsLoopback() && base.Scheme == "http"
	if (base.Scheme != "https" && !local) || base.Host == "" || base.User != nil || base.Path != "" || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("observation API must be a fixed HTTPS origin")
	}
	if input.Action == "status" {
		return map[string]any{"configured": dnsKey.MatchString(key), "base_url": base.String(), "network_requests_sent": 0}, nil
	}
	if !dnsKey.MatchString(key) {
		return nil, errors.New("DNSLog credential reference missing or invalid")
	}
	routes := map[string]string{"subdomain": "/api/v1/dnslog/subdomain", "summary": "/api/v1/summary", "check": "/api/v1/dnslog/check", "dns-logs": "/api/v1/dnslog/logs", "redirect-spec": "/api/v1/redirect/spec", "redirect": "/api/v1/dnslog/redirect"}
	route, ok := routes[input.Action]
	if !ok {
		return nil, errors.New("unsupported observation action")
	}
	query := url.Values{}
	method := http.MethodGet
	var body io.Reader
	if input.Action == "check" || input.Action == "dns-logs" {
		if !dnsLabel.MatchString(input.Subdomain) {
			return nil, errors.New("use the allocated subdomain label")
		}
		query.Set("subdomain", input.Subdomain)
		if input.Action == "check" {
			if input.Protocol == "" {
				input.Protocol = "all"
			}
			if input.Protocol != "all" && input.Protocol != "dns" && input.Protocol != "http" {
				return nil, errors.New("invalid protocol")
			}
			if input.Limit == 0 {
				input.Limit = 20
			}
			if input.Limit < 1 || input.Limit > 100 || input.Since < 0 {
				return nil, errors.New("invalid bounds")
			}
			query.Set("protocol", input.Protocol)
			query.Set("since", fmt.Sprint(input.Since))
			query.Set("limit", fmt.Sprint(input.Limit))
		} else {
			if input.Page == 0 {
				input.Page = 1
			}
			if input.PageSize == 0 {
				input.PageSize = 20
			}
			if input.Page < 1 || input.PageSize < 1 || input.PageSize > 100 {
				return nil, errors.New("invalid pagination")
			}
			query.Set("page", fmt.Sprint(input.Page))
			query.Set("page_size", fmt.Sprint(input.PageSize))
		}
	}
	if input.Action == "redirect" {
		target, e := url.Parse(input.URL)
		if e != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil || len(input.URL) > 8192 || strings.ContainsAny(input.URL, "\r\n\t \\") {
			return nil, errors.New("invalid redirect target")
		}
		if input.Hops < 1 || input.Hops > 3 {
			return nil, errors.New("hops must be 1..3")
		}
		payload := map[string]any{"url": input.URL, "hops": input.Hops}
		if input.Subdomain != "" {
			if !dnsLabel.MatchString(input.Subdomain) {
				return nil, errors.New("invalid label")
			}
			payload["subdomain"] = input.Subdomain
		}
		raw, _ := json.Marshal(payload)
		body = bytes.NewReader(raw)
		method = http.MethodPost
	}
	endpoint := base.String() + route
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, errors.New("invalid observation request")
	}
	request.Header.Set("X-API-Key", key)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("observation API connection failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("observation API status %d; no retry or redirect performed", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("observation response incomplete or oversized")
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil, errors.New("observation response is not JSON")
	}
	if input.Action == "redirect" {
		if err := validateDNSLogRedirect(value, input.Hops); err != nil {
			return nil, err
		}
	}
	return map[string]any{"operation": input.Action, "response": ScrubObservation(value, key), "verdict": "not_assessed", "target_request_performed": false, "automatic_retry": false, "observed_at": time.Now().UTC()}, nil
}

func validateDNSLogRedirect(value any, hops int) error {
	invalid := errors.New("invalid observation redirect response; allocation may have occurred, do not replay")
	result, ok := value.(map[string]any)
	if !ok {
		return invalid
	}
	label, _ := result["subdomain"].(string)
	raw, _ := result["redirect_url"].(string)
	check, _ := result["check_path"].(string)
	target, err := url.Parse(raw)
	if err != nil || target.Host == "" || target.User != nil || (target.Scheme != "https" && target.Scheme != "http") || strings.ContainsAny(raw, "\r\n\t \\") || !dnsLabel.MatchString(label) {
		return invalid
	}
	path, err := url.Parse(check)
	if err != nil || path.IsAbs() || path.Host != "" || path.Fragment != "" || path.Path != "/api/v1/dnslog/check" {
		return invalid
	}
	query, err := url.ParseQuery(path.RawQuery)
	if err != nil || query.Get("subdomain") != label {
		return invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "subdomain" && key != "protocol" && key != "since" && key != "limit") {
			return invalid
		}
	}
	if protocol := query.Get("protocol"); protocol != "" && protocol != "all" && protocol != "dns" && protocol != "http" {
		return invalid
	}
	steps, ok := result["steps"].([]any)
	if !ok || len(steps) != hops {
		return invalid
	}
	return nil
}
