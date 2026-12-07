package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"lansu/db"
	"lansu/recon"
)

const (
	assetXDefaultBaseURL   = "https://x.bai.edu.kg"
	assetXSettingBaseURL   = "sync.assetx.base_url"
	assetXSettingToken     = "sync.assetx.token"
	assetXSyncDefaultLimit = 2000
	assetXSyncHardCap      = 5000
)

type assetXConfig struct {
	BaseURL string
	Token   string
	Source  string // "settings" | "recon_env" | "default"
}

func parseDotEnvKeyValues(path string) map[string]string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimPrefix(string(raw), "\uFEFF"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func (s *Server) resolveAssetXConfig() assetXConfig {
	cfg := assetXConfig{
		BaseURL: assetXDefaultBaseURL,
		Source:  "default",
	}

	// 1. Check embedded recon AssetX .env fallback first.
	dataDir := strings.TrimSpace(s.dataDir)
	if dataDir == "" && s.m != nil {
		dataDir = strings.TrimSpace(s.m.dir)
	}
	if dataDir != "" {
		if rc, err := recon.LoadConfig(dataDir); err == nil && strings.TrimSpace(rc.AssetX.EnvFile) != "" {
			kv := parseDotEnvKeyValues(rc.AssetX.EnvFile)
			if b := strings.TrimRight(strings.TrimSpace(kv["ASSETX_BASE"]), "/"); b != "" {
				cfg.BaseURL = b
			}
			if t := strings.TrimSpace(kv["ASSETX_TOKEN"]); t != "" {
				cfg.Token = t
				cfg.Source = "recon_env"
			}
		}
	}

	// 2. Process env fallback if still unset.
	if cfg.Token == "" {
		if b := strings.TrimRight(strings.TrimSpace(os.Getenv("ASSETX_BASE")), "/"); b != "" {
			cfg.BaseURL = b
		}
		if t := strings.TrimSpace(os.Getenv("ASSETX_TOKEN")); t != "" {
			cfg.Token = t
			cfg.Source = "env"
		}
	}

	// 3. Explicit DB settings override (saved from /function/sync UI).
	if s.m != nil && s.m.pg != nil {
		if b, _, err := s.m.pg.GetSetting(assetXSettingBaseURL); err == nil {
			if b = strings.TrimRight(strings.TrimSpace(b), "/"); b != "" {
				cfg.BaseURL = b
				if cfg.Source == "default" {
					cfg.Source = "settings"
				}
			}
		}
		if t, _, err := s.m.pg.GetSetting(assetXSettingToken); err == nil {
			if t = strings.TrimSpace(t); t != "" {
				cfg.Token = t
				cfg.Source = "settings"
			}
		}
	}

	return cfg
}

func assetXHTTPGet(ctx context.Context, cfg assetXConfig, apiPath string, query url.Values) ([]byte, int, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, 0, errors.New("未配置 AssetX 服务地址")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, 0, errors.New("未配置 AssetX Token（请填写 xai_ 开头的只读 Token）")
	}
	u := strings.TrimRight(cfg.BaseURL, "/") + apiPath
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return body, resp.StatusCode, fmt.Errorf("AssetX HTTP %d: %s", resp.StatusCode, msg)
	}
	return body, resp.StatusCode, nil
}

// ---------- GET /api/sync/assetx/status ----------

func (s *Server) syncAssetXStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	cfg := s.resolveAssetXConfig()
	resp := map[string]any{
		"configured": cfg.BaseURL != "" && cfg.Token != "",
		"reachable":  false,
		"url":        cfg.BaseURL,
		"source":     cfg.Source,
		"scopes":     []string{},
	}
	if cfg.BaseURL != "" && cfg.Token != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		body, _, err := assetXHTTPGet(ctx, cfg, "/api/ai/v1/me", nil)
		if err != nil {
			resp["error"] = err.Error()
		} else {
			var me struct {
				User struct {
					Username string `json:"username"`
					Role     string `json:"role"`
				} `json:"user"`
				Token struct {
					Name      string   `json:"name"`
					Scopes    []string `json:"scopes"`
					ExpiresAt string   `json:"expires_at"`
				} `json:"token"`
			}
			if json.Unmarshal(body, &me) == nil {
				resp["reachable"] = true
				resp["username"] = me.User.Username
				resp["role"] = me.User.Role
				resp["token_name"] = me.Token.Name
				if me.Token.Scopes != nil {
					resp["scopes"] = me.Token.Scopes
				}
				resp["expires_at"] = me.Token.ExpiresAt
			}
		}
	}
	writeJSON(w, 200, resp)
}

// ---------- POST /api/sync/assetx/datasource ----------

func (s *Server) syncAssetXDatasource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(body.URL), "/")
	if baseURL == "" {
		baseURL = assetXDefaultBaseURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeErr(w, 400, "服务地址必须是合法的 http/https URL（例如 https://x.bai.edu.kg）")
		return
	}
	if err := pg.SetSetting(assetXSettingBaseURL, baseURL); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tok := strings.TrimSpace(body.Token); tok != "" {
		if err := pg.SetSetting(assetXSettingToken, tok); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	cfg := s.resolveAssetXConfig()
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"url":        cfg.BaseURL,
		"configured": cfg.BaseURL != "" && cfg.Token != "",
		"source":     cfg.Source,
	})
}

// ---------- GET /api/sync/assetx/vendors | scopes | tasks ----------

func (s *Server) syncAssetXProxyList(endpoint string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.pg(w) == nil {
			return
		}
		cfg := s.resolveAssetXConfig()
		q := url.Values{}
		q.Set("page", strconv.Itoa(queryInt(r, "page", 1)))
		size := queryInt(r, "size", 50)
		if size > 200 {
			size = 200
		}
		q.Set("size", strconv.Itoa(size))
		if search := strings.TrimSpace(r.URL.Query().Get("search")); search != "" {
			q.Set("q", search)
		} else if rawQ := strings.TrimSpace(r.URL.Query().Get("q")); rawQ != "" {
			q.Set("q", rawQ)
		}
		if vid := strings.TrimSpace(r.URL.Query().Get("vendor_id")); vid != "" {
			q.Set("vendor_id", vid)
		}
		if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
			q.Set("status", st)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		body, _, err := assetXHTTPGet(ctx, cfg, endpoint, q)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write(body)
	}
}

// ---------- POST /api/sync/assetx/sync ----------

type assetXSyncReq struct {
	Dimension     string   `json:"dimension"` // "vendor" | "scope" | "task" | "query"
	Targets       []string `json:"targets"`   // numeric IDs as strings
	TargetNames   map[string]string `json:"target_names,omitempty"`
	Query         string   `json:"query,omitempty"`
	AssetTypes    []string `json:"asset_types,omitempty"` // web | subdomain | service | ip | app
	CreateCompany bool     `json:"create_company"`
	MaxPerTarget  int      `json:"max_per_target,omitempty"`
}

type assetXItem struct {
	ID         int64    `json:"id"`
	Type       string   `json:"type"`
	Host       string   `json:"host"`
	Domain     string   `json:"domain"`
	IP         string   `json:"ip"`
	Port       int      `json:"port"`
	Protocol   string   `json:"protocol"`
	URL        string   `json:"url"`
	Title      string   `json:"title"`
	StatusCode int      `json:"status_code"`
	Server     string   `json:"server"`
	Frameworks any      `json:"frameworks"`
	CNAME      string   `json:"cname"`
	ICP        string   `json:"icp"`
	Risk       string   `json:"risk"`
	Tags       []string `json:"tags"`
	Source     string   `json:"source"`
	VendorName string   `json:"vendor_name"`
	ScopeDom   string   `json:"scope_domain"`
}

func extractStringSlice(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []any:
		var out []string
		for _, el := range x {
			if s, ok := el.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}

func (s *Server) syncAssetXRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as := s.assetStore()
	cs := s.companyStore()
	if as == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req assetXSyncReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	switch req.Dimension {
	case "vendor", "scope", "task":
		if len(req.Targets) == 0 {
			writeErr(w, 400, "请至少选择一个同步目标")
			return
		}
	case "query":
		if strings.TrimSpace(req.Query) == "" {
			writeErr(w, 400, "query 模式下检索语句不能为空")
			return
		}
		req.Targets = []string{"query"}
	default:
		writeErr(w, 400, "dimension 必须是 vendor、scope、task 或 query")
		return
	}

	limit := req.MaxPerTarget
	if limit <= 0 {
		limit = assetXSyncDefaultLimit
	}
	if limit > assetXSyncHardCap {
		limit = assetXSyncHardCap
	}

	// Build allowed type filter set (empty = ingest all supported types).
	allowedTypes := map[string]bool{}
	for _, t := range req.AssetTypes {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "web":
			allowedTypes["web"] = true
		case "subdomain":
			allowedTypes["subdomain"] = true
			allowedTypes["domain"] = true
		case "service":
			allowedTypes["service"] = true
			allowedTypes["port"] = true
		case "ip":
			allowedTypes["ip"] = true
		case "app":
			allowedTypes["app"] = true
			allowedTypes["miniapp"] = true
			allowedTypes["wechat"] = true
		}
	}

	cfg := s.resolveAssetXConfig()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	synced := map[string]int{"subdomain": 0, "service": 0, "ip": 0, "app": 0}
	var companies []string
	seenCompany := map[string]bool{}
	var warnings, errs []string
	madeCompany := false

	addCompanyScope := func(name string, roots []string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		cid, cerr := cs.UpsertByName(name)
		if cerr != nil {
			warnings = append(warnings, fmt.Sprintf("公司 %s 创建失败: %v", name, cerr))
			return
		}
		if !seenCompany[name] {
			seenCompany[name] = true
			companies = append(companies, name)
		}
		madeCompany = true
		if len(roots) > 0 {
			cs.AddScope(cid, dedupNonEmpty(roots), "assetx:"+name)
		}
	}

	for _, target := range req.Targets {
		baseQuery := url.Values{}
		if q := strings.TrimSpace(req.Query); q != "" {
			baseQuery.Set("q", q)
		}
		switch req.Dimension {
		case "vendor":
			baseQuery.Set("vendor_id", target)
			if req.CreateCompany {
				vName := strings.TrimSpace(req.TargetNames[target])
				roots := s.fetchAssetXVendorScopes(ctx, cfg, target)
				if vName != "" {
					addCompanyScope(vName, roots)
				}
			}
		case "scope":
			baseQuery.Set("scope_id", target)
		case "task":
			baseQuery.Set("task_id", target)
		}

		items, truncated, ferr := s.fetchAssetXAssets(ctx, cfg, baseQuery, limit)
		if ferr != nil {
			errs = append(errs, fmt.Sprintf("%s(%s) 拉取失败: %v", req.Dimension, target, ferr))
			continue
		}
		if truncated {
			warnings = append(warnings, fmt.Sprintf("%s(%s) 达到单目标 %d 条上限，已截断", req.Dimension, target, limit))
		}

		var observedRoots []string
		observedVendor := strings.TrimSpace(req.TargetNames[target])
		for _, item := range items {
			if req.CreateCompany && req.Dimension != "task" {
				if item.VendorName != "" && observedVendor == "" {
					observedVendor = item.VendorName
				}
				if item.ScopeDom != "" {
					observedRoots = append(observedRoots, item.ScopeDom)
				}
			}
			itType := strings.ToLower(strings.TrimSpace(item.Type))
			if len(allowedTypes) > 0 && !allowedTypes[itType] {
				continue
			}
			if e := s.ingestAssetXItem(as, item, synced); e != "" {
				errs = append(errs, e)
			}
		}
		if req.CreateCompany && req.Dimension == "scope" && observedVendor != "" {
			addCompanyScope(observedVendor, observedRoots)
		} else if req.CreateCompany && req.Dimension == "vendor" && observedVendor != "" && len(observedRoots) > 0 {
			addCompanyScope(observedVendor, observedRoots)
		}
	}

	if madeCompany {
		_ = cs.RecomputeAttribution()
	}

	writeJSON(w, 200, map[string]any{
		"synced":    synced,
		"companies": companies,
		"warnings":  warnings,
		"errors":    errs,
	})
}

func (s *Server) fetchAssetXVendorScopes(ctx context.Context, cfg assetXConfig, vendorID string) []string {
	q := url.Values{}
	q.Set("vendor_id", vendorID)
	q.Set("page", "1")
	q.Set("size", "200")
	body, _, err := assetXHTTPGet(ctx, cfg, "/api/ai/v1/scopes", q)
	if err != nil {
		return nil
	}
	var env struct {
		Items []struct {
			Domain string `json:"domain"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &env) != nil {
		return nil
	}
	var roots []string
	for _, it := range env.Items {
		if d := strings.TrimSpace(it.Domain); d != "" {
			roots = append(roots, d)
		}
	}
	return roots
}

func (s *Server) fetchAssetXAssets(ctx context.Context, cfg assetXConfig, baseQuery url.Values, limit int) ([]assetXItem, bool, error) {
	var all []assetXItem
	truncated := false
	const pageSize = 200
	for page := 1; ; page++ {
		q := url.Values{}
		for k, vals := range baseQuery {
			for _, v := range vals {
				q.Add(k, v)
			}
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("size", strconv.Itoa(pageSize))
		body, _, err := assetXHTTPGet(ctx, cfg, "/api/ai/v1/assets", q)
		if err != nil {
			return all, truncated, err
		}
		var env struct {
			Items   []assetXItem `json:"items"`
			HasMore bool         `json:"has_more"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return all, truncated, fmt.Errorf("解析资产列表失败: %w", err)
		}
		if len(env.Items) == 0 {
			break
		}
		all = append(all, env.Items...)
		if len(all) >= limit {
			all = all[:limit]
			truncated = true
			break
		}
		if !env.HasMore || len(env.Items) < pageSize {
			break
		}
	}
	return all, truncated, nil
}

func (s *Server) ingestAssetXItem(as *db.AssetStore, it assetXItem, synced map[string]int) string {
	kind := strings.ToLower(strings.TrimSpace(it.Type))
	host := strings.TrimSpace(it.Host)
	ip := strings.TrimSpace(it.IP)
	rawURL := strings.TrimSpace(it.URL)

	switch kind {
	case "app", "miniapp", "wechat":
		name := defaultString(strings.TrimSpace(it.Title), host)
		if name == "" {
			return ""
		}
		if _, err := as.UpsertApp(db.UpsertAppReq{
			Name:        name,
			Category:    kind,
			Description: defaultString(rawURL, strings.TrimSpace(it.Source)),
			ICP:         strings.TrimSpace(it.ICP),
		}); err != nil {
			return "app " + name + ": " + err.Error()
		}
		synced["app"]++
		return ""

	case "ip":
		targetIP := defaultString(ip, host)
		if targetIP == "" {
			return ""
		}
		var bound []string
		if d := strings.TrimSpace(it.Domain); d != "" && net.ParseIP(d) == nil {
			bound = append(bound, d)
		}
		if host != "" && host != targetIP && net.ParseIP(host) == nil {
			bound = append(bound, host)
		}
		if _, err := as.UpsertIP(db.UpsertIPReq{IP: targetIP, BoundDomains: dedupNonEmpty(bound)}); err != nil {
			return "ip " + targetIP + ": " + err.Error()
		}
		synced["ip"]++
		return ""

	case "subdomain", "domain":
		dom := defaultString(host, strings.TrimSpace(it.Domain))
		if dom == "" {
			return ""
		}
		var vals []string
		recType := ""
		if c := strings.TrimSpace(it.CNAME); c != "" {
			recType = "CNAME"
			vals = append(vals, c)
		} else if ip != "" {
			recType = "A"
			vals = append(vals, ip)
		}
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: dom, RecordType: recType, RecordValue: vals}); err != nil {
			return "subdomain " + dom + ": " + err.Error()
		}
		synced["subdomain"]++
		if ip != "" {
			if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: []string{dom}}); err == nil {
				synced["ip"]++
			}
		}
		return ""

	default:
		// web / service / port / other
		isHTTP := kind == "web" || strings.HasPrefix(strings.ToLower(rawURL), "http://") || strings.HasPrefix(strings.ToLower(rawURL), "https://") ||
			strings.EqualFold(it.Protocol, "http") || strings.EqualFold(it.Protocol, "https")
		if isHTTP {
			targetURL := rawURL
			if targetURL == "" && host != "" {
				scheme := "https"
				if strings.EqualFold(it.Protocol, "http") || it.Port == 80 {
					scheme = "http"
				}
				if it.Port > 0 && it.Port != 80 && it.Port != 443 {
					targetURL = fmt.Sprintf("%s://%s:%d", scheme, host, it.Port)
				} else {
					targetURL = fmt.Sprintf("%s://%s", scheme, host)
				}
			}
			if targetURL == "" {
				return ""
			}
			techs := extractStringSlice(it.Frameworks)
			if srv := strings.TrimSpace(it.Server); srv != "" {
				techs = append(techs, srv)
			}
			var statusPtr *int
			if it.StatusCode > 0 {
				sc := it.StatusCode
				statusPtr = &sc
			}
			if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL:          targetURL,
				Technologies: dedupNonEmpty(techs),
				StatusCode:   statusPtr,
				PageTitle:    strings.TrimSpace(it.Title),
				IP:           ip,
			}); err != nil {
				return "service " + targetURL + ": " + err.Error()
			}
			synced["service"]++
			if host != "" && net.ParseIP(host) == nil {
				if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host}); err == nil {
					synced["subdomain"]++
				}
			}
			if ip != "" {
				var bound []string
				if host != "" && net.ParseIP(host) == nil {
					bound = []string{host}
				}
				if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: bound}); err == nil {
					synced["ip"]++
				}
			}
			return ""
		}

		// Non-HTTP network service / port
		if ip != "" || host != "" {
			if _, err := as.UpsertOtherService(db.UpsertOtherServiceReq{
				Domain:      host,
				IP:          ip,
				Port:        it.Port,
				ServiceName: defaultString(strings.TrimSpace(it.Protocol), kind),
			}); err != nil {
				return fmt.Sprintf("service %s:%d: %v", defaultString(host, ip), it.Port, err)
			}
			synced["service"]++
		}
		return ""
	}
}

// queryInt reads an int query param with a default fallback.
func queryInt(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}
