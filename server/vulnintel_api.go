// 漏洞情报 API：状态与配置、手动同步/中断、连通性诊断与快速检索。
package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lansu/traffic"
	"lansu/vulnintel"
)

type vulnintelConfigDTO struct {
	Enabled        bool   `json:"enabled"`
	NvdAPIKey      string `json:"nvd_api_key"`
	NvdKeySet      bool   `json:"nvd_key_set"`
	GitHubToken    string `json:"github_token"`
	GitHubSet      bool   `json:"github_token_set"`
	Proxy          string `json:"proxy"`
	PocEnabled     bool   `json:"poc_enabled"`
	EPSSEnabled    bool   `json:"epss_enabled"`
	BackfillDays   int    `json:"backfill_days"`
	MaxRuntimeMin  int    `json:"max_runtime_minutes"`
	MaintenanceURL string `json:"maintenance_proxy"`
}

func (s *Server) vulnintelConfigForWrite() vulnintelConfigDTO {
	pg := s.m.pg
	return vulnintelConfigDTO{
		Enabled:        s.m.vulnIntelAutoSyncEnabled(),
		NvdAPIKey:      strings.TrimSpace(settingString(pg, settingNvdApiKey)),
		GitHubToken:    strings.TrimSpace(settingString(pg, settingVulnIntelGitHubToken)),
		Proxy:          strings.TrimSpace(settingString(pg, settingVulnIntelProxy)),
		PocEnabled:     pg.GetBool(settingVulnIntelPocEnabled, false),
		EPSSEnabled:    pg.GetBool(settingVulnIntelEPSSEnabled, false),
		BackfillDays:   intSetting(pg, settingVulnIntelBackfillDays, 0),
		MaxRuntimeMin:  intSetting(pg, settingVulnIntelMaxRuntimeMin, defaultVulnIntelMaxRuntimeMin),
		MaintenanceURL: s.m.maintenanceProxy(),
	}
}

func (s *Server) vulnintelStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	m := s.m
	if m == nil || m.vulnintel == nil {
		writeErr(w, 503, "漏洞情报库未初始化")
		return
	}
	st := m.vulnintel.StatusSnapshot(r.Context())
	st["nuclei_templates_dir"] = m.nucleiDir

	if raw, ok := st["sources"].([]vulnintel.SyncState); ok {
		rows := make([]map[string]any, 0, len(raw))
		for _, src := range raw {
			rows = append(rows, map[string]any{
				"source":       src.Source,
				"last_sync_at": src.LastSyncAt,
				"cursor":       src.Cursor,
				"total_synced": src.TotalSynced,
				"last_error":   src.LastError,
				"enabled":      src.Enabled,
				"error_hint":   vulnIntelErrorHint(src.LastError),
				"ok":           src.LastError == "" && src.LastSyncAt != nil,
			})
		}
		st["sources"] = rows
	}

	cfg := s.vulnintelConfigForWrite()
	st["enabled"] = cfg.Enabled
	cfg.NvdAPIKey = maskSecret(cfg.NvdAPIKey)
	cfg.GitHubToken = maskSecret(cfg.GitHubToken)
	cfg.NvdKeySet = settingString(pg, settingNvdApiKey) != ""
	cfg.GitHubSet = settingString(pg, settingVulnIntelGitHubToken) != ""
	st["config"] = cfg
	running, startedAt := m.VulnIntelSyncState()
	st["sync_running"] = running
	st["sync_started_at"] = startedAt
	st["sync_phase"] = m.SyncPhase()
	if cfg.Enabled {
		st["next_tick_hint"] = "定时同步每 6 小时一轮（启动后约 90 秒跑第一轮）"
	} else {
		st["next_tick_hint"] = "定时同步已关闭（默认关闭），仍可手动同步"
	}
	st["nuclei"] = nucleiTemplatesStatus(m.nucleiDir)
	writeJSON(w, 200, st)
}

func maskSecret(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return "••••••••" + v[len(v)-4:]
}

type nucleiTemplatesDTO struct {
	Dir       string `json:"dir"`
	Exists    bool   `json:"exists"`
	IsGit     bool   `json:"is_git"`
	Templates int    `json:"templates"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Hint      string `json:"hint"`
}

func nucleiTemplatesStatus(dir string) nucleiTemplatesDTO {
	out := nucleiTemplatesDTO{Dir: dir}
	if dir == "" {
		out.Hint = "模板目录未配置"
		return out
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		out.Hint = "模板树尚未克隆：点上方「立即同步」拉取（失败时看同步日志里的代理问题）"
		return out
	}
	out.Exists = true
	_, err = os.Stat(filepath.Join(dir, ".git"))
	out.IsGit = err == nil
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".yaml") {
			out.Templates++
		}
		return nil
	})
	if out.IsGit {
		if fi, err := os.Stat(filepath.Join(dir, ".git", "FETCH_HEAD")); err == nil {
			out.UpdatedAt = fi.ModTime().Format(time.RFC3339)
		} else if fi, err := os.Stat(filepath.Join(dir, ".git", "index")); err == nil {
			out.UpdatedAt = fi.ModTime().Format(time.RFC3339)
		}
	}
	if out.Templates == 0 {
		out.Hint = "目录存在但没有 yaml 模板——克隆未完成或被中断，删除该目录后点「立即同步」重来"
	} else {
		out.Hint = fmt.Sprintf("已就绪：%d 个模板", out.Templates)
	}
	return out
}

func (s *Server) vulnintelSaveConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled       *bool   `json:"enabled"`
		NvdAPIKey     *string `json:"nvd_api_key"`
		GitHubToken   *string `json:"github_token"`
		Proxy         *string `json:"proxy"`
		PocEnabled    *bool   `json:"poc_enabled"`
		EPSSEnabled   *bool   `json:"epss_enabled"`
		BackfillDays  *int    `json:"backfill_days"`
		MaxRuntimeMin *int    `json:"max_runtime_minutes"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enabled != nil {
		if err := pg.SetBool(settingVulnIntelOn, *req.Enabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	setSecret := func(key string, val *string) error {
		if val == nil {
			return nil
		}
		v := strings.TrimSpace(*val)
		if v == "-" {
			return pg.SetSetting(key, "")
		}
		if v == "" {
			return nil
		}
		return pg.SetSetting(key, v)
	}
	if err := setSecret(settingNvdApiKey, req.NvdAPIKey); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := setSecret(settingVulnIntelGitHubToken, req.GitHubToken); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Proxy != nil {
		p := strings.TrimSpace(*req.Proxy)
		if p != "" {
			if _, err := traffic.ValidateProxyURL(p); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if err := pg.SetSetting(settingVulnIntelProxy, p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PocEnabled != nil {
		if err := pg.SetBool(settingVulnIntelPocEnabled, *req.PocEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.EPSSEnabled != nil {
		if err := pg.SetBool(settingVulnIntelEPSSEnabled, *req.EPSSEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.BackfillDays != nil {
		d := *req.BackfillDays
		if d < 0 {
			d = 0
		}
		if err := pg.SetSetting(settingVulnIntelBackfillDays, fmt.Sprintf("%d", d)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.MaxRuntimeMin != nil {
		mn := *req.MaxRuntimeMin
		if mn < 5 {
			mn = 5
		}
		if err := pg.SetSetting(settingVulnIntelMaxRuntimeMin, fmt.Sprintf("%d", mn)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) vulnintelSyncNow(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if !s.m.SyncVulnIntelNow() {
		writeErr(w, 409, "已有一轮同步在进行中（可点「中断」后再发起）")
		return
	}
	writeJSON(w, 200, map[string]any{"accepted": true})
}

func (s *Server) vulnintelSyncCancel(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if !s.m.CancelVulnIntelSync() {
		writeErr(w, 409, "当前没有在跑的同步轮")
		return
	}
	writeJSON(w, 200, map[string]any{"cancelling": true})
}

func (s *Server) vulnintelSearch(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if s.m == nil || s.m.vulnintel == nil {
		writeErr(w, 503, "漏洞情报库未初始化")
		return
	}
	q := r.URL.Query()
	product := strings.TrimSpace(q.Get("product"))
	if product == "" {
		product = strings.TrimSpace(q.Get("q"))
	}
	vendor := strings.TrimSpace(q.Get("vendor"))
	version := strings.TrimSpace(q.Get("version"))
	kevOnly := strings.EqualFold(strings.TrimSpace(q.Get("kev")), "true") || strings.TrimSpace(q.Get("kev")) == "1"
	limit, _ := strconv.Atoi(q.Get("limit"))
	if strings.HasPrefix(strings.ToUpper(product), "CVE-") {
		d, err := s.m.vulnintel.GetVuln(r.Context(), product)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		hits := []vulnintel.VulnHit{}
		if d != nil && (!kevOnly || d.KEV) {
			matched := make([]string, 0, len(d.VersionRanges))
			for _, vr := range d.VersionRanges {
				matched = append(matched, vr.Vendor+"/"+vr.Product)
			}
			hits = append(hits, vulnintel.VulnHit{
				CVEID:          d.CVEID,
				Severity:       d.Severity,
				Score:          d.Score,
				EPSS:           d.EPSS,
				EPSSPercentile: d.EPSSPercentile,
				EPSSDate:       d.EPSSDate,
				KEV:            d.KEV,
				Published:      d.Published,
				Title:          d.Title,
				Matched:        matched,
				Source:         d.Source,
				Cwes:           d.Cwes,
			})
		}
		writeJSON(w, 200, map[string]any{"count": len(hits), "vulnerabilities": hits})
		return
	}
	if kevOnly {
		hits, err := s.m.vulnintel.SearchKEV(r.Context(), product, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"count": len(hits), "vulnerabilities": hits})
		return
	}
	if product == "" {
		days, _ := strconv.Atoi(q.Get("days"))
		hits, err := s.m.vulnintel.SearchRecentCritical(r.Context(), days, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"count": len(hits), "recent": hits})
		return
	}
	hits, err := s.m.vulnintel.SearchVulns(r.Context(), vendor, product, version, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(hits), "vulnerabilities": hits})
}

type probeResult struct {
	Source    string `json:"source"`
	Target    string `json:"target"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
	Hint      string `json:"hint,omitempty"`
	ProxyUsed string `json:"proxy_used,omitempty"`
}

func (s *Server) vulnintelProbe(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Proxy *string `json:"proxy"`
	}
	_ = decode(r, &req)
	proxy := s.m.vulnIntelProxy()
	if req.Proxy != nil && strings.TrimSpace(*req.Proxy) != "" {
		proxy = strings.TrimSpace(*req.Proxy)
	}
	client, err := vulnintel.NewNvdClient("", proxy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	checks := []struct{ source, target string }{
		{"nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1"},
		{"kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
		{"github", "https://api.github.com/rate_limit"},
		{"ghsa", "https://api.github.com/advisories?per_page=1"},
		{"epss", defaultEPSSProbeURL},
	}
	results := make([]probeResult, 0, len(checks)+1)
	for _, c := range checks {
		results = append(results, probeURL(r.Context(), client.HTTP, c.source, c.target, proxy))
	}
	tplTarget := "https://github.com/projectdiscovery/nuclei-templates.git/info/refs?service=git-upload-pack"
	results = append(results, probeURL(r.Context(), client.HTTP, "nuclei_templates", tplTarget, proxy))

	writeJSON(w, 200, map[string]any{
		"proxy":     proxy,
		"effective": proxy == "",
		"results":   results,
	})
}

const defaultEPSSProbeURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

func probeURL(ctx context.Context, hc *http.Client, source, target, proxy string) probeResult {
	res := probeResult{Source: source, Target: target, ProxyUsed: proxy}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, target, nil)
	if err != nil {
		res.Error = err.Error()
		res.Hint = vulnIntelErrorHint(res.Error)
		return res
	}
	start := time.Now()
	resp, err := hc.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.Hint = vulnIntelErrorHint(res.Error)
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	res.Status = resp.StatusCode
	res.OK = resp.StatusCode == http.StatusOK
	if !res.OK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	res.Hint = vulnIntelErrorHint(res.Error)
	return res
}

func vulnIntelErrorHint(err string) string {
	e := strings.ToLower(err)
	switch {
	case err == "":
		return ""
	case strings.Contains(e, "proxyconnect") || strings.Contains(e, "socks") ||
		strings.Contains(e, "proxy is unreachable"):
		return "代理连不上：检查代理地址/端口是否可用，或清空「同步代理」改走系统配置里的装机代理。"
	case strings.Contains(e, "no such host") || strings.Contains(e, "dial tcp: lookup"):
		return "DNS 解析失败：直连解析不了该域名（常见于 cisa.gov / github.com）。填写一个能出网的代理即可。"
	case strings.Contains(e, "context deadline") || strings.Contains(e, "client.timeout"):
		return "请求超时：网络慢或代理节点不可用。换一个代理，或增大「单轮上限」让重试有更多时间。"
	case strings.Contains(e, "status 401"):
		return "401 未授权：API Key / Token 无效或过期，重新填一个。"
	case strings.Contains(e, "status 403"):
		return "403 被拒：多为触发了数据源限速（NVD 匿名仅 5 次/30 秒）。填 NVD API Key 或换代理。"
	case strings.Contains(e, "status 404"):
		return "404：数据源路径变了，或代理返回了拦截页。点上方「测试连通性」看是哪一环。"
	case strings.Contains(e, "429") || strings.Contains(e, "rate limit"):
		return "被限速：稍后自动重试（游标会续跑），或配置 NVD API Key / GitHub Token 提升配额。"
	case strings.Contains(e, "x509") || strings.Contains(e, "tls"):
		return "TLS 证书校验失败：多半是代理做了 MITM。用带 CA 的记录代理，或换普通 http 代理。"
	case strings.Contains(e, "i/o timeout"):
		return "连接超时：换代理或稍后重试。"
	default:
		return "看完整错误；先点「测试连通性」区分是网络/代理问题还是数据源问题。"
	}
}
