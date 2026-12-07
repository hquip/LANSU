package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/mihomo"
	"lansu/proxyprobe"
	"lansu/traffic"
)

const (
	settingProxyMihomoPath = "proxypool_mihomo_path"
	settingMihomoMirrors   = "proxypool_mihomo_mirrors"
	settingProxyLocalPorts = "proxypool_local_ports"
)

var defaultLocalProxyPorts = []int{7890, 7891, 7897, 7898, 7899, 1080, 10808, 10809, 2080, 8889, 9090}

type localProxyCandidate struct {
	URL       string `json:"url"`
	Port      int    `json:"port"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Error     string `json:"error,omitempty"`
	Source    string `json:"source"`
}

func (s *Server) settingValueOr(key, fallback string) string {
	if s.m == nil || s.m.pg == nil {
		return fallback
	}
	if v, ok, err := s.m.pg.GetSetting(key); err == nil && ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

func (s *Server) proxyLoopsToRecorder(rawURL string) bool {
	if s.m == nil || s.m.traffic == nil {
		return false
	}
	rec := strings.TrimSpace(s.m.traffic.ProxyAddr())
	if rec == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	ru, err := url.Parse(rec)
	if err != nil {
		return false
	}
	if u.Port() == "" || u.Port() != ru.Port() {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// upsertManagedPoolProxy inserts or updates a named proxy entry (such as
// mihomo-local or ssh-jump) inside LANSU's proxy pool and optionally activates it.
func (s *Server) upsertManagedPoolProxy(name, rawURL, remark string, activate bool) (string, error) {
	u, err := traffic.ValidateProxyURL(rawURL)
	if err != nil {
		return "", err
	}
	normURL := u.String()
	entries := s.m.proxyPoolEntries()
	active := s.m.proxyPoolActiveID()
	targetID := ""
	for i := range entries {
		if (name != "" && entries[i].Name == name) || proxyURLKeyRaw(entries[i].RawURL) == proxyURLKey(u) {
			entries[i].RawURL = normURL
			entries[i].URL = maskSecrets(normURL)
			if name != "" {
				entries[i].Name = name
			}
			if remark != "" {
				entries[i].Remark = remark
			}
			entries[i].Enabled = true
			entries[i].ConsecutiveFailures = 0
			entries[i].LastError = ""
			entries[i].Health = "unknown"
			targetID = entries[i].ID
			break
		}
	}
	if targetID == "" {
		targetID = fmt.Sprintf("proxy-%d", time.Now().UnixNano())
		entries = append(entries, proxyPoolEntry{
			ProxyPoolEntry: ProxyPoolEntry{
				ID:      targetID,
				URL:     maskSecrets(normURL),
				Name:    name,
				Remark:  remark,
				Enabled: true,
				Health:  "unknown",
			},
			RawURL: normURL,
		})
	}
	if activate {
		active = targetID
	}
	if err := s.m.setProxyPoolEntries(entries, active); err != nil {
		return "", err
	}
	if activate {
		_ = s.m.activateProxyID(targetID, "managed:"+name)
	}
	return targetID, nil
}

func (s *Server) removeManagedPoolProxy(name, rawURL string) (int, error) {
	entries := s.m.proxyPoolEntries()
	active := s.m.proxyPoolActiveID()
	key := ""
	if rawURL != "" {
		key = proxyURLKeyRaw(rawURL)
	}
	kept := make([]proxyPoolEntry, 0, len(entries))
	removed := 0
	for _, e := range entries {
		if (name != "" && e.Name == name) || (key != "" && proxyURLKeyRaw(e.RawURL) == key) {
			removed++
			if active == e.ID {
				active = ""
			}
			continue
		}
		kept = append(kept, e)
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, s.m.setProxyPoolEntries(kept, active)
}

func (s *Server) proxyPoolMihomoStatus(w http.ResponseWriter, r *http.Request) {
	if s.mihomo == nil {
		writeErr(w, 503, "mihomo 管理器未初始化")
		return
	}
	st := s.mihomo.Status()
	configured := s.settingValueOr(settingProxyMihomoPath, "")
	if configured != "" {
		if info, err := os.Stat(configured); err == nil && info.Mode().IsRegular() {
			st.Installed = true
			st.Binary = configured
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"status": st,
		"path":   configured,
	})
}

func (s *Server) proxyPoolMihomoInstall(w http.ResponseWriter, r *http.Request) {
	if s.mihomo == nil {
		writeErr(w, 503, "mihomo 管理器未初始化")
		return
	}
	var req struct {
		Proxy  string `json:"proxy"`
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
		Path   string `json:"path"`
	}
	_ = decode(r, &req)
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		proxy = s.settingValueOr(settingHostInstallProxy, s.settingValueOr(settingGlobalProxy, ""))
	}
	installCtx, cancelInstall := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Minute)
	defer cancelInstall()
	var res mihomo.InstallResult
	var err error
	switch {
	case strings.TrimSpace(req.Path) != "":
		res, err = s.mihomo.InstallFromFile(req.Path)
	case strings.TrimSpace(req.URL) != "":
		res, err = s.mihomo.InstallFromURL(installCtx, req.URL, req.SHA256, proxy)
	default:
		mirrors := mihomo.ParseMirrors(s.settingValueOr(settingMihomoMirrors, strings.Join(mihomo.DefaultMirrors, ",")))
		res, err = s.mihomo.Install(installCtx, proxy, mirrors)
	}
	if err != nil {
		writeErr(w, 502, "安装 mihomo 失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "install": res})
}

func (s *Server) proxyPoolMihomoStart(w http.ResponseWriter, r *http.Request) {
	if s.mihomo == nil {
		writeErr(w, 503, "mihomo 管理器未初始化")
		return
	}
	var req struct {
		YAML     string   `json:"yaml"`
		URL      string   `json:"url"`
		Port     int      `json:"port"`
		Binary   string   `json:"binary"`
		Outbound string   `json:"outbound"`
		Mode     string   `json:"mode"`
		Nodes    []string `json:"nodes"`
		Use      *bool    `json:"use"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	yamlText := strings.TrimSpace(req.YAML)
	if yamlText == "" && strings.TrimSpace(req.URL) != "" {
		body, _, err := fetchSubscriptionBody(r.Context(), req.URL)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		yamlText = string(body)
	}
	if yamlText == "" {
		writeErr(w, 400, "yaml 或 url 至少提供一个")
		return
	}
	binary := strings.TrimSpace(req.Binary)
	if binary == "" {
		binary = s.settingValueOr(settingProxyMihomoPath, "")
	}
	st, err := s.mihomo.Start(r.Context(), yamlText, binary, req.Port, mihomo.StartOptions{
		Preferred: req.Outbound,
		Mode:      req.Mode,
		Nodes:     req.Nodes,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	use := true
	if req.Use != nil {
		use = *req.Use
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", st.Port)
	if s.proxyLoopsToRecorder(proxyURL) {
		_ = s.mihomo.Stop()
		writeErr(w, http.StatusConflict, "mihomo 端口与录制代理冲突，请换一个 mixed-port 后重试")
		return
	}
	added := false
	if use && st.Port > 0 {
		if _, err := s.upsertManagedPoolProxy("mihomo-local", proxyURL, "Clash/mihomo 内核出口", true); err != nil {
			writeErr(w, 500, "mihomo 已启动但写入代理池失败: "+err.Error())
			return
		}
		added = true
	}
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"status": st,
		"proxy":  proxyURL,
		"added":  added,
	})
}

func (s *Server) proxyPoolMihomoDelays(w http.ResponseWriter, r *http.Request) {
	if s.mihomo == nil {
		writeErr(w, 503, "mihomo 管理器未初始化")
		return
	}
	var req struct {
		Names      []string `json:"names"`
		Target     string   `json:"target"`
		TimeoutSec int      `json:"timeout_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if len(req.Names) > mihomo.MaxDelayNodes {
		writeErr(w, 400, fmt.Sprintf("一次最多测速 %d 个节点（当前 %d）", mihomo.MaxDelayNodes, len(req.Names)))
		return
	}
	timeout := mihomo.NormalizeDelayTimeout(time.Duration(req.TimeoutSec) * time.Second)
	budget := 5 * time.Minute
	if n := len(req.Names); n > 0 {
		rounds := (n + mihomo.DelayConcurrency - 1) / mihomo.DelayConcurrency
		budget = time.Duration(rounds)*(timeout+3*time.Second) + 30*time.Second
		if budget > 10*time.Minute {
			budget = 10 * time.Minute
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	results, err := s.mihomo.Delay(ctx, req.Names, req.Target, timeout)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"target":  req.Target,
		"results": results,
	})
}

func (s *Server) proxyPoolMihomoStop(w http.ResponseWriter, r *http.Request) {
	if s.mihomo == nil {
		writeErr(w, 503, "mihomo 管理器未初始化")
		return
	}
	st := s.mihomo.Status()
	if err := s.mihomo.Stop(); err != nil {
		writeErr(w, 500, "停止 mihomo 失败: "+err.Error())
		return
	}
	proxyURL := ""
	if st.Port > 0 {
		proxyURL = fmt.Sprintf("http://127.0.0.1:%d", st.Port)
	}
	removed, err := s.removeManagedPoolProxy("mihomo-local", proxyURL)
	if err != nil {
		writeErr(w, 500, "mihomo 已停止但更新代理池失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "removed": removed})
}

func (s *Server) proxyPoolDetectLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ports  []int  `json:"ports"`
		Apply  bool   `json:"apply"`
		Target string `json:"target"`
	}
	_ = decode(r, &req)

	seen := map[int]bool{}
	var ports []int
	addPort := func(p int) {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	for _, p := range req.Ports {
		addPort(p)
	}
	if custom := s.settingValueOr(settingProxyLocalPorts, ""); custom != "" {
		for _, part := range strings.Split(custom, ",") {
			if p, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
				addPort(p)
			}
		}
	}
	for _, p := range defaultLocalProxyPorts {
		addPort(p)
	}

	probeTarget := strings.TrimSpace(req.Target)
	if probeTarget == "" {
		probeTarget = "http://www.gstatic.com/generate_204"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	cands := make([]localProxyCandidate, len(ports))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(idx, port int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
			cand := localProxyCandidate{URL: proxyURL, Port: port, Source: "local-port"}
			if s.proxyLoopsToRecorder(proxyURL) {
				cand.Error = "录制代理自身端口，已跳过"
				cands[idx] = cand
				return
			}
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 400*time.Millisecond)
			if err != nil {
				cand.Error = "端口未监听"
				cands[idx] = cand
				return
			}
			_ = conn.Close()
			res := proxyprobe.Probe(ctx, proxyURL, probeTarget, "https://api.ipify.org")
			cand.OK = res.OK
			cand.LatencyMS = res.LatencyMS
			cand.ExitIP = res.ExitIP
			cand.Error = res.Error
			cands[idx] = cand
		}(i, p)
	}
	wg.Wait()

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].OK != cands[j].OK {
			return cands[i].OK
		}
		return cands[i].LatencyMS < cands[j].LatencyMS
	})

	added := 0
	if req.Apply {
		for _, c := range cands {
			if !c.OK {
				continue
			}
			if _, err := s.upsertManagedPoolProxy(fmt.Sprintf("local-proxy-%d", c.Port), c.URL, "本机自动探测", added == 0); err == nil {
				added++
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"candidates": cands,
		"added":      added,
	})
}
