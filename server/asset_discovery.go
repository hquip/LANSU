package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/recon/discovery"
)

// lookupAssetXForDiscovery bridges the server's configured AssetX datasource
// (https://x.bai.edu.kg or user-configured URL) into recon/discovery so both
// Stage-0 autonomous task collection and the discover_assets tool can pull
// verified vendor scopes & subdomains from AssetX without false vendor mixing.
func (s *Server) lookupAssetXForDiscovery(ctx context.Context, vendor string, domains []string) (*discovery.AssetXVendorHit, error) {
	if s == nil {
		return nil, nil
	}
	cfg := s.resolveAssetXConfig()
	if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.Token) == "" {
		return nil, nil
	}

	hit := &discovery.AssetXVendorHit{}
	rootSet := map[string]bool{}
	subSet := map[string]bool{}
	urlSet := map[string]bool{}

	if v := strings.TrimSpace(vendor); v != "" {
		q := url.Values{}
		q.Set("q", v)
		q.Set("size", "20")
		body, _, err := assetXHTTPGet(ctx, cfg, "/api/ai/v1/vendors", q)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Items []struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			} `json:"items"`
		}
		if json.Unmarshal(body, &resp) != nil || len(resp.Items) == 0 {
			return nil, nil
		}
		// Pick the vendor whose name actually matches the query so unrelated
		// vendors are never pulled in by accident.
		matchedID := int64(0)
		matchedName := ""
		vl := strings.ToLower(v)
		for _, it := range resp.Items {
			nl := strings.ToLower(strings.TrimSpace(it.Name))
			if nl == vl || strings.Contains(nl, vl) || strings.Contains(vl, nl) {
				matchedID = it.ID
				matchedName = strings.TrimSpace(it.Name)
				break
			}
		}
		if matchedID <= 0 {
			return nil, nil
		}
		hit.VendorID = matchedID
		hit.VendorName = matchedName

		for _, r := range s.fetchAssetXVendorScopes(ctx, cfg, strconv.FormatInt(matchedID, 10)) {
			if r = strings.ToLower(strings.TrimSpace(r)); r != "" {
				rootSet[r] = true
			}
		}
		aq := url.Values{}
		aq.Set("vendor_id", strconv.FormatInt(matchedID, 10))
		aq.Set("size", "200")
		if abody, _, aerr := assetXHTTPGet(ctx, cfg, "/api/ai/v1/assets", aq); aerr == nil {
			var aresp struct {
				Items []assetXItem `json:"items"`
			}
			if json.Unmarshal(abody, &aresp) == nil {
				for _, it := range aresp.Items {
					if h := strings.ToLower(strings.TrimSpace(it.Host)); h != "" {
						subSet[h] = true
					}
					if d := strings.ToLower(strings.TrimSpace(it.Domain)); d != "" {
						subSet[d] = true
					}
					if u := strings.TrimSpace(it.URL); u != "" {
						urlSet[u] = true
					}
				}
			}
		}
	} else if len(domains) > 0 {
		capN := len(domains)
		if capN > 5 {
			capN = 5
		}
		for _, dom := range domains[:capN] {
			dom = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dom), "*."))
			if dom == "" {
				continue
			}
			aq := url.Values{}
			aq.Set("q", dom)
			aq.Set("size", "100")
			abody, _, aerr := assetXHTTPGet(ctx, cfg, "/api/ai/v1/assets", aq)
			if aerr != nil {
				continue
			}
			var aresp struct {
				Items []assetXItem `json:"items"`
			}
			if json.Unmarshal(abody, &aresp) != nil {
				continue
			}
			for _, it := range aresp.Items {
				for _, cand := range []string{it.Host, it.Domain} {
					c := strings.ToLower(strings.TrimSpace(cand))
					if c != "" && (c == dom || strings.HasSuffix(c, "."+dom)) {
						subSet[c] = true
					}
				}
			}
		}
	}

	for r := range rootSet {
		hit.RootDomains = append(hit.RootDomains, r)
	}
	for sub := range subSet {
		hit.Subdomains = append(hit.Subdomains, sub)
	}
	for u := range urlSet {
		hit.LiveURLs = append(hit.LiveURLs, u)
	}
	if len(hit.RootDomains) == 0 && len(hit.Subdomains) == 0 && len(hit.LiveURLs) == 0 {
		return nil, nil
	}
	return hit, nil
}

// runAutonomousStage0Discovery runs once at task startup (after Round-0 goal
// decomposition, before workers start) when a task is in ScopeModeAutonomous
// (broad enterprise/SRC request with no operator-fixed domain allowlist). It
// deterministically resolves the vendor's public SRC/VRP scope, collects
// passive subdomains + DNS + live HTTP services, persists them into assets &
// task_scope, and records an observed root fact so Bootstrap workers and the
// Planner immediately start with real live targets.
func (s *Server) runAutonomousStage0Discovery(ctx context.Context, t *Task) {
	if s == nil || t == nil || t.Store == nil || ctx.Err() != nil {
		return
	}
	if agent.ScopeModeFromTask(t.Description, t.Goal) != agent.ScopeModeAutonomous {
		return
	}
	vendor := discovery.ExtractVendorFromText(t.Description, t.Goal)
	if vendor == "" {
		return
	}
	as := s.m.Assets()
	if as == nil {
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)

	s.engine.emitActivity(t, db.Activity{
		Worker:  "planner",
		Kind:    "round",
		Summary: fmt.Sprintf("第 0 轮自主资产收集（%s SRC/VRP 全范围资产）", vendor),
	})

	var blockRules, allowRules []db.AssetInterceptRule
	if globalRules, err := as.ListAssetInterceptRules(); err == nil {
		blockRules = append(blockRules, globalRules...)
	}
	if taskID > 0 {
		if tBlock, tAllow, err := as.TaskInterceptRulesSplit(taskID); err == nil {
			blockRules = append(blockRules, tBlock...)
			allowRules = append(allowRules, tAllow...)
		}
	}
	opsec := s.m.pg != nil && s.m.pg.GetBool(settingOpsecEnabled, false)
	cacheDir := ""
	if s.dataDir != "" {
		cacheDir = filepath.Join(s.dataDir, "cache")
	} else if s.m != nil && s.m.dir != "" {
		cacheDir = filepath.Join(s.m.dir, "cache")
	}

	probeClient := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	discCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	report, err := discovery.CollectAssets(discCtx, discovery.AssetDiscoveryRequest{
		Mode:         "vendor_src",
		Vendor:       vendor,
		MaxRoots:     5,
		MaxHosts:     60,
		ProbeLive:    true,
		MaxProbe:     25,
		OPSEC:        opsec,
		CacheDir:     cacheDir,
		ProbeClient:  probeClient,
		AssetXLookup: s.lookupAssetXForDiscovery,
		AllowHost: func(host string) (bool, string) {
			d := db.EvaluateAssetGate(blockRules, allowRules, []string{host}, nil, []string{"https://" + host + "/"})
			return d.Allowed, d.Reason
		},
	})
	if err != nil || report == nil {
		log.Printf("[discover] task %s 自主资产收集失败 (vendor=%s): %v", t.ID, vendor, err)
		s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "text",
			Summary: fmt.Sprintf("自主资产收集未完成（%s）：%v；后续执行者仍可调用 discover_assets 工具补充收集", vendor, err),
		})
		return
	}

	originID, _ := t.Store.OriginFactID()
	srcLabel := "第 0 轮自主资产收集"
	if report.Program != nil && report.Program.ProgramName != "" {
		srcLabel = "自主收集(" + report.Program.ProgramName + ")"
	}

	regRoots, regSubs, regSvcs := 0, 0, 0
	rootsToSave := report.EnumeratedRoots
	if report.Program != nil && len(report.Program.RootDomains) > 0 {
		rootsToSave = report.Program.RootDomains
	}
	for _, root := range rootsToSave {
		if d := db.EvaluateAssetGate(blockRules, allowRules, []string{root}, nil, nil); !d.Allowed {
			continue
		}
		if id, uerr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: root, TaskID: taskID}); uerr == nil && id > 0 {
			regRoots++
			_ = as.SetTaskAssetSource(taskID, id, "task", srcLabel, nil)
			if originID > 0 {
				_ = t.Store.Anchor(originID, id)
			}
			_, _ = as.AddAgentScope(taskID, "root_domain", root, srcLabel, "agent")
		}
	}

	var topLiveLines []string
	for _, h := range report.Hosts {
		if !h.DNSResolved && h.StatusCode == 0 {
			continue
		}
		if d := db.EvaluateAssetGate(blockRules, allowRules, []string{h.Host}, h.IPs, nil); !d.Allowed {
			continue
		}
		recType := ""
		if len(h.IPs) > 0 {
			recType = "A"
			if strings.Contains(h.IPs[0], ":") {
				recType = "AAAA"
			}
		}
		if subID, uerr := as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      h.Host,
			RecordType:  recType,
			RecordValue: h.IPs,
			TaskID:      taskID,
		}); uerr == nil && subID > 0 {
			regSubs++
			_ = as.SetTaskAssetSource(taskID, subID, "task", srcLabel, nil)
			if originID > 0 {
				_ = t.Store.Anchor(originID, subID)
			}
			_ = as.AddAutoScope(taskID, "subdomain", h.Host, "", "")
		}
		if h.LiveURL != "" && h.StatusCode > 0 {
			st := h.StatusCode
			cl := h.ContentLength
			if svcID, serr := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL:           h.LiveURL,
				Technologies:  h.Technologies,
				StatusCode:    &st,
				ContentLength: &cl,
				PageTitle:     h.Title,
				TaskID:        taskID,
			}); serr == nil && svcID > 0 {
				regSvcs++
				_ = as.SetTaskAssetSource(taskID, svcID, "task", srcLabel, nil)
				if originID > 0 {
					_ = t.Store.Anchor(originID, svcID)
				}
				_ = as.AddAutoScope(taskID, "service", h.Host, h.LiveURL, "")
			}
			if len(topLiveLines) < 20 {
				line := fmt.Sprintf("- %s [%d]", h.LiveURL, h.StatusCode)
				if h.Title != "" {
					line += " " + h.Title
				}
				if h.Server != "" {
					line += " (" + h.Server + ")"
				}
				topLiveLines = append(topLiveLines, line)
			}
		}
	}

	programName := vendor
	refURL := ""
	if report.Program != nil {
		if report.Program.ProgramName != "" {
			programName = report.Program.ProgramName
		}
		refURL = report.Program.ReferenceURL
	}
	summary := fmt.Sprintf("自主资产收集完成（%s）：在范围根域 %d 个，收集候选 %d 个，DNS 存活 %d 个，HTTP 存活 %d 个（已过滤排除域 %d 个）",
		programName, regRoots, report.TotalCandidates, regSubs, regSvcs, report.ExcludedCount)

	var ev strings.Builder
	ev.WriteString(summary + "\n")
	if refURL != "" {
		ev.WriteString("官方 SRC/VRP 范围参考: " + refURL + "\n")
	}
	if len(rootsToSave) > 0 {
		ev.WriteString("在范围根域: " + strings.Join(rootsToSave, ", ") + "\n")
	}
	if len(report.OutOfScope) > 0 {
		ev.WriteString("官方排除项(out-of-scope): " + strings.Join(report.OutOfScope, ", ") + "\n")
	}
	if len(topLiveLines) > 0 {
		ev.WriteString("优先存活 Web 入口（已落库 assets，可用 list_assets / discover_assets(mode=subdomains) 继续深入）:\n")
		ev.WriteString(strings.Join(topLiveLines, "\n"))
	}

	if fid, ferr := t.Store.AddNode(db.KindFact, map[string]any{
		"summary":    summary,
		"evidence":   ev.String(),
		"confidence": "observed",
		"category":   "asset_discovery",
		"program":    programName,
		"roots":      rootsToSave,
		"excluded":   report.OutOfScope,
	}, 0, "observed", "discovery", nil); ferr == nil && fid > 0 && originID > 0 {
		_ = t.Store.Link(originID, db.RelYields, fid)
	}

	log.Printf("[discover] task %s %s (duration=%dms)", t.ID, summary, report.DurationMs)
	s.engine.emitActivity(t, db.Activity{
		Worker:  "planner",
		Kind:    "text",
		Summary: summary,
		Detail:  ev.String(),
	})
}
