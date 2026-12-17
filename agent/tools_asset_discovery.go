package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"lansu/db"
	"lansu/recon/discovery"
	actool "xbai/tool"
)

// LookupAssetXVendor is an optional server-wired hook that queries the
// operator's configured AssetX instance during discover_assets. Nil disables it.
var LookupAssetXVendor discovery.AssetXLookupFunc

// DiscoveryCacheDir is an optional server-wired hook returning a writable
// directory for caching public bug-bounty scope feeds (e.g. <dataDir>/cache).
var DiscoveryCacheDir func() string

// discoverAssets provides a deterministic, pure-Go autonomous SRC scope and
// passive subdomain/live-HTTP asset collector. It runs natively without needing
// a shell sandbox, respects EvaluateAssetGate / OPSEC / explicit-scope limits,
// and persists verified roots, subdomains (with resolved DNS IPs), and live
// HTTP services straight into LANSU's assets table and task_scope.
func (t *ToolSet) discoverAssets() actool.Tool {
	return writeTool(
		"discover_assets",
		"【确定性·纯Go原生】自主资产与子域收集工具（不依赖宿主机 Shell 或沙箱）。聚合官方 SRC/VRP 范围目录、公开赏金库（HackerOne/Bugcrowd/Intigriti/YesWeHack）、AssetX 测绘库与多源被动证书透明度/子域情报（crt.sh / CertSpotter / HackerTarget），自动过滤官方排除项与资产拦截规则、并发 DNS 解析与低噪 HTTP 存活探测，并将核实在范围的根域、存活子域与 HTTP 服务自动落库到 assets 与 task_scope。\n"+
			"mode=vendor_src：用于宽泛企业/SRC 目标（如 vendor=\"Google\"、\"腾讯\"、\"Shopify\"），自动解析公开 SRC/VRP 全部在范围根域与排除项并收集高价值存活子域；注意【限定范围】任务禁止调用 vendor_src 越界扩面。\n"+
			"mode=subdomains：用于显式限定域名/子域列表（如 domains=[\"aistudio.google.com\",\"notebooklm.google.com\"] 或 domains=[\"youtube.com\"]），严格仅在给定域名内收集被动子域与存活 HTTP 服务，绝不扩出范围。",
		obj(map[string]any{
			"mode": str("vendor_src（宽泛企业/SRC 自主收集）或 subdomains（给定域名范围内收集被动子域与存活服务）"),
			"vendor": str("[vendor_src] 企业/厂商/SRC 项目名，例如 Google、腾讯、Shopify"),
			"domains": map[string]any{
				"type":        "array",
				"items":       str("域名或子域名，如 cloud.google.com 或 youtube.com"),
				"description": "[subdomains] 显式限定收集范围的根域或子域列表",
			},
			"exclude_domains": map[string]any{
				"type":        "array",
				"items":       str("排除域名或通配符，如 *.appspot.com"),
				"description": "额外排除的域名/通配符（vendor_src 模式会自动叠加官方 out-of-scope）",
			},
			"max_roots":  intp("[vendor_src] 本轮主动跑被动子域收集的根域数量上限（1..20，默认 5）"),
			"max_hosts":  intp("并发 DNS 解析与返回的子域数量上限（1..250，默认 60；OPSEC 开启时 ≤40）"),
			"probe_live": map[string]any{"type": "boolean", "description": "是否对 DNS 存活主机做低噪只读 HTTP/HTTPS 探测并提取标题/指纹（默认 true）"},
			"max_probe":  intp("低噪 HTTP 存活探测上限（1..100，默认 30；OPSEC 开启时 ≤15）"),
			"register":   map[string]any{"type": "boolean", "description": "是否自动把收集到的在范围根域、存活子域与 HTTP 服务落库到 assets / task_scope（默认 true）"},
		}, "mode"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Mode           string   `json:"mode"`
				Vendor         string   `json:"vendor"`
				Domains        []string `json:"domains"`
				ExcludeDomains []string `json:"exclude_domains"`
				MaxRoots       int      `json:"max_roots"`
				MaxHosts       int      `json:"max_hosts"`
				ProbeLive      *bool    `json:"probe_live"`
				MaxProbe       int      `json:"max_probe"`
				Register       *bool    `json:"register"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("无效 discover_assets 参数：" + err.Error()), nil
			}
			mode := strings.ToLower(strings.TrimSpace(args.Mode))
			if mode != "vendor_src" && mode != "subdomains" {
				return actool.Errorf("mode 仅支持 vendor_src 或 subdomains"), nil
			}

			// Enforce explicit-scope boundary on tasks created with an operator-supplied asset allowlist.
			taskScopeMode := ""
			if t.ts != nil {
				if desc, goal, err := t.ts.Root(); err == nil {
					taskScopeMode = ScopeModeFromTask(desc, goal)
				}
			}
			if mode == "vendor_src" && taskScopeMode == ScopeModeExplicit {
				return actool.Errorf("当前任务为【限定范围】模式，禁止使用 vendor_src 向范围外厂商扩面；请使用 mode=\"subdomains\" 严格在用户给定域名内收集"), nil
			}

			blockRules, allowRules, gateErr := t.loadBatchProbeGateRules()
			if gateErr != nil {
				return actool.Errorf("读取资产拦截规则失败，拒绝执行资产收集：" + gateErr.Error()), nil
			}

			// For explicit-scope tasks with registered domain task_scope rows, enforce
			// that mode=subdomains stays inside those registered scope domains.
			var explicitAllowedDomains []string
			if mode == "subdomains" && taskScopeMode == ScopeModeExplicit && t.as != nil && t.taskID > 0 {
				if rows, err := t.as.ListTaskScope(t.taskID); err == nil {
					for _, row := range rows {
						if (row.Kind == "root_domain" || row.Kind == "subdomain") && strings.TrimSpace(row.Domain) != "" {
							explicitAllowedDomains = append(explicitAllowedDomains, strings.ToLower(strings.TrimSpace(row.Domain)))
						}
					}
				}
			}
			if len(explicitAllowedDomains) > 0 {
				var filtered []string
				for _, d := range args.Domains {
					dh := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "*."))
					if hostMatchesAllowedList(dh, explicitAllowedDomains) {
						filtered = append(filtered, d)
					}
				}
				if len(filtered) == 0 {
					return actool.Errorf(fmt.Sprintf("请求域名超出本任务【限定范围】边界（已登记范围：%s）；严禁对范围外域名执行收集", strings.Join(explicitAllowedDomains, ", "))), nil
				}
				args.Domains = filtered
			}

			probeLive := args.ProbeLive == nil || *args.ProbeLive
			register := args.Register == nil || *args.Register
			if t.as == nil {
				register = false
			}
			opsec := OpsecEnabled != nil && OpsecEnabled()

			var probeClient *http.Client
			if probeLive {
				var cerr error
				probeClient, cerr = buildBatchProbeHTTPClient(t.proxyAddr, t.proxyCACert, 6*time.Second, false)
				if cerr != nil {
					return actool.Errorf("初始化探测 HTTP 客户端失败：" + cerr.Error()), nil
				}
			}
			cacheDir := ""
			if DiscoveryCacheDir != nil {
				cacheDir = strings.TrimSpace(DiscoveryCacheDir())
			}

			runCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
			defer cancel()

			report, err := discovery.CollectAssets(runCtx, discovery.AssetDiscoveryRequest{
				Mode:           mode,
				Vendor:         args.Vendor,
				Domains:        args.Domains,
				ExcludeDomains: args.ExcludeDomains,
				MaxRoots:       args.MaxRoots,
				MaxHosts:       args.MaxHosts,
				ProbeLive:      probeLive,
				MaxProbe:       args.MaxProbe,
				OPSEC:          opsec,
				CacheDir:       cacheDir,
				ProbeClient:    probeClient,
				AssetXLookup:   LookupAssetXVendor,
				AllowHost: func(host string) (bool, string) {
					d := db.EvaluateAssetGate(blockRules, allowRules, []string{host}, nil, []string{"https://" + host + "/"})
					if !d.Allowed {
						return false, d.Reason
					}
					if len(explicitAllowedDomains) > 0 && !hostMatchesAllowedList(host, explicitAllowedDomains) {
						return false, "超出本任务限定资产范围"
					}
					return true, ""
				},
			})
			if err != nil {
				return actool.Errorf("资产收集失败：" + err.Error()), nil
			}

			regRoots, regSubs, regServices, regScopes, regErrs := t.persistDiscoveredAssets(report, register, mode == "vendor_src", blockRules, allowRules)

			// Build compact high-signal response preview for the LLM context window.
			livePreview := make([]map[string]any, 0, 40)
			resolvedOnly := make([]map[string]any, 0, 30)
			for _, h := range report.Hosts {
				if h.StatusCode > 0 {
					if len(livePreview) < 40 {
						item := map[string]any{
							"host":    h.Host,
							"url":     h.LiveURL,
							"status":  h.StatusCode,
							"sources": h.Sources,
						}
						if h.Title != "" {
							item["title"] = h.Title
						}
						if h.Server != "" {
							item["server"] = h.Server
						}
						if h.Location != "" {
							item["location"] = h.Location
						}
						if len(h.IPs) > 0 {
							item["ips"] = h.IPs
						}
						if len(h.Technologies) > 0 {
							item["technologies"] = h.Technologies
						}
						livePreview = append(livePreview, item)
					}
				} else if h.DNSResolved && len(resolvedOnly) < 30 {
					resolvedOnly = append(resolvedOnly, map[string]any{
						"host":    h.Host,
						"ips":     h.IPs,
						"cname":   h.CNAME,
						"sources": h.Sources,
					})
				}
			}

			out := map[string]any{
				"mode":                  report.Mode,
				"enumerated_roots":      report.EnumeratedRoots,
				"out_of_scope":          report.OutOfScope,
				"total_candidates":      report.TotalCandidates,
				"excluded_count":        report.ExcludedCount,
				"blocked_count":         report.BlockedCount,
				"resolved_count":        report.ResolvedCount,
				"live_http_count":       report.LiveHTTPCount,
				"registered_roots":      regRoots,
				"registered_subdomains": regSubs,
				"registered_services":   regServices,
				"registered_scopes":     regScopes,
				"source_stats":          report.SourceStats,
				"live_services":         livePreview,
				"resolved_hosts":        resolvedOnly,
				"duration_ms":           report.DurationMs,
			}
			if report.Program != nil {
				out["program"] = report.Program
			}
			if len(report.SourceErrors) > 0 {
				out["source_errors"] = report.SourceErrors
			}
			if len(regErrs) > 0 {
				out["register_errors"] = regErrs
			}
			return jsonResult(out)
		},
	)
}

func hostMatchesAllowedList(host string, allowed []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "*."))
		if a == "" {
			continue
		}
		if h == a || strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}

func (t *ToolSet) persistDiscoveredAssets(report *discovery.AssetDiscoveryReport, register, widenScope bool, blockRules, allowRules []db.AssetInterceptRule) (roots, subs, services, scopes int, errs []string) {
	if !register || t.as == nil || report == nil {
		return 0, 0, 0, 0, nil
	}
	var sourceNodeID *int64
	if t.ownerNode > 0 {
		id := t.ownerNode
		sourceNodeID = &id
	}
	srcSummary := "discover_assets 自主资产收集"
	if report.Program != nil && report.Program.ProgramName != "" {
		srcSummary = "discover_assets(" + report.Program.ProgramName + ")"
	}

	// 1. Register verified in-scope root domains.
	rootList := report.EnumeratedRoots
	if report.Program != nil && len(report.Program.RootDomains) > 0 {
		rootList = report.Program.RootDomains
	}
	for _, root := range rootList {
		if d := db.EvaluateAssetGate(blockRules, allowRules, []string{root}, nil, nil); !d.Allowed {
			continue
		}
		id, err := t.as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: root, TaskID: t.taskID})
		if err != nil {
			if len(errs) < 10 {
				errs = append(errs, root+": "+err.Error())
			}
			continue
		}
		roots++
		t.writes.Assets++
		t.anchorOwner(id)
		if t.taskID > 0 {
			_ = t.as.SetTaskAssetSource(t.taskID, id, "agent", srcSummary, sourceNodeID)
			if widenScope {
				if _, serr := t.as.AddAgentScope(t.taskID, "root_domain", root, srcSummary, "agent"); serr == nil {
					scopes++
				}
			}
		}
	}

	// 2. Register DNS-resolved subdomains and HTTP-live services.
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
		subID, err := t.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      h.Host,
			RecordType:  recType,
			RecordValue: h.IPs,
			TaskID:      t.taskID,
		})
		if err != nil {
			if len(errs) < 10 {
				errs = append(errs, h.Host+": "+err.Error())
			}
		} else {
			subs++
			t.writes.Assets++
			t.anchorOwner(subID)
			if t.taskID > 0 {
				_ = t.as.SetTaskAssetSource(t.taskID, subID, "agent", srcSummary, sourceNodeID)
				_ = t.as.AddAutoScope(t.taskID, "subdomain", h.Host, "", "")
			}
		}
		if h.LiveURL != "" && h.StatusCode > 0 {
			if d := db.EvaluateAssetGate(blockRules, allowRules, []string{h.Host}, h.IPs, []string{h.LiveURL}); !d.Allowed {
				continue
			}
			st := h.StatusCode
			cl := h.ContentLength
			svcID, serr := t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL:           h.LiveURL,
				Technologies:  h.Technologies,
				StatusCode:    &st,
				ContentLength: &cl,
				PageTitle:     h.Title,
				TaskID:        t.taskID,
			})
			if serr != nil {
				if len(errs) < 10 {
					errs = append(errs, h.LiveURL+": "+serr.Error())
				}
				continue
			}
			services++
			t.writes.Assets++
			t.anchorOwner(svcID)
			if t.taskID > 0 {
				_ = t.as.SetTaskAssetSource(t.taskID, svcID, "agent", srcSummary, sourceNodeID)
				_ = t.as.AddAutoScope(t.taskID, "service", h.Host, h.LiveURL, "")
			}
		}
	}
	return roots, subs, services, scopes, errs
}
