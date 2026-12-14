package agent

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"lansu/db"
	"lansu/vulnintel"
	actool "xbai/tool"
)

// component_intel 把「已采集到的组件/版本指纹」一步接到按需漏洞情报检索：传资产 id
// （走 scoped 读 + 资产拦截门禁）或直接传组件串，工具自动归一成 CPE product 候选、
// 结构化版本区间判定命中的 CVE（KEV/EPSS/CVSS），并联动内部知识库挂上方法论 writeup。
//
// 设计约束（与 bai 的要求对齐）：
//   - 纯前台只读：复用 vulnintel.Store 的既有查询层(SearchVulns)与知识库(kbStore)，
//     不触发任何后台同步、不占同步锁、不写同步状态；对目标与第三方【零出网】。
//   - 归一复用联动器：product/version 走 vulnintel.ProductTokens/ExtractVersion
//     （即 link.go 的 techTokens/isVersionish），不另造一套启发式。
//   - 授权门禁一致：asset_ids 一律经 GetByIDsInScope + CheckAssetsIntercept，
//     与 add_intent 的资产门禁语义相同，绝不扩范围、绝不越过拦截规则。
//   - 静态 spec：工具描述/schema 不含任务级文本，保持 prompt 前缀缓存稳定。

type ciCandidate struct {
	raw     string
	assetID int64  // 0 = 直接传入的组件串
	field   string // technology | service_name | app_name | input
}

type ciKBBrief struct {
	ID          int64    `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Layer       string   `json:"layer,omitempty"`
	Products    []string `json:"products,omitempty"`
	CVEIDs      []string `json:"cve_ids,omitempty"`
}

type ciCVE struct {
	vulnintel.VulnHit
	MatchedProduct string `json:"matched_product"` // 实际命中的查询 product
	VersionChecked bool   `json:"version_checked"` // 是否真正完成了版本区间判定（有可比较的结构化区间）
	versionedQuery bool   // 来自携带版本的产品本体查询（区别于厂商词粗筛）
}

type ciComponentResult struct {
	Component     string      `json:"component"`                       // 原始指纹串
	AssetID       int64       `json:"asset_id,omitempty"`              // 来源资产（0=直接传入）
	MatchedBy     string      `json:"matched_by"`                      // 指纹来源字段
	Products      []string    `json:"query_products"`                  // 归一出的 CPE product 候选
	ContextOnly   []string    `json:"context_only_products,omitempty"` // 仅做无版本粗筛的厂商/横幅词
	Version       string      `json:"version,omitempty"`               // 解析出的版本（空=未知）
	VersionSource string      `json:"version_source"`                  // fingerprint | unknown
	CVECount      int         `json:"cve_count"`
	CVEs          []ciCVE     `json:"cves"`
	KBEntries     []ciKBBrief `json:"kb_entries,omitempty"`
	Note          string      `json:"note,omitempty"`
}

func (t *ToolSet) componentIntel() actool.Tool {
	return readTool(
		"component_intel",
		"组件指纹 → 按需漏洞情报：传目标资产 id（asset_ids，走本任务可见范围+资产拦截门禁）或直接传组件串"+
			"（components，如 \"nginx 1.18.0\"、\"Apache Tomcat/9.0.30\"），自动把指纹归一成 CPE 组件名并检索已知"+
			"漏洞（NVD/KEV/EPSS/GHSA，结构化版本区间判定），同时联动内部知识库挂上对应方法论/核查 writeup。"+
			"只读本地情报库，不发起对目标或第三方的网络请求，也不触发后台同步。\n"+
			"每条命中都带 matched（命中的 vendor/product）、version_in_range（结构化区间判定三态）与指纹来源，"+
			"便于判断可信度；version 未知时结果为「版本待确认」的候选，须结合 get_vuln 的影响区间进一步核验。",
		obj(map[string]any{
			"asset_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "integer"},
				"description": "目标资产 id（service/app 类最有用）：按本任务及直接关联任务范围解析，命中资产拦截规则的会被拒绝。与 components 可同时传。",
			},
			"components": map[string]any{
				"type":        "array",
				"items":       str("组件/版本指纹串"),
				"description": "直接给定的组件串，如 [\"nginx 1.18.0\", \"ThinkPHP 5.0\"]；适用于手里已有指纹、不想先落资产的场景。",
			},
			"max_cves":     intp("每个组件返回的 CVE 条数上限（默认 8，最大 30）"),
			"min_severity": str("最低严重级过滤（可选）：CRITICAL|HIGH|MEDIUM|LOW；KEV 命中不受此过滤影响，始终保留"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("component_intel 未启用: 漏洞情报库未初始化"), nil
			}
			var a struct {
				AssetIDs    []int64  `json:"asset_ids"`
				Components  []string `json:"components"`
				MaxCVEs     int      `json:"max_cves"`
				MinSeverity string   `json:"min_severity"`
			}
			_ = json.Unmarshal(in, &a)
			if len(a.AssetIDs) == 0 && len(a.Components) == 0 {
				return actool.Errorf("asset_ids 或 components 至少给一个"), nil
			}
			if a.MaxCVEs <= 0 || a.MaxCVEs > 30 {
				a.MaxCVEs = 8
			}
			minRank := severityRank(a.MinSeverity)

			var candidates []ciCandidate

			// --- 资产路径：scoped 读 + 资产拦截门禁（与 add_intent 一致）---
			if len(a.AssetIDs) > 0 {
				if t.as == nil {
					return actool.Errorf("component_intel 未启用: AssetStore 未初始化"), nil
				}
				ids := dedupInt64(a.AssetIDs)
				visible, denied := t.scopedAssets(ctx, ids)
				if denied != "" {
					return actool.Errorf(denied), nil
				}
				for _, as := range visible {
					candidates = append(candidates, assetCandidates(as)...)
				}
			}

			// --- 直接传入的组件串 ---
			for _, c := range a.Components {
				if s := strings.TrimSpace(c); s != "" {
					candidates = append(candidates, ciCandidate{raw: s, field: "input"})
				}
			}

			// 按 (raw) 去重，控制处理规模。
			candidates = dedupCandidates(candidates)
			const maxComponents = 25
			truncatedComponents := false
			if len(candidates) > maxComponents {
				candidates = candidates[:maxComponents]
				truncatedComponents = true
			}

			// SearchVulns 自带 ORDER BY+LIMIT，故先抓更大一页，过滤/排序后再截断，
			// 避免合格的 CVE 落在生成页之外被丢弃。
			pageLimit := a.MaxCVEs * 4
			if pageLimit < 20 {
				pageLimit = 20
			}
			if pageLimit > 50 {
				pageLimit = 50
			}
			results := make([]ciComponentResult, 0, len(candidates))
			for _, cand := range candidates {
				versioned, contextOnly := vulnintel.ProductQueries(cand.raw)
				version := vulnintel.ExtractVersion(cand.raw)
				if len(versioned) == 0 && len(contextOnly) == 0 {
					continue
				}
				// 同一 CVE 可能被多条 product 查询命中：带版本判定的命中优先保留。
				merged := map[string]ciCVE{}
				query := func(products []string, ver string, checked bool) {
					for _, p := range products {
						hits, err := vulnintelStore.SearchVulns(ctx, "", p, ver, pageLimit)
						if err != nil {
							continue
						}
						for _, h := range hits {
							if !keepBySeverity(h, minRank) {
								continue
							}
							c := ciCVE{VulnHit: h, MatchedProduct: p, versionedQuery: checked}
							if !checked {
								c.VersionInRange = nil // 厂商/横幅词粗筛不保留区间结论
							}
							c.VersionChecked = c.VersionInRange != nil
							if cur, ok := merged[h.CVEID]; ok && ciRank(cur) >= ciRank(c) {
								continue
							}
							merged[h.CVEID] = c
						}
					}
				}
				query(versioned, version, version != "")
				// 厂商/横幅词只做无版本粗筛，绝不让它给某产品盖「版本在区间内」。
				query(contextOnly, "", false)
				if len(merged) == 0 {
					continue
				}
				hits := make([]ciCVE, 0, len(merged))
				for _, h := range merged {
					hits = append(hits, h)
				}
				sortCICVEs(hits)
				if len(hits) > a.MaxCVEs {
					hits = hits[:a.MaxCVEs]
				}
				res := ciComponentResult{
					Component:   cand.raw,
					AssetID:     cand.assetID,
					MatchedBy:   cand.field,
					Products:    versioned,
					ContextOnly: contextOnly,
					Version:     version,
					CVECount:    len(hits),
					CVEs:        hits,
				}
				if version != "" {
					res.VersionSource = "fingerprint"
				} else {
					res.VersionSource = "unknown"
					res.Note = "该指纹未解析出版本，命中按产品名粗筛、未做结构化版本区间判定，属「版本待确认」候选，需用 get_vuln 核验影响区间"
				}
				cveIDs := make([]string, 0, len(hits))
				products := make([]string, 0, len(versioned)+len(contextOnly))
				products = append(products, versioned...)
				products = append(products, contextOnly...)
				for _, h := range hits {
					cveIDs = append(cveIDs, h.CVEID)
				}
				res.KBEntries = componentKB(products, cveIDs)
				results = append(results, res)
			}

			out := map[string]any{
				"component_count": len(results),
				"components":      results,
				"note": "命中均为基于已采集指纹的候选：matched 为命中的 CPE vendor/product，version_in_range=true 表示版本落在受影响区间、" +
					"nil 表示无结构化区间无法判定；version_checked=false 表示未完成版本判定（指纹无版本、来自厂商/横幅词粗筛，或该 CVE 在本地无可比较的结构化影响区间），属「版本待确认」，需用 get_vuln 核验。" +
					"请结合 get_vuln/get_poc 与知识库条目核验后再决定是否派意图验证。本工具只读本地情报库，不发起任何网络请求。",
			}
			if truncatedComponents {
				out["truncated"] = true
			}
			if len(results) == 0 {
				out["note"] = "传入组件在本地情报库无命中（可换用组件英文/ CPE 名如 http_server/tomcat 再试，或确认漏洞情报同步已完成）"
			}
			return jsonResult(out)
		},
	)
}

// assetCandidates 从一个资产里抽出可做组件指纹的字段串。AssetX 已把 server banner
// 与 framework 合进 technologies，所以 technologies 通常就带了 product+version。
func assetCandidates(as *db.Asset) []ciCandidate {
	var out []ciCandidate
	for _, tech := range as.Technologies {
		if s := strings.TrimSpace(tech); s != "" {
			out = append(out, ciCandidate{raw: s, assetID: as.ID, field: "technology"})
		}
	}
	if s := strings.TrimSpace(as.ServiceName); s != "" {
		out = append(out, ciCandidate{raw: s, assetID: as.ID, field: "service_name"})
	}
	if s := strings.TrimSpace(as.AppName); s != "" {
		out = append(out, ciCandidate{raw: s, assetID: as.ID, field: "app_name"})
	}
	return out
}

// componentKB 用产品名与命中的 CVE id 去内部知识库捞方法论/核查 writeup。
//
// KBStore.Search 的结构化通道对每个 facet 值做 AND（条目须同时带上全部别名与 CVE），
// 且无文本查询时会混入只按热度排序的 usage 通道；所以这里逐个 product / CVE 做窄检索，
// 合并后只保留确实带有所查 product 或 CVE 标签的条目，丢掉无关的热门条目。
func componentKB(products []string, cveIDs []string) []ciKBBrief {
	if kbStore == nil {
		return nil
	}
	const maxQueries, maxOut = 3, 5
	// 每个 facet 都按最终上限取，去重后仍能凑满 maxOut。
	const perFacet = maxOut
	wantProducts := map[string]bool{}
	for _, p := range products {
		wantProducts[strings.ToLower(strings.TrimSpace(p))] = true
	}
	wantCVEs := map[string]bool{}
	for _, c := range cveIDs {
		wantCVEs[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	relevant := func(e *db.KBEntry) bool {
		for _, p := range e.Products {
			if wantProducts[strings.ToLower(strings.TrimSpace(p))] {
				return true
			}
		}
		for _, c := range e.CVEIDs {
			if wantCVEs[strings.ToUpper(strings.TrimSpace(c))] {
				return true
			}
		}
		return false
	}
	var queries []db.KBSearchQuery
	for i, p := range dedupStrings(products) {
		if i >= maxQueries {
			break
		}
		queries = append(queries, db.KBSearchQuery{Products: []string{p}, Limit: perFacet})
	}
	for i, c := range dedupStrings(cveIDs) {
		if i >= maxQueries {
			break
		}
		queries = append(queries, db.KBSearchQuery{CVEIDs: []string{c}, Limit: perFacet})
	}
	seen := map[int64]bool{}
	out := make([]ciKBBrief, 0, maxOut)
	for _, q := range queries {
		hits, err := kbStore.Search(q)
		if err != nil {
			continue
		}
		for _, h := range hits {
			if h == nil || h.KBEntry == nil || seen[h.ID] || !relevant(h.KBEntry) {
				continue
			}
			seen[h.ID] = true
			out = append(out, ciKBBrief{
				ID: h.ID, Title: h.Title, Description: h.Description,
				Layer: h.Layer, Products: h.Products, CVEIDs: h.CVEIDs,
			})
			if len(out) >= maxOut {
				return out
			}
		}
	}
	return out
}

func severityRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

// keepBySeverity：min 为 0（未设过滤）全保留；否则按严重级过滤，但 KEV 始终保留。
func keepBySeverity(h vulnintel.VulnHit, minRank int) bool {
	if minRank == 0 || h.KEV {
		return true
	}
	return severityRank(h.Severity) >= minRank
}

// sortVulnHits 给跨 product 合并后的结果一个确定性序：版本命中 > KEV > CVSS > 严重级 > CVE id。
func sortVulnHits(hits []vulnintel.VulnHit) {
	inRange := func(h vulnintel.VulnHit) bool { return h.VersionInRange != nil && *h.VersionInRange }
	score := func(h vulnintel.VulnHit) float64 {
		if h.Score != nil {
			return *h.Score
		}
		return -1
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if vi, vj := inRange(hits[i]), inRange(hits[j]); vi != vj {
			return vi
		}
		if hits[i].KEV != hits[j].KEV {
			return hits[i].KEV
		}
		if si, sj := score(hits[i]), score(hits[j]); si != sj {
			return si > sj
		}
		if ri, rj := severityRank(hits[i].Severity), severityRank(hits[j].Severity); ri != rj {
			return ri > rj
		}
		return hits[i].CVEID < hits[j].CVEID
	})
}

func sortCICVEs(hits []ciCVE) {
	plain := make([]vulnintel.VulnHit, len(hits))
	idx := make(map[string]ciCVE, len(hits))
	for i, h := range hits {
		plain[i] = h.VulnHit
		idx[h.CVEID] = h
	}
	sortVulnHits(plain)
	for i, h := range plain {
		hits[i] = idx[h.CVEID]
	}
}

func dedupInt64(in []int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(in))
	for _, v := range in {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func dedupCandidates(in []ciCandidate) []ciCandidate {
	seen := map[string]bool{}
	out := make([]ciCandidate, 0, len(in))
	for _, c := range in {
		key := strings.ToLower(strings.TrimSpace(c.raw))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

// ciRank 决定同一 CVE 多次命中时保留哪条：完成版本判定 > 产品本体查询 > 厂商词粗筛。
func ciRank(c ciCVE) int {
	switch {
	case c.VersionChecked:
		return 2
	case c.versionedQuery:
		return 1
	}
	return 0
}

// ciScopeTasks 返回资产校验所用的任务集合：绑定任务优先；任务触发聊天里用运行时任务，
// 合并触发批次则是批次内全部任务（每个资产只需对其中一个任务可见）。
func (t *ToolSet) ciScopeTasks(ctx context.Context) []int64 {
	if t.taskID != 0 {
		return []int64{t.taskID}
	}
	if ids := BatchTaskIDsFrom(ctx); len(ids) > 0 {
		return ids
	}
	return []int64{RunInfoFrom(ctx).TaskID}
}

// scopedAssets 对每个资产找到一个使其可见的任务，并按该任务的拦截规则校验；
// 任一资产在所有候选任务下都不可见，或命中拦截规则，均整体拒绝。
func (t *ToolSet) scopedAssets(ctx context.Context, ids []int64) ([]*db.Asset, string) {
	remaining := ids
	var visible []*db.Asset
	var blocked []db.AssetInterceptHit
	for _, taskID := range t.ciScopeTasks(ctx) {
		if len(remaining) == 0 {
			break
		}
		vis, err := t.as.GetByIDsInScope(taskID, remaining)
		if err != nil {
			return nil, "资产可见范围校验失败: " + err.Error()
		}
		if len(vis) == 0 {
			continue
		}
		got := map[int64]bool{}
		visIDs := make([]int64, 0, len(vis))
		for _, a := range vis {
			got[a.ID] = true
			visIDs = append(visIDs, a.ID)
		}
		hits, err := t.as.CheckAssetsIntercept(taskID, visIDs)
		if err != nil {
			return nil, "资产拦截校验失败: " + err.Error()
		}
		blocked = append(blocked, hits...)
		visible = append(visible, vis...)
		next := remaining[:0:0]
		for _, id := range remaining {
			if !got[id] {
				next = append(next, id)
			}
		}
		remaining = next
	}
	if len(remaining) > 0 {
		return nil, "目标资产不属于本任务或直接关联任务；如需使用全局资产，请由用户开启「共享全局资产」"
	}
	if len(blocked) > 0 {
		var b strings.Builder
		b.WriteString("目标资产未通过测试范围校验，请停止对相关资产进行测试：")
		for _, h := range blocked {
			b.WriteString("\n - " + h.Describe())
		}
		return nil, b.String()
	}
	return visible, ""
}
