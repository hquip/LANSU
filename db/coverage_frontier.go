package db

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// 覆盖型(∀)完备性：未覆盖前沿作为一等状态
//
// 口径（UI 概览、Planner 提示与 ∀ 停机门统一使用）：覆盖单元是「格」= 路由 × 方法 × 身份 × 参数位置。
// 覆盖面取任务范围内 type='endpoint' 的资产（复用 covTargetCTE 的 scope 匹配）；身份取 task_auth_profiles
// 配置集合并上 anonymous 基线；参数位置取端点 params 的 location:name（无参数为 <none>）。
// 一格「已覆盖」要求该端点上有一条锚定的 fact：state=confirmed、confidence 不是 inferred，且它声明的
// 身份与参数位置正好落在这一格（fact payload 的 identity / param_pos；身份按 profile id 匹配，唯一 label 兼容，
// 歧义 label 不计；未声明身份按 anonymous；profile 只在其目标源的端点上计格；缺 location 或 name 的参数不成格；
// 未声明参数位置只算 <none> 格）。一条 fact 不再能让整个端点的所有格消失。
// TotalRouteMethods/TouchedRouteMethods 只作「端点触达率」参考，不参与停机判据。
// 另有「漏洞域」维度并入 ∀ 收尾判据，两个来源：
//   - 黑盒（origin=endpoint）：按范围内已发现端点的路由/方法/参数特征推导适用域（见 applicableVulnDomains），
//     该端点上有标注了该 vuln_domain 的 confirmed fact（证真或排除都算）或对应类别 finding 即视为已测；
//   - 灰盒（origin=source_sink）：已静态定位但尚未动态验证、且可在本任务已授权资产上证真的源码 sink
//     （task_source_sinks，经 DeriveSourceSinkProbeCandidates 配对去重，仅情报台账开启时读取）。
// 只对范围内端点/可证真的 sink 成格，agent 总能用 record_fact / record_source_sink_result 收口，不会死锁。
// 这是给 Planner 的粗略参考量，不改动任何授权闸门，仅读取已有记录。

// CoverageCell 是未覆盖前沿里的一格。
type CoverageCell struct {
	Route      string `json:"route"`       // 模块/路由（接口 URL）
	Method     string `json:"method"`      // 接口方法（GET/POST…）
	Identity   string `json:"identity"`    // 身份显示标签（task_auth_profiles label 或 anonymous）
	IdentityID string `json:"identity_id"` // 身份稳定键：profile id；匿名基线为 anonymous。record_fact.identity 请填这个
	ParamPos   string `json:"param_pos"`   // 参数位置（location:name，无参数为 <none>）
}

// VulnDomainGap 是未覆盖前沿在漏洞域维度上的一格：Origin=endpoint 为黑盒端点推导的未测域（SourceSinkID=0），
// Origin=source_sink 为可在授权资产上证真的未验证源码 sink。
type VulnDomainGap struct {
	Origin       string `json:"origin"`
	SourceSinkID int64  `json:"source_sink_id,omitempty"`
	SinkType     string `json:"sink_type"`
	Route        string `json:"route"`
	Method       string `json:"method"`
	AuthGap      string `json:"auth_gap"`
	Confidence   string `json:"confidence"`
}

// CoverageFrontier 是覆盖型任务的未覆盖前沿与可量化完备性度量。
type CoverageFrontier struct {
	Enabled                  bool            `json:"enabled"`
	Mode                     string          `json:"mode"`                        // achieve|cover
	TotalCells               int             `json:"total_cells"`                 // 范围内 路由×方法×身份×参数位置 格总数
	CoveredCells             int             `json:"covered_cells"`               // 有对应身份+参数位置证据的格数
	Pct                      *float64        `json:"pct"`                         // 格覆盖率 = CoveredCells/TotalCells；分母 0 时 null
	TotalRouteMethods        int             `json:"total_route_methods"`         // 范围内路由×方法总数（端点触达率分母，仅参考）
	TouchedRouteMethods      int             `json:"touched_route_methods"`       // 被任意 fact 锚过的路由×方法数（端点触达，仅参考）
	IdentityCount            int             `json:"identity_count"`              // 身份维度基数（含 anonymous）
	UncoveredCells           []CoverageCell  `json:"uncovered_cells"`             // 未覆盖前沿样本（已截断）
	UncoveredCellsTotal      int             `json:"uncovered_cells_total"`       // 未覆盖格总数（未截断）
	FrontierExhausted        bool            `json:"frontier_exhausted"`          // 所有格均已覆盖
	UntestedVulnDomains      []VulnDomainGap `json:"untested_vuln_domains"`       // 未测漏洞域：黑盒端点推导 + 可证真的未验证源码 sink
	UntestedVulnDomainsTotal int             `json:"untested_vuln_domains_total"` // 未验证漏洞域总数（未截断）
}

const coverageFrontierCellCap = 200

// coverageVulnDomainCap 截断漏洞域前沿样本，避免概览过长。
const coverageVulnDomainCap = 50

// coverageAnonymousKey 是匿名基线的保留身份键；profile id 形如 identity-<uuid>，不会与之相同。
const coverageAnonymousKey = "anonymous"

func coverageCellKey(identityKey, paramPos string) string {
	return identityKey + "\x00" + strings.TrimSpace(paramPos)
}

type coverageIdentity struct {
	key    string // 稳定键：profile id 或 coverageAnonymousKey
	label  string // 显示标签
	origin string // 身份目标源（scheme://host）；空表示未记录、视为对所有端点适用
}

// coverageIdentities 是一个任务的身份维度：匿名基线 + task_auth_profiles。
type coverageIdentities struct {
	all     []coverageIdentity
	byID    map[string]string
	byLabel map[string][]string // 小写 label → profile ids（用于兼容只写 label 的 fact）
}

func newCoverageIdentities(profs []AuthProfileRecord) coverageIdentities {
	ci := coverageIdentities{
		all:     []coverageIdentity{{key: coverageAnonymousKey, label: "anonymous"}},
		byID:    map[string]string{},
		byLabel: map[string][]string{},
	}
	for _, p := range profs {
		label := authProfileLabel(p)
		ci.all = append(ci.all, coverageIdentity{key: p.ID, label: label, origin: authProfileOrigin(p)})
		ci.byID[p.ID] = p.ID
		l := strings.ToLower(strings.TrimSpace(label))
		ci.byLabel[l] = append(ci.byLabel[l], p.ID)
	}
	return ci
}

// resolve 把 fact 声明的身份映射到稳定键：空或 anonymous → 匿名基线；精确 profile id → 该 profile；
// 否则仅当 label 唯一对应一个 profile 时才接受；有歧义或未知返回 ""（不覆盖任何格）。
func (ci coverageIdentities) resolve(declared string) string {
	d := strings.TrimSpace(declared)
	if d == "" || strings.EqualFold(d, coverageAnonymousKey) {
		return coverageAnonymousKey
	}
	if id, ok := ci.byID[d]; ok {
		return id
	}
	if ids := ci.byLabel[strings.ToLower(d)]; len(ids) == 1 {
		return ids[0]
	}
	return ""
}

// applicable 返回该端点上可用的身份：匿名基线总是适用；profile 只在其目标源与端点同源时适用
// （与 identity 包发送请求时的同源约束一致），未记录 origin 的旧配置视为全部适用。
func (ci coverageIdentities) applicable(endpointURL string) []coverageIdentity {
	ep := coverageOrigin(endpointURL)
	out := make([]coverageIdentity, 0, len(ci.all))
	for _, idn := range ci.all {
		if idn.origin == "" || idn.origin == ep {
			out = append(out, idn)
		}
	}
	return out
}

// coverageOrigin 与 identity.Origin 同规则归一 scheme://host；无法解析返回 ""。
func coverageOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func authProfileOrigin(p AuthProfileRecord) string {
	var meta struct {
		Origin string `json:"origin"`
	}
	if len(p.Metadata) > 0 {
		_ = json.Unmarshal(p.Metadata, &meta)
	}
	if strings.TrimSpace(meta.Origin) == "" {
		return ""
	}
	if o := coverageOrigin(meta.Origin); o != "" {
		return o
	}
	return strings.ToLower(strings.TrimSpace(meta.Origin))
}

// CoverageFrontier 计算一个任务的未覆盖前沿。taskID 索引 task_scope+assets 与身份配置；
// expID 索引 fact 锚点。纯读取，不触发任何探测。
func (s *AssetStore) CoverageFrontier(ctx context.Context, taskID, expID int64) (*CoverageFrontier, error) {
	fr := &CoverageFrontier{Enabled: true, UncoveredCells: []CoverageCell{}, UntestedVulnDomains: []VulnDomainGap{}}

	idx := newCoverageIdentities(nil)
	if profs, err := s.db.AuthProfiles(ctx, taskID); err == nil {
		idx = newCoverageIdentities(profs)
	}
	fr.IdentityCount = len(idx.all)

	rows, err := s.db.Query(`WITH `+covTargetCTE+`,
evidence AS (
  SELECT ea.asset_id,
         COALESCE(NULLIF(trim(en.payload->>'identity'),''),'anonymous') AS identity,
         COALESCE(NULLIF(trim(en.payload->>'param_pos'),''),'<none>') AS param_pos
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact' AND en.state = 'confirmed'
    AND lower(COALESCE(en.payload->>'confidence','')) <> 'inferred'
)
SELECT a.id, COALESCE(a.url,''), COALESCE(a.method,''),
       (t.id IN (SELECT asset_id FROM tested)) AS touched,
       COALESCE(array_to_json(a.params)::text,'[]'),
       COALESCE((SELECT json_agg(json_build_array(e.identity, e.param_pos)) FROM evidence e WHERE e.asset_id = a.id)::text,'[]'),
       COALESCE((SELECT json_agg(DISTINCT lower(trim(en.payload->>'vuln_domain')))
                 FROM exploration_anchors ea JOIN exploration_nodes en ON en.id = ea.node_id
                 WHERE ea.asset_id = a.id AND en.exploration_id = $2 AND en.kind = 'fact' AND en.state = 'confirmed'
                   AND NULLIF(trim(en.payload->>'vuln_domain'),'') IS NOT NULL)::text,'[]'),
       COALESCE((SELECT json_agg(DISTINCT f.vulnclass) FROM findings f
                 WHERE f.task_id = $1 AND f.vulnclass <> '' AND f.asset_ids @> to_jsonb(a.id))::text,'[]')
FROM target t JOIN assets a ON a.id = t.id
WHERE t.type='endpoint'
ORDER BY a.id`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var url, method, paramsJSON, evidenceJSON, factDomainsJSON, findingClassesJSON string
		var touched bool
		if err := rows.Scan(&id, &url, &method, &touched, &paramsJSON, &evidenceJSON, &factDomainsJSON, &findingClassesJSON); err != nil {
			return nil, err
		}
		fr.TotalRouteMethods++
		if touched {
			fr.TouchedRouteMethods++
		}
		covered := map[string]bool{}
		var ev [][]string
		_ = json.Unmarshal([]byte(evidenceJSON), &ev)
		for _, pair := range ev {
			if len(pair) == 2 {
				if key := idx.resolve(pair[0]); key != "" {
					covered[coverageCellKey(key, pair[1])] = true
				}
			}
		}
		route := url
		if route == "" {
			route = "asset#" + strconv.FormatInt(id, 10)
		}
		for _, idn := range idx.applicable(url) {
			for _, pp := range paramPositions(paramsJSON) {
				fr.TotalCells++
				if covered[coverageCellKey(idn.key, pp)] {
					fr.CoveredCells++
					continue
				}
				fr.UncoveredCellsTotal++
				if len(fr.UncoveredCells) < coverageFrontierCellCap {
					fr.UncoveredCells = append(fr.UncoveredCells, CoverageCell{Route: route, Method: method, Identity: idn.label, IdentityID: idn.key, ParamPos: pp})
				}
			}
		}
		tested := map[string]bool{}
		var fds []string
		_ = json.Unmarshal([]byte(factDomainsJSON), &fds)
		for _, d := range fds {
			tested[NormalizeVulnDomain(d)] = true
		}
		var fcs []string
		_ = json.Unmarshal([]byte(findingClassesJSON), &fcs)
		for _, c := range fcs {
			for _, d := range findingVulnDomains(c) {
				tested[d] = true
			}
		}
		for _, d := range applicableVulnDomains(url, method, parseVDParams(paramsJSON)) {
			if tested[d] {
				continue
			}
			fr.UntestedVulnDomainsTotal++
			if len(fr.UntestedVulnDomains) < coverageVulnDomainCap {
				fr.UntestedVulnDomains = append(fr.UntestedVulnDomains, VulnDomainGap{Origin: "endpoint", SinkType: d, Route: route, Method: method})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 漏洞域维度：把「已静态定位但尚未动态验证、且可在本任务已授权资产上证真」的源码 sink 并入前沿。
	// 仅在情报台账开启时读取；派发/实测仍走不变的授权闸门，这里只读聚合，不发起任何请求。
	if s.db.GetBool(SettingTaskIntelligence, false) {
		if cands, derr := s.db.DeriveSourceSinkProbeCandidates(ctx, taskID); derr == nil {
			seen := map[int64]bool{}
			for _, c := range cands {
				if c == nil || seen[c.SourceSinkID] {
					continue
				}
				seen[c.SourceSinkID] = true
				fr.UntestedVulnDomainsTotal++
				if len(fr.UntestedVulnDomains) < coverageVulnDomainCap {
					fr.UntestedVulnDomains = append(fr.UntestedVulnDomains, VulnDomainGap{
						Origin:       "source_sink",
						SourceSinkID: c.SourceSinkID,
						SinkType:     c.SinkType,
						Route:        c.RoutePath,
						Method:       c.HTTPMethod,
						AuthGap:      c.AuthGap,
						Confidence:   c.Confidence,
					})
				}
			}
		}
	}
	if fr.TotalCells > 0 {
		p := float64(fr.CoveredCells) / float64(fr.TotalCells)
		fr.Pct = &p
		fr.FrontierExhausted = fr.CoveredCells >= fr.TotalCells
	}
	return fr, nil
}

// CoverageParamPos 把 location/name 归一成覆盖格的参数位置键（与 paramPositions 同格式）；缺任一项返回 ""。
func CoverageParamPos(location, name string) string {
	loc := strings.ToLower(strings.TrimSpace(location))
	n := strings.TrimSpace(name)
	if loc == "" || n == "" {
		return ""
	}
	return loc + ":" + n
}

// authProfileLabel 从身份配置 metadata 取可读标签，取不到回落到配置 id。
func authProfileLabel(p AuthProfileRecord) string {
	var meta map[string]any
	if len(p.Metadata) > 0 {
		_ = json.Unmarshal(p.Metadata, &meta)
	}
	for _, k := range []string{"label", "name", "role", "identity", "username"} {
		if v, ok := meta[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return p.ID
}

// paramPositions 把端点 params(JSONB[]) 解析成去重的参数位置列表(location:name)，无参数给 ["<none>"]。
func paramPositions(paramsJSON string) []string {
	var arr []map[string]any
	_ = json.Unmarshal([]byte(paramsJSON), &arr)
	out := []string{}
	seen := map[string]bool{}
	for _, m := range arr {
		loc, _ := m["location"].(string)
		name, _ := m["name"].(string)
		pos := CoverageParamPos(loc, name)
		if pos == "" || seen[pos] {
			continue
		}
		seen[pos] = true
		out = append(out, pos)
	}
	if len(out) == 0 {
		return []string{"<none>"}
	}
	return out
}
