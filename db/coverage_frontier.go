package db

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

// 覆盖型(∀)完备性：未覆盖前沿作为一等状态
//
// 维度：模块/路由 × 接口(方法) × 身份 × 参数位置。覆盖面取任务范围内 type='endpoint' 的资产
// （复用 covTargetCTE 的 scope 匹配与 fact 锚点口径），「已覆盖」= 该端点已被 fact 节点锚过
// （与 TaskCoverage 同口径）。身份取 task_auth_profiles 配置集合并上 anonymous 基线；参数位置
// 取端点 params 的 location:name。这是给 Planner 的粗略参考量（不是精确度量，与 Coverage 同性质）：
// Pct 给出路由×方法层面的可量化覆盖率，UncoveredCells 把未覆盖面按身份×参数位置展开，明确告诉
// Planner 还有哪些格没测，构成 ∀ 停机判据的依据。不改动任何授权闸门，仅读取已有记录。

// CoverageCell 是未覆盖前沿里的一格。
type CoverageCell struct {
	Route    string `json:"route"`     // 模块/路由（接口 URL）
	Method   string `json:"method"`    // 接口方法（GET/POST…）
	Identity string `json:"identity"`  // 身份标签（task_auth_profiles 或 anonymous）
	ParamPos string `json:"param_pos"` // 参数位置（location:name，无参数为 <none>）
}

// CoverageFrontier 是覆盖型任务的未覆盖前沿与可量化完备性度量。
type CoverageFrontier struct {
	Enabled             bool           `json:"enabled"`
	Mode                string         `json:"mode"`                  // achieve|cover
	TotalRouteMethods   int            `json:"total_route_methods"`   // 范围内路由×方法总数
	CoveredRouteMethods int            `json:"covered_route_methods"` // 已被 fact 碰过的路由×方法数
	Pct                 *float64       `json:"pct"`                   // 覆盖率；分母 0 时 null
	IdentityCount       int            `json:"identity_count"`        // 身份维度基数（含 anonymous）
	UncoveredCells      []CoverageCell `json:"uncovered_cells"`       // 未覆盖前沿样本（已截断）
	UncoveredCellsTotal int            `json:"uncovered_cells_total"` // 未覆盖格总数（未截断）
	FrontierExhausted   bool           `json:"frontier_exhausted"`    // 前沿是否已耗尽
}

const coverageFrontierCellCap = 200

// CoverageFrontier 计算一个任务的未覆盖前沿。taskID 索引 task_scope+assets 与身份配置；
// expID 索引 fact 锚点。纯读取，不触发任何探测。
func (s *AssetStore) CoverageFrontier(ctx context.Context, taskID, expID int64) (*CoverageFrontier, error) {
	fr := &CoverageFrontier{Enabled: true, UncoveredCells: []CoverageCell{}}

	identities := []string{"anonymous"}
	if profs, err := s.db.AuthProfiles(ctx, taskID); err == nil {
		for _, p := range profs {
			identities = append(identities, authProfileLabel(p))
		}
	}
	fr.IdentityCount = len(identities)

	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT a.id, COALESCE(a.url,''), COALESCE(a.method,''),
       (t.id IN (SELECT asset_id FROM tested)) AS tested,
       COALESCE(array_to_json(a.params)::text,'[]')
FROM target t JOIN assets a ON a.id = t.id
WHERE t.type='endpoint'
ORDER BY a.id`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var url, method, paramsJSON string
		var tested bool
		if err := rows.Scan(&id, &url, &method, &tested, &paramsJSON); err != nil {
			return nil, err
		}
		fr.TotalRouteMethods++
		if tested {
			fr.CoveredRouteMethods++
			continue
		}
		route := url
		if route == "" {
			route = "asset#" + strconv.FormatInt(id, 10)
		}
		positions := paramPositions(paramsJSON)
		for _, idn := range identities {
			for _, pp := range positions {
				fr.UncoveredCellsTotal++
				if len(fr.UncoveredCells) < coverageFrontierCellCap {
					fr.UncoveredCells = append(fr.UncoveredCells, CoverageCell{Route: route, Method: method, Identity: idn, ParamPos: pp})
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if fr.TotalRouteMethods > 0 {
		p := float64(fr.CoveredRouteMethods) / float64(fr.TotalRouteMethods)
		fr.Pct = &p
		fr.FrontierExhausted = fr.CoveredRouteMethods >= fr.TotalRouteMethods
	}
	return fr, nil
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
		pos := strings.TrimSpace(loc + ":" + name)
		if pos == ":" || seen[pos] {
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
