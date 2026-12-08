package db

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

// 覆盖型(∀)完备性：未覆盖前沿作为一等状态
//
// 口径（UI 概览、Planner 提示与 ∀ 停机门统一使用）：覆盖单元是「格」= 路由 × 方法 × 身份 × 参数位置。
// 覆盖面取任务范围内 type='endpoint' 的资产（复用 covTargetCTE 的 scope 匹配）；身份取 task_auth_profiles
// 配置集合并上 anonymous 基线；参数位置取端点 params 的 location:name（无参数为 <none>）。
// 一格「已覆盖」要求该端点上有一条锚定的 fact：state=confirmed、confidence 不是 inferred，且它声明的
// 身份与参数位置正好落在这一格（fact payload 的 identity / param_pos；未声明身份按 anonymous，
// 未声明参数位置只算 <none> 格）。一条 fact 不再能让整个端点的所有格消失。
// TotalRouteMethods/TouchedRouteMethods 只作「端点触达率」参考，不参与停机判据。
// 这是给 Planner 的粗略参考量，不改动任何授权闸门，仅读取已有记录。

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
	TotalCells          int            `json:"total_cells"`           // 范围内 路由×方法×身份×参数位置 格总数
	CoveredCells        int            `json:"covered_cells"`         // 有对应身份+参数位置证据的格数
	Pct                 *float64       `json:"pct"`                   // 格覆盖率 = CoveredCells/TotalCells；分母 0 时 null
	TotalRouteMethods   int            `json:"total_route_methods"`   // 范围内路由×方法总数（端点触达率分母，仅参考）
	TouchedRouteMethods int            `json:"touched_route_methods"` // 被任意 fact 锚过的路由×方法数（端点触达，仅参考）
	IdentityCount       int            `json:"identity_count"`        // 身份维度基数（含 anonymous）
	UncoveredCells      []CoverageCell `json:"uncovered_cells"`       // 未覆盖前沿样本（已截断）
	UncoveredCellsTotal int            `json:"uncovered_cells_total"` // 未覆盖格总数（未截断）
	FrontierExhausted   bool           `json:"frontier_exhausted"`    // 所有格均已覆盖
}

const coverageFrontierCellCap = 200

// coverageCellKey 是格内身份×参数位置的比较键（身份大小写不敏感）。
func coverageCellKey(identity, paramPos string) string {
	return strings.ToLower(strings.TrimSpace(identity)) + "\x00" + strings.TrimSpace(paramPos)
}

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
       COALESCE((SELECT json_agg(json_build_array(e.identity, e.param_pos)) FROM evidence e WHERE e.asset_id = a.id)::text,'[]')
FROM target t JOIN assets a ON a.id = t.id
WHERE t.type='endpoint'
ORDER BY a.id`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var url, method, paramsJSON, evidenceJSON string
		var touched bool
		if err := rows.Scan(&id, &url, &method, &touched, &paramsJSON, &evidenceJSON); err != nil {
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
				covered[coverageCellKey(pair[0], pair[1])] = true
			}
		}
		route := url
		if route == "" {
			route = "asset#" + strconv.FormatInt(id, 10)
		}
		for _, idn := range identities {
			for _, pp := range paramPositions(paramsJSON) {
				fr.TotalCells++
				if covered[coverageCellKey(idn, pp)] {
					fr.CoveredCells++
					continue
				}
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
		pos := strings.TrimSpace(strings.ToLower(strings.TrimSpace(loc)) + ":" + strings.TrimSpace(name))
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
