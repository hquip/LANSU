package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"

	"lansu/vulnintel"
	actool "xbai/tool"
)

var vulnintelStore *vulnintel.Store

// SetVulnIntelStore wires the shared vulnerability intelligence store; nil disables the tools.
func SetVulnIntelStore(s *vulnintel.Store) { vulnintelStore = s }

var cweSkillIndex atomic.Value // map[string][]string

// SetCweSkillIndex wires the CWE->skills mapping.
func SetCweSkillIndex(idx map[string][]string) { cweSkillIndex.Store(idx) }

func relatedSkillsFor(cwes []string) []string {
	raw, _ := cweSkillIndex.Load().(map[string][]string)
	if len(raw) == 0 || len(cwes) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range cwes {
		for _, s := range raw[strings.ToUpper(strings.TrimSpace(c))] {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

type vulnDetailWithSkills struct {
	*vulnintel.VulnDetail
	RelatedSkills []string `json:"related_skills,omitempty"`
	SkillNote     string   `json:"skill_note,omitempty"`
}

func (t *ToolSet) searchVulns() actool.Tool {
	return readTool(
		"search_vulns",
		"按组件名检索公开已知漏洞库（NVD + GitHub Advisory Database + CISA KEV 清单 + FIRST EPSS 评分）。"+
			"识别出目标组件（Web 中间件/框架/服务/固件等）后先查这里：有 KEV 标记表示已在野活跃利用、优先级最高；"+
			"默认排序：KEV > EPSS > 版本区间命中 > CVSS。传 version 参数可做结构化版本区间判断（version_in_range）。",
		obj(map[string]any{
			"product": str("组件名，如 httpd / nginx / thinkphp / tomcat / weblogic；支持 % 通配"),
			"vendor":  str("厂商名过滤（可选），如 apache / oracle，用于区分同名组件"),
			"version": str("目标版本号（可选，如 2.4.49）：用于结构化区间比对与 CPE 版本段标注"),
			"limit":   intp("返回条数上限（默认 20，最大 50）"),
		}, "product"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("search_vulns 未启用: 漏洞情报库未初始化"), nil
			}
			var a struct {
				Product string `json:"product"`
				Vendor  string `json:"vendor"`
				Version string `json:"version"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Product) == "" {
				return actool.Errorf("product 不能为空"), nil
			}
			hits, err := vulnintelStore.SearchVulns(ctx, a.Vendor, a.Product, a.Version, a.Limit)
			if err != nil {
				return actool.Errorf("检索漏洞失败: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "该组件名在情报库无命中（可尝试常见 CPE 缩写如 httpd/iis，或确认同步已完成）",
				})
			}
			kev := 0
			var allCWEs []string
			for _, h := range hits {
				if h.KEV {
					kev++
				}
				allCWEs = append(allCWEs, h.Cwes...)
			}
			res := map[string]any{
				"count":           len(hits),
				"kev_count":       kev,
				"vulnerabilities": hits,
				"note":            "kev=true 表示 CISA 已收录的在野利用漏洞；可用 get_vuln 查看完整 CPE 版本区间与官方公告链接",
			}
			if skills := relatedSkillsFor(allCWEs); len(skills) > 0 {
				res["related_skills"] = skills
			}
			return jsonResult(res)
		},
	)
}

func (t *ToolSet) getVuln() actool.Tool {
	return readTool(
		"get_vuln",
		"获取单条已知漏洞的完整详情：原始描述、CVSS 评分与向量、是否 CISA KEV、EPSS 评分、CPE 版本影响范围与官方公告/补丁参考链接。",
		obj(map[string]any{
			"cve_id": str("CVE 编号，如 CVE-2021-41773"),
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("get_vuln 未启用: 漏洞情报库未初始化"), nil
			}
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id 不能为空"), nil
			}
			d, err := vulnintelStore.GetVuln(ctx, a.CVEID)
			if err != nil {
				return actool.Errorf("查询漏洞失败: " + err.Error()), nil
			}
			if d == nil {
				return actool.Errorf(a.CVEID + " 不在情报库中（库只收录公开同步的数据源）"), nil
			}
			if skills := relatedSkillsFor(d.Cwes); len(skills) > 0 {
				return jsonResult(vulnDetailWithSkills{
					VulnDetail:    d,
					RelatedSkills: skills,
					SkillNote:     "这些方法论 skill 覆盖该漏洞的 CWE 分类，可用于指导验证步骤与证据采集",
				})
			}
			return jsonResult(d)
		},
	)
}

func (t *ToolSet) searchRecentCritical() actool.Tool {
	return readTool(
		"search_recent_critical",
		"查询最近披露的高危漏洞（CVSS>=9.0 或 CISA KEV）。用于按时间窗口排查近期新披露的高危 CVE 与受影响产品列表。",
		obj(map[string]any{
			"days":  intp("回看天数（默认 7，最大 90）"),
			"limit": intp("返回条数上限（默认 20，最大 100）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("search_recent_critical 未启用: 漏洞情报库未初始化"), nil
			}
			var a struct {
				Days  int `json:"days"`
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Days < 0 {
				return actool.Errorf("days 不能为负"), nil
			}
			if a.Days > 90 {
				a.Days = 90
			}
			hits, err := vulnintelStore.SearchRecentCritical(ctx, a.Days, a.Limit)
			if err != nil {
				return actool.Errorf("查询近期高危漏洞失败: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "最近窗口内情报库暂无新的高危漏洞记录",
				})
			}
			undet := 0
			for _, h := range hits {
				if h.VersionUndetermined {
					undet++
				}
			}
			return jsonResult(map[string]any{
				"count":                len(hits),
				"version_undetermined": undet,
				"vulnerabilities":      hits,
				"note":                 "version_undetermined=true 表示 NVD 尚未填充结构化版本区间，可结合 get_vuln 查看厂商公告确认影响版本",
			})
		},
	)
}

func (t *ToolSet) getPoc() actool.Tool {
	return readTool(
		"get_poc",
		"查询单条已知 CVE 在情报库中聚合的公开参考仓库与验证条目列表（仅返回元数据链接与说明，不自动下载或执行）。",
		obj(map[string]any{
			"cve_id": str("CVE 编号，如 CVE-2021-41773"),
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("get_poc 未启用: 漏洞情报库未初始化"), nil
			}
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id 不能为空"), nil
			}
			hits, err := vulnintelStore.GetPoCs(ctx, a.CVEID)
			if err != nil {
				return actool.Errorf("查询参考条目失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count": len(hits),
				"pocs":  hits,
			})
		},
	)
}
