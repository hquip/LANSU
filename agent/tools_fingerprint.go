package agent

import (
	"context"
	"encoding/json"
	"sort"

	"lansu/db"
	"lansu/recon/fingerprint"
	"lansu/recon/fingerprint/templates"
	actool "xbai/tool"
)

// fingerprintAssets is a deterministic, low-token recon front-end: it runs the
// offline lansu/recon/fingerprint engine over caller-supplied asset signals
// (response headers / cookies / body / title / favicon mmh3) — no network
// request and no check execution — to derive technology-stack tags, select the
// matching low-noise known-vuln templates, and (when bound to a task asset)
// merge the tags back onto the asset's technologies. The returned memory_tags
// are the exact tech-stack filter the agent should pass to query_memory, so the
// LLM spends its budget on business/logic flaws instead of mechanical fingerprinting.
func (t *ToolSet) fingerprintAssets() actool.Tool {
	return writeTool(
		"fingerprint_assets",
		"对资产响应信号【确定性·离线】做技术栈/框架/中间件指纹识别，并据指纹精准选出对应的低噪已知漏洞模板清单。仅本地规则匹配，不发任何请求、不执行任何扫描。\n"+
			"入参 assets：数组，每项 {url?, headers{}, cookies[], body, title, favicon_mmh3, status_code}（也可直接传单个这样的对象）。拿到目标的响应头/Cookie/正文/favicon 后用本工具，不要让模型凭空猜技术栈。\n"+
			"当某项带 url 且在任务内时，识别出的技术栈标签会 merge 回该资产的 technologies（经资产闸门），并自动入范围。\n"+
			"返回 {assets:[{url, techs:[...], matches:[{tech,category,confidence}]}], memory_tags:[...], suggested_templates:[{id,name,tech,severity}], notes}。把 memory_tags 作为 tags 传给 query_memory 检索同技术栈历史经验，按 suggested_templates 精准验证低噪已知漏洞，LLM 算力留给业务与逻辑漏洞。",
		obj(map[string]any{
			"assets": map[string]any{
				"type":        "array",
				"description": "待识别资产信号数组（也可直接传单个这样的对象）",
				"items": obj(map[string]any{
					"url":          str("可选：资产 URL；填且在任务内时把识别出的技术栈标签 merge 回该资产"),
					"headers":      map[string]any{"type": "object", "description": "响应头键值对，如 {\"Server\":\"nginx\"}"},
					"cookies":      map[string]any{"type": "array", "items": str("Set-Cookie 或 Cookie 条目")},
					"body":         str("响应正文片段（用于匹配 generator/标记）"),
					"title":        str("页面标题"),
					"favicon_mmh3": str("favicon 的 mmh3 哈希"),
					"status_code":  map[string]any{"type": "integer", "description": "HTTP 状态码"},
				}),
			},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			type sigIn struct {
				URL         string            `json:"url"`
				Headers     map[string]string `json:"headers"`
				Cookies     []string          `json:"cookies"`
				Body        string            `json:"body"`
				Title       string            `json:"title"`
				FaviconMMH3 string            `json:"favicon_mmh3"`
				StatusCode  int               `json:"status_code"`
			}
			var a struct {
				Assets []sigIn `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if len(a.Assets) == 0 {
				// 兼容直接传单个信号对象。
				var single sigIn
				if err := json.Unmarshal(in, &single); err == nil && hasSignal(single.Headers, single.Cookies, single.Body, single.Title, single.FaviconMMH3) {
					a.Assets = []sigIn{single}
				}
			}
			if len(a.Assets) == 0 {
				return actool.Errorf("assets 不能为空（至少提供 headers/cookies/body/title/favicon_mmh3 之一）"), nil
			}

			taskID := t.taskID
			var blockRules []db.AssetInterceptRule
			var allowRules []db.AssetInterceptRule
			if t.as != nil {
				blockRules, _ = t.as.ListAssetInterceptRules()
				if taskID > 0 {
					if tb, ta, err := t.as.TaskInterceptRulesSplit(taskID); err == nil {
						blockRules = append(blockRules, tb...)
						allowRules = ta
					}
				}
			}

			type matchOut struct {
				Tech       string `json:"tech"`
				Category   string `json:"category"`
				Confidence string `json:"confidence"`
			}
			type assetOut struct {
				URL     string     `json:"url,omitempty"`
				Techs   []string   `json:"techs"`
				Matches []matchOut `json:"matches,omitempty"`
				Note    string     `json:"note,omitempty"`
			}

			memTags := map[string]bool{}
			var allMatches []fingerprint.Match
			var out []assetOut

			for _, s := range a.Assets {
				matches := fingerprint.Fingerprint(fingerprint.Signals{
					Headers:     s.Headers,
					Cookies:     s.Cookies,
					Body:        s.Body,
					Title:       s.Title,
					FaviconMMH3: s.FaviconMMH3,
					StatusCode:  s.StatusCode,
				})
				allMatches = append(allMatches, matches...)
				tags := fingerprint.Tags(matches)
				for _, tg := range tags {
					memTags[tg] = true
				}

				ao := assetOut{URL: s.URL, Techs: tags}
				for i, m := range matches {
					if i >= 50 {
						break
					}
					ao.Matches = append(ao.Matches, matchOut{Tech: m.Tech, Category: m.Category, Confidence: m.Confidence})
				}

				// 写回：带 url 且在任务内时，把技术栈标签 merge 回该资产的 technologies。
				if s.URL != "" && taskID > 0 && t.as != nil && len(tags) > 0 {
					if d := db.EvaluateAssetGate(blockRules, allowRules, nil, nil, []string{s.URL}); !d.Allowed {
						ao.Note = "未写回：" + d.Reason
					} else {
						req := db.UpsertHTTPServiceReq{URL: s.URL, Technologies: tags, TaskID: taskID}
						if s.StatusCode > 0 {
							sc := s.StatusCode
							req.StatusCode = &sc
						}
						if s.Title != "" {
							req.PageTitle = s.Title
						}
						if s.FaviconMMH3 != "" {
							req.FaviconMMH3 = s.FaviconMMH3
						}
						id, err := t.as.UpsertHTTPService(req)
						if err != nil {
							ao.Note = "写回失败：" + err.Error()
						} else {
							t.writes.Assets++
							t.anchorOwner(id)
							var sourceNodeID *int64
							if t.ownerNode > 0 {
								nodeID := t.ownerNode
								sourceNodeID = &nodeID
							}
							summary := "Agent 通过 fingerprint_assets 写回技术栈指纹"
							_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
							_ = t.as.AddAutoScope(taskID, "service", "", s.URL, "")
						}
					}
				}
				out = append(out, ao)
			}

			tmpls := templates.SelectTemplates(allMatches)
			type tmplOut struct {
				ID       string   `json:"id"`
				Name     string   `json:"name"`
				Tech     []string `json:"tech"`
				Severity string   `json:"severity"`
			}
			var suggested []tmplOut
			for i, tp := range tmpls {
				if i >= 50 {
					break
				}
				suggested = append(suggested, tmplOut{ID: tp.ID, Name: tp.Name, Tech: tp.Tech, Severity: tp.Severity})
			}

			tagList := make([]string, 0, len(memTags))
			for k := range memTags {
				tagList = append(tagList, k)
			}
			sort.Strings(tagList)

			res := map[string]any{
				"assets":              out,
				"memory_tags":         tagList,
				"suggested_templates": suggested,
				"notes":               "memory_tags 作为 tags 传给 query_memory 检索同技术栈历史经验；suggested_templates 为按指纹精选的低噪已知漏洞模板清单（需你另行用现有工具去实际验证，本工具不执行扫描）。",
			}
			return jsonResult(res)
		},
	)
}

func hasSignal(headers map[string]string, cookies []string, body, title, favicon string) bool {
	return len(headers) > 0 || len(cookies) > 0 || body != "" || title != "" || favicon != ""
}
