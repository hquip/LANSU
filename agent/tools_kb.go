package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

// KBStore is the minimal interface for the shared knowledge base (*db.KBStore).
type KBStore interface {
	Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error)
	Get(id int64) (*db.KBEntry, error)
	MarkUsed(id int64) error
}

var kbStore KBStore

// SetKBStore wires the shared knowledge base; nil disables the tools.
func SetKBStore(s KBStore) { kbStore = s }

const kbUnavailable = "知识库未启用：服务端没有初始化知识库存储"

func (t *ToolSet) kbSearch() actool.Tool {
	return readTool(
		"kb_search",
		"检索内部知识库（实战沉淀的方法/组件核查/取证规范，跨任务共享）。"+
			"默认只返回已采纳（approved）的条目；需要检索草稿时传 include_drafts=true。"+
			"返回摘要与 id，具体核查命令与正文用 kb_get(id) 获取。",
		obj(map[string]any{
			"q":              str("检索词（中文按二元组匹配，英文按词匹配），如「spring actuator」「nacos 未授权」「jwt 校验」"),
			"tags":           map[string]any{"type": "array", "items": str("标签"), "description": "按标签收窄（AND 语义），如 [\"web\",\"api\"]"},
			"layers":         map[string]any{"type": "array", "items": str("分层"), "description": "按知识分层收窄：general/object/infra/weakness/evidence"},
			"limit":          intp("返回条数（默认 8，最大 30）"),
			"include_drafts": map[string]any{"type": "boolean", "description": "是否包含待审草稿（默认 false）"},
			"mode":           str("检索模式（可选）：auto（默认）/ v2 / legacy"),
			"products":       map[string]any{"type": "array", "items": str("产品名"), "description": "按产品收窄（AND 语义），如 [\"spring\"]"},
			"vuln_classes":   map[string]any{"type": "array", "items": str("漏洞类"), "description": "按漏洞类收窄，如 [\"sqli\"]"},
			"cve_ids":        map[string]any{"type": "array", "items": str("CVE"), "description": "按 CVE 收窄，如 [\"CVE-2022-22947\"]"},
			"min_quality":    map[string]any{"type": "number", "description": "最低质量分（0..1，默认 0=不过滤）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return jsonResult(map[string]any{
					"count":   0,
					"enabled": false,
					"note":    kbUnavailable + "。请按现有证据继续。",
				})
			}
			var a struct {
				Q             string   `json:"q"`
				Tags          []string `json:"tags"`
				Layers        []string `json:"layers"`
				Limit         int      `json:"limit"`
				IncludeDrafts bool     `json:"include_drafts"`
				Mode          string   `json:"mode"`
				Products      []string `json:"products"`
				VulnClasses   []string `json:"vuln_classes"`
				CVEIDs        []string `json:"cve_ids"`
				MinQuality    float64  `json:"min_quality"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if strings.TrimSpace(a.Q) == "" && len(a.Tags) == 0 && len(a.Products) == 0 &&
				len(a.VulnClasses) == 0 && len(a.CVEIDs) == 0 {
				return actool.Errorf("q 或 tags/products/vuln_classes/cve_ids 至少给一个"), nil
			}
			ri := RunInfoFrom(ctx)
			taskID := t.taskID
			if taskID == 0 {
				taskID = ri.TaskID
			}
			actor := t.worker
			if actor == "" && ri.SessionID != "" {
				actor = "chat"
			}
			hits, err := kbStore.Search(db.KBSearchQuery{
				Query:        a.Q,
				Tags:         a.Tags,
				Layers:       a.Layers,
				Limit:        a.Limit,
				IncludeDraft: a.IncludeDrafts,
				Mode:         a.Mode,
				Products:     a.Products,
				VulnClasses:  a.VulnClasses,
				CVEIDs:       a.CVEIDs,
				MinQuality:   a.MinQuality,
				Actor:        actor,
				TaskID:       taskID,
			})
			if err != nil {
				return kbToolError("检索知识库", err)
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "知识库无命中。可换用组件英文名或同义词再试。",
				})
			}
			type brief struct {
				ID          int64    `json:"id"`
				Title       string   `json:"title"`
				Description string   `json:"description"`
				Tags        []string `json:"tags"`
				Layer       string   `json:"layer"`
				Status      string   `json:"status"`
				Score       float64  `json:"score"`
				Quality     float64  `json:"quality,omitempty"`
				Source      string   `json:"source,omitempty"`
				Snippet     string   `json:"snippet,omitempty"`
				Channels    []string `json:"channels,omitempty"`
			}
			out := make([]brief, 0, len(hits))
			for _, h := range hits {
				out = append(out, brief{
					ID: h.ID, Title: h.Title, Description: h.Description,
					Tags: h.Tags, Layer: h.Layer, Status: h.Status, Score: h.Score,
					Quality: h.QualityScore, Source: h.Source, Snippet: h.Snippet,
					Channels: h.Channels,
				})
			}
			return jsonResult(map[string]any{
				"count":   len(out),
				"entries": out,
				"note":    "需要详细核查步骤时用 kb_get(id)；确认有帮助后调 kb_mark_used(id) 记录采纳。",
			})
		},
	)
}

func (t *ToolSet) kbGet() actool.Tool {
	return readTool(
		"kb_get",
		"取知识库某条目的全文：详细核查方法、可复现参考命令、验证方法与误报边界。先用 kb_search 拿到 id。",
		obj(map[string]any{
			"id": idp("知识条目 id（kb_search 返回的 id）"),
		}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return actool.Errorf("kb_get 未启用: " + kbUnavailable), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id 必须是正整数"), nil
			}
			e, err := kbStore.Get(a.ID)
			if err != nil {
				return kbToolError("取知识条目", err)
			}
			return jsonResult(map[string]any{
				"id":           e.ID,
				"title":        e.Title,
				"description":  e.Description,
				"detail":       e.Detail,
				"commands":     e.Commands,
				"tags":         e.Tags,
				"layer":        e.Layer,
				"status":       e.Status,
				"confidence":   e.Confidence,
				"source":       e.Source,
				"license":      e.License,
				"products":     e.Products,
				"vuln_classes": e.VulnClasses,
				"platforms":    e.Platforms,
				"cve_ids":      e.CVEIDs,
				"uses":         e.Uses,
				"note":         "知识库条目为历史经验总结，请结合当前目标环境核验后再使用。",
			})
		},
	)
}

func (t *ToolSet) kbMarkUsed() actool.Tool {
	return writeTool(
		"kb_mark_used",
		"记录某条知识库条目在当前任务中确实有帮助（递增 uses 计数，优化后续检索排序）。",
		obj(map[string]any{
			"id": idp("知识条目 id"),
		}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return actool.Errorf("kb_mark_used 未启用: " + kbUnavailable), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id 必须是正整数"), nil
			}
			if err := kbStore.MarkUsed(a.ID); err != nil {
				return kbToolError("记录采纳", err)
			}
			return actool.Text(fmt.Sprintf("kb entry %d marked used", a.ID)), nil
		},
	)
}

func kbToolError(action string, err error) (actool.Result, error) {
	switch {
	case errors.Is(err, db.ErrKBEntryNotFound):
		return actool.Errorf("知识条目不存在（可能已被删除）"), nil
	case errors.Is(err, db.ErrKBEntryInvalid):
		return actool.Errorf(action + "失败：请求参数不合法"), nil
	}
	log.Printf("[kb] %s: %v", action, err)
	return actool.Errorf(action + "失败（服务端已记录原因）"), nil
}
