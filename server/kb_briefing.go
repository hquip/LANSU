package server

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"lansu/db"
	"lansu/vulnintel"
)

const kbBriefingHintPrefix = "[知识库简报]"

func buildTaskKBBriefingQuery(desc, goal string, goals []goalSpec) (query string, vulnClasses []string) {
	seenVC := map[string]bool{}
	parts := make([]string, 0, 2+len(goals))
	if s := strings.TrimSpace(desc); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(goal); s != "" && s != strings.TrimSpace(desc) {
		parts = append(parts, s)
	}
	for _, g := range goals {
		if vc := strings.ToLower(strings.TrimSpace(g.VulnClass)); vc != "" && !seenVC[vc] {
			seenVC[vc] = true
			vulnClasses = append(vulnClasses, vc)
		}
		if len(parts) < 5 {
			if txt := strings.TrimSpace(g.Text); txt != "" {
				parts = append(parts, txt)
			}
		}
	}
	query = strings.TrimSpace(strings.Join(parts, " "))
	if len([]rune(query)) > 240 {
		query = string([]rune(query)[:240])
	}
	return query, vulnClasses
}

func formatTaskKBBriefingHint(hits []*db.KBSearchHit) string {
	if len(hits) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(kbBriefingHintPrefix)
	b.WriteString(" 启动前自动检索到相关已采纳实战方法（按需调 kb_get(id=...) 查完整核查步骤与误报边界，命中有效后调 kb_mark_used）：\n")
	for _, h := range hits {
		if h == nil || h.KBEntry == nil {
			continue
		}
		desc := strings.TrimSpace(h.Description)
		if len([]rune(desc)) > 90 {
			desc = string([]rune(desc)[:90]) + "…"
		}
		if desc != "" {
			fmt.Fprintf(&b, "- #%d [%s] %s — %s\n", h.ID, h.Layer, h.Title, desc)
		} else {
			fmt.Fprintf(&b, "- #%d [%s] %s\n", h.ID, h.Layer, h.Title)
		}
	}
	return strings.TrimSpace(b.String())
}

// injectTaskKBBriefing proactively retrieves up to 3 approved KB entries
// matching the task description/goals on initial launch, attributing the
// retrieval to planner + task_id so kb_retrieval_logs & Evolver feedback work
// even before an agent manually remembers to invoke kb_search.
func (s *Server) injectTaskKBBriefing(t *Task, goals []goalSpec) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil || t.Store == nil {
		return
	}
	kb := s.m.pg.KB()
	if kb == nil {
		return
	}
	// Deduplicate across task resume / restart.
	if existing, err := t.Store.ListByKind(db.KindHint, 100); err == nil {
		for _, n := range existing {
			var p struct {
				Text string `json:"text"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && strings.HasPrefix(p.Text, kbBriefingHintPrefix) {
				return
			}
		}
	}
	q, vulnClasses := buildTaskKBBriefingQuery(t.Description, t.Goal, goals)
	if q == "" && len(vulnClasses) == 0 {
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	hits, err := kb.Search(db.KBSearchQuery{
		Query:       q,
		VulnClasses: vulnClasses,
		Limit:       3,
		MinQuality:  0.3,
		Actor:       "planner",
		TaskID:      taskID,
	})
	if err != nil {
		log.Printf("[kb-briefing] task %s search failed: %v", t.ID, err)
		return
	}
	text := formatTaskKBBriefingHint(hits)
	if text == "" {
		return
	}
	if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "system", nil); err != nil {
		log.Printf("[kb-briefing] task %s attach hint failed: %v", t.ID, err)
	}
}

func formatAssetKBAppendix(kb *db.KBStore, taskID int64, matches []vulnintel.AssetVulnMatch) string {
	if kb == nil || len(matches) == 0 {
		return ""
	}
	seenProd := map[string]bool{}
	seenCVE := map[string]bool{}
	var products, cves []string
	for _, mt := range matches {
		if p := strings.ToLower(strings.TrimSpace(mt.Product)); p != "" && !seenProd[p] {
			seenProd[p] = true
			products = append(products, p)
		}
		if c := strings.ToUpper(strings.TrimSpace(mt.CVEID)); c != "" && !seenCVE[c] {
			seenCVE[c] = true
			cves = append(cves, c)
		}
	}
	if len(products) == 0 && len(cves) == 0 {
		return ""
	}
	hits, err := kb.Search(db.KBSearchQuery{
		Products: products,
		CVEIDs:   cves,
		Limit:    2,
		Actor:    "vulnintel_link",
		TaskID:   taskID,
	})
	if err != nil || len(hits) == 0 {
		return ""
	}
	refs := make([]string, 0, len(hits))
	for _, h := range hits {
		if h != nil && h.KBEntry != nil {
			refs = append(refs, fmt.Sprintf("#%d %s", h.ID, h.Title))
		}
	}
	if len(refs) == 0 {
		return ""
	}
	return "；参考知识库：" + strings.Join(refs, "、") + "（按需调 kb_get 查阅）"
}
