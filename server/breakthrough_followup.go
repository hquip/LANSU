package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"lansu/db"
)

var breakthroughURLRe = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)`)

func extractBreakthroughHost(text string) string {
	for _, m := range breakthroughURLRe.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			h := strings.ToLower(strings.Trim(strings.TrimSpace(m[1]), "."))
			if strings.Contains(h, ".") {
				return h
			}
		}
	}
	return ""
}

func isHighValueAutoFollowupLoot(item *db.LootItem) bool {
	if item == nil {
		return false
	}
	st := strings.ToLower(strings.TrimSpace(item.Status))
	if st == "invalid" || st == "exhausted" || st == "dismissed" {
		return false
	}
	// Regex auto-extracted ("自动提取...") unverified strings frequently capture
	// placeholder/client-side tokens and spawn zero-request follow-up intents;
	// only trigger auto-followup on them once verified, while explicit worker-
	// recorded loot remains eligible.
	if st != "verified" && strings.HasPrefix(strings.TrimSpace(item.Label), "自动提取") {
		return false
	}
	// Exclude routine session_token refreshes from cloud keepalive so only genuine
	// newly-captured technical footholds trigger deterministic deepening intents.
	switch strings.ToLower(strings.TrimSpace(item.LootType)) {
	case "jwt_secret", "access_key", "db_credential", "service_credential", "ssrf_entry", "internal_cidr":
		return true
	}
	return false
}

func buildFindingFollowupSpec(f *db.DBFinding, host string) (workKey string, payload map[string]any) {
	sev := strings.ToUpper(strings.TrimSpace(f.Severity))
	vc := strings.TrimSpace(f.VulnClass)
	title := preview(firstNonEmpty(f.Name, f.Summary, vc), 110)
	workKey = "auto-followup:finding:" + host
	summary := fmt.Sprintf(
		"【高价值破口自动纵深】围绕已发现 %s/%s 漏洞（finding #%d，主机 https://%s：%s）沿同主机真实业务面深化验证：利用已获得的源码路由/配置/鉴权边界/相邻写接口核验更高权限接口、数据隔离或服务端解析风险，禁止切走泛扫无关静态站。",
		sev, vc, f.ID, host, title,
	)
	payload = map[string]any{
		"summary":       summary,
		"work_key":      workKey,
		"auto_followup": true,
		"source_kind":   "finding",
		"source_id":     f.ID,
		"target_host":   host,
		"expected_gain": 90,
		"hypothesis":    fmt.Sprintf("已确认破口（finding #%d, %s）所在主机 %s 可能存在相邻高权接口、关联凭据或可串联的深层缺陷", f.ID, vc, host),
		"verification_plan": []string{
			"先复核 finding 关联响应/源码/路由中暴露的相邻业务端点与参数结构",
			"使用已核验凭据/绕过机制或 browser/apitest 对高权读/写接口做有界对照验证",
			"仅基于真实可复现响应落库增量事实或新漏洞，无进一步可验证面则明确收口",
		},
	}
	return workKey, payload
}

func buildLootFollowupSpec(item *db.LootItem, host string) (workKey string, payload map[string]any) {
	workKey = fmt.Sprintf("auto-followup:loot:%s:%d", strings.ToLower(strings.TrimSpace(item.LootType)), item.ID)
	targetDesc := host
	if targetDesc == "" {
		targetDesc = "关联任务资产"
	} else {
		targetDesc = "https://" + host
	}
	summary := fmt.Sprintf(
		"【高价值战利品自动纵深】针对已获取的 %s 凭据/锚点（loot #%d「%s」，目标 %s）开展边界验证：在授权范围内核验该凭据/入口可访问的受保护接口、签名或管理功能与权限边界，产出实证后及时写回。",
		item.LootType, item.ID, preview(item.Label, 80), targetDesc,
	)
	payload = map[string]any{
		"summary":       summary,
		"work_key":      workKey,
		"auto_followup": true,
		"source_kind":   "loot",
		"source_id":     item.ID,
		"target_host":   host,
		"expected_gain": 85,
		"hypothesis":    fmt.Sprintf("已捕获 %s（loot #%d）可在授权范围内解锁更高权接口或跨边界功能", item.LootType, item.ID),
	}
	return workKey, payload
}

func hasExistingFollowupOrActiveOnHost(intents []*db.Node, workKey, host string) bool {
	lowHost := strings.ToLower(strings.TrimSpace(host))
	for _, n := range intents {
		if n == nil || n.State == "deleted" {
			continue
		}
		var p struct {
			WorkKey string `json:"work_key"`
			Summary string `json:"summary"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if workKey != "" && p.WorkKey == workKey {
			return true
		}
		if lowHost != "" && (n.State == "open" || n.State == "running") {
			if strings.Contains(strings.ToLower(p.Summary), lowHost) {
				return true
			}
		}
	}
	return false
}

// maybeEnqueueBreakthroughFollowupForFinding deterministically enqueues a
// high-priority deepening intent when a high/critical finding lands on a
// running task, deduplicated per host via work_key.
func (s *Server) maybeEnqueueBreakthroughFollowupForFinding(ctx context.Context, f *db.DBFinding) int64 {
	if s == nil || s.m == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return 0
	}
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if sev != "high" && sev != "critical" {
		return 0
	}
	vs := strings.ToLower(strings.TrimSpace(f.VerificationState))
	st := strings.ToLower(strings.TrimSpace(f.Status))
	if vs == "false_positive" || st == "false_positive" {
		return 0
	}
	taskIDStr := strconv.FormatInt(*f.TaskID, 10)
	task := s.m.ResolveTask(taskIDStr)
	if !s.canAutoEnqueueFollowup(task) {
		return 0
	}
	host := extractBreakthroughHost(f.Name + " " + f.Summary + " " + f.Evidence)
	if host == "" {
		return 0
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 100)
	if err != nil {
		return 0
	}
	workKey, payload := buildFindingFollowupSpec(f, host)
	if hasExistingFollowupOrActiveOnHost(intents, workKey, host) {
		return 0
	}
	anchors := s.resolveHostAssetIDs(*f.TaskID, host)
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	id, err := task.Store.AddIntent(payload, 10, anchors, "system")
	if err != nil {
		log.Printf("[breakthrough] task #%d auto follow-up for finding #%d skipped: %v", *f.TaskID, f.ID, err)
		return 0
	}
	if f.NodeID != nil && *f.NodeID > 0 {
		_ = task.Store.Link(*f.NodeID, db.RelDerivedFrom, id)
	}
	s.emitBreakthroughActivity(task, id, host, fmt.Sprintf("高危漏洞 #%d（%s）", f.ID, preview(firstNonEmpty(f.Name, f.VulnClass), 60)))
	task.Notify()
	return id
}

// maybeEnqueueBreakthroughFollowupsForTask scans recent high/critical findings
// and high-value loot after a worker intent settles and deterministically
// queues at most one top-priority deepening intent per breakthrough foothold.
func (s *Server) maybeEnqueueBreakthroughFollowupsForTask(ctx context.Context, taskID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return
	}
	task := s.m.ResolveTask(strconv.FormatInt(taskID, 10))
	if !s.canAutoEnqueueFollowup(task) {
		return
	}
	// 1. Check recent high/critical findings on this task.
	if findings, err := s.m.pg.ListFindings(40); err == nil {
		for _, f := range findings {
			if f == nil || f.TaskID == nil || *f.TaskID != taskID {
				continue
			}
			if s.maybeEnqueueBreakthroughFollowupForFinding(ctx, f) > 0 {
				break // enqueue at most one finding follow-up per settle tick
			}
		}
	}
	// 2. Check recent high-value loot (jwt_secret, access_key, db/service cred, ssrf_entry, internal_cidr).
	page, err := s.m.pg.ListLoot(ctx, db.LootFilter{TaskID: taskID, Limit: 15})
	if err != nil || page == nil || len(page.Items) == 0 {
		return
	}
	intents, ierr := task.Store.ListByKind(db.KindIntent, 100)
	if ierr != nil {
		return
	}
	for _, item := range page.Items {
		if !isHighValueAutoFollowupLoot(item) {
			continue
		}
		host := extractBreakthroughHost(item.Label + " " + item.Evidence + " " + item.Secret["endpoint"] + " " + item.Secret["url"] + " " + item.Secret["host"])
		if host == "" && item.Secret["host"] != "" {
			if u, perr := url.Parse("http://" + item.Secret["host"]); perr == nil && strings.Contains(u.Hostname(), ".") {
				host = strings.ToLower(u.Hostname())
			}
		}
		anchors := append([]int64(nil), item.AssetIDs...)
		if len(anchors) == 0 && host != "" {
			anchors = s.resolveHostAssetIDs(taskID, host)
		}
		if host == "" && len(anchors) == 0 {
			continue // never enqueue an anchorless "目标 关联任务资产" follow-up intent
		}
		workKey, payload := buildLootFollowupSpec(item, host)
		if hasExistingFollowupOrActiveOnHost(intents, workKey, host) {
			continue
		}
		if len(anchors) > 0 {
			payload["asset_ids"] = anchors
		}
		id, aerr := task.Store.AddIntent(payload, 10, anchors, "system")
		if aerr != nil {
			continue
		}
		if item.NodeID != nil && *item.NodeID > 0 {
			_ = task.Store.Link(*item.NodeID, db.RelDerivedFrom, id)
		}
		s.emitBreakthroughActivity(task, id, firstNonEmpty(host, item.Label), fmt.Sprintf("高价值战利品 #%d（%s）", item.ID, item.LootType))
		task.Notify()
		break // enqueue at most one loot follow-up per settle tick
	}
}

func (s *Server) canAutoEnqueueFollowup(task *Task) bool {
	if s == nil || task == nil || task.Store == nil {
		return false
	}
	st := task.lifecycleSnapshot()
	if st.Status != "running" || st.Paused || st.Queued {
		return false
	}
	if s.engine != nil && (s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) || s.engine.isSettling(task.ID)) {
		return false
	}
	return true
}

func (s *Server) resolveHostAssetIDs(taskID int64, host string) []int64 {
	if s == nil || s.m == nil || s.m.assets == nil || taskID <= 0 || host == "" {
		return nil
	}
	var ids []int64
	seen := map[int64]bool{}
	for _, typ := range []string{"service", "subdomain", "endpoint"} {
		list, err := s.m.assets.QueryByTask(taskID, typ, 100, 0)
		if err != nil {
			continue
		}
		for _, a := range list {
			if a == nil || a.ID <= 0 || seen[a.ID] {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(a.Domain), host) || strings.Contains(strings.ToLower(a.URL), host) {
				seen[a.ID] = true
				ids = append(ids, a.ID)
				if len(ids) >= 3 {
					return ids
				}
			}
		}
	}
	return ids
}

func (s *Server) emitBreakthroughActivity(task *Task, intentID int64, target, sourceLabel string) {
	act := db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("【高价值破口自动纵深】检测到%s，已自动生成置顶纵深跟进意图 #%d（目标：%s）", sourceLabel, intentID, target),
	}
	if s.engine != nil {
		s.engine.emitActivity(task, act)
	} else if task.Store != nil {
		_, _ = task.Store.AppendActivity(act)
	}
	log.Printf("[breakthrough] task %s enqueued priority-10 follow-up intent #%d for %s (%s)", task.ID, intentID, sourceLabel, target)
}
