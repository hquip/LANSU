package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"lansu/db"
)

const (
	diversityMinScopeHosts = 6  // Only activate host-diversity rotation on broad multi-host tasks.
	diversitySoftHostCap   = 12 // Warn & mark host saturated once it accumulates >=12 intents.
	diversityHardHostCap   = 20 // Hard-reject further planner intents on a single host once >=20 intents exist while >=3 other hosts remain untouched.
	leanMaxIntentAssetIDs  = 6  // Lean Mode cap on distinct asset_ids packed into a single intent to prevent shallow fan-out timeouts.
)

var (
	diversityURLRe        = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)`)
	reLargeBatchHostCount = regexp.MustCompile(`(?:^|[^\d])([1-9]\d{1,3})\s*(?:台|个)\s*(?:CT|存活|主机|子域|域名|站点)`)
)

type hostIntentCount struct {
	Host  string
	Count int
}

type hostDiversityReport struct {
	DistinctHosts    int
	HostCounts       map[string]int
	AssetHosts       map[int64]string
	SaturatedHosts   []hostIntentCount
	HardBlockedHosts map[string]int
	UntouchedHosts   []string
	HumanFocusHint   string
}

func normalizeDiversityHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(s, "."), "."))
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		s = s[:idx]
	}
	if !strings.Contains(s, ".") || strings.ContainsAny(s, " /\\") {
		return ""
	}
	return s
}

func diversityRootBucket(host string) string {
	if rd, ok := db.RootDomain(host); ok && rd != "" {
		return rd
	}
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return host
}

func extractDiversityHosts(text string, knownHosts map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range diversityURLRe.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			if h := normalizeDiversityHost(m[1]); h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	if len(out) == 0 && len(knownHosts) > 0 {
		lower := strings.ToLower(text)
		for h := range knownHosts {
			if len(h) >= 5 && strings.Contains(lower, h) && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

func analyzeHostDiversity(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) hostDiversityReport {
	rep := hostDiversityReport{
		HostCounts:       map[string]int{},
		AssetHosts:       map[int64]string{},
		HardBlockedHosts: map[string]int{},
	}
	if taskID <= 0 || as == nil || ts == nil {
		return rep
	}

	knownHosts := map[string]bool{}
	addAssetHost := func(a *db.Asset) {
		if a == nil {
			return
		}
		for _, cand := range []string{a.Domain, a.URL, a.RootDomain} {
			if h := normalizeDiversityHost(cand); h != "" {
				knownHosts[h] = true
				if a.ID > 0 {
					rep.AssetHosts[a.ID] = h
				}
				break
			}
		}
	}
	for _, typ := range []string{"subdomain", "service", "root_domain"} {
		if list, err := as.QueryByTask(taskID, typ, 200, 0); err == nil {
			for _, a := range list {
				addAssetHost(a)
			}
		}
	}
	rep.DistinctHosts = len(knownHosts)
	if rep.DistinctHosts < diversityMinScopeHosts {
		return rep
	}

	intents, err := ts.ListByKind(db.KindIntent, 400)
	if err != nil || len(intents) == 0 {
		return rep
	}
	for _, n := range intents {
		if n.State == "deleted" {
			continue
		}
		hosts := extractDiversityHosts(string(n.Payload), knownHosts)
		for _, h := range hosts {
			rep.HostCounts[h]++
		}
	}

	// Check latest active human hint so an explicit operator focus directive always wins.
	if hints, herr := ts.ListByKind(db.KindHint, 12); herr == nil {
		for _, h := range hints {
			if h.State == "active" && h.Origin == "human" {
				var p struct {
					Text string `json:"text"`
				}
				if json.Unmarshal(h.Payload, &p) == nil && strings.TrimSpace(p.Text) != "" {
					rep.HumanFocusHint = strings.ToLower(p.Text)
					break
				}
			}
		}
	}

	// Build untouched/low-coverage list spread across distinct root domains first.
	untouchedByRoot := map[string][]string{}
	for h := range knownHosts {
		if rep.HostCounts[h] <= 1 {
			rb := diversityRootBucket(h)
			untouchedByRoot[rb] = append(untouchedByRoot[rb], h)
		}
	}
	roots := make([]string, 0, len(untouchedByRoot))
	for rb := range untouchedByRoot {
		sort.Strings(untouchedByRoot[rb])
		roots = append(roots, rb)
	}
	sort.Strings(roots)
	// Round-robin across root domains so diverse product lines always appear first.
	for round := 0; len(rep.UntouchedHosts) < 16; round++ {
		added := false
		for _, rb := range roots {
			list := untouchedByRoot[rb]
			if round < len(list) {
				rep.UntouchedHosts = append(rep.UntouchedHosts, list[round])
				added = true
				if len(rep.UntouchedHosts) >= 16 {
					break
				}
			}
		}
		if !added {
			break
		}
	}

	for h, cnt := range rep.HostCounts {
		if cnt >= diversitySoftHostCap {
			rep.SaturatedHosts = append(rep.SaturatedHosts, hostIntentCount{Host: h, Count: cnt})
		}
		if cnt >= diversityHardHostCap && len(rep.UntouchedHosts) >= 3 {
			rep.HardBlockedHosts[h] = cnt
		}
	}
	sort.Slice(rep.SaturatedHosts, func(i, j int) bool {
		if rep.SaturatedHosts[i].Count != rep.SaturatedHosts[j].Count {
			return rep.SaturatedHosts[i].Count > rep.SaturatedHosts[j].Count
		}
		return rep.SaturatedHosts[i].Host < rep.SaturatedHosts[j].Host
	})
	return rep
}

// BuildPlannerHostDiversitySummary emits a focused rotation directive whenever a
// broad multi-host task has concentrated too many intents on one single host
// while other in-scope product lines remain untouched.
func BuildPlannerHostDiversitySummary(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) string {
	rep := analyzeHostDiversity(taskID, as, ts)
	if rep.DistinctHosts < diversityMinScopeHosts || len(rep.SaturatedHosts) == 0 || len(rep.UntouchedHosts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【广域任务单主机配额护栏 · 强制跨站轮转】\n")
	b.WriteString(fmt.Sprintf("当前任务共有 %d 个在范围主机/产品线，但以下单站意图严重超配（禁止继续把算力堆在同一站点上）：\n", rep.DistinctHosts))
	limitSat := min(5, len(rep.SaturatedHosts))
	for i := 0; i < limitSat; i++ {
		sh := rep.SaturatedHosts[i]
		tag := "预警，请减少分配"
		if sh.Count >= diversityHardHostCap {
			tag = "已冻结（add_intent 将自动拒绝继续向该站堆叠）"
		}
		fmt.Fprintf(&b, "- %s：已累计 %d 条意图（%s）\n", sh.Host, sh.Count, tag)
	}
	b.WriteString("请立刻将本轮新意图轮转到以下 0 覆盖 / 低覆盖的在范围产品线与主机（按根域分散）：\n- ")
	b.WriteString(strings.Join(rep.UntouchedHosts, "、"))
	b.WriteString("\n")
	return b.String()
}

// BuildPlannerLeanFocusSummary replaces aggressive breadth-rotation prompts in
// Lean Mode with a compact depth-first guard: only flags hard-saturated hosts
// (avoiding premature rotation away from promising dynamic applications).
func BuildPlannerLeanFocusSummary(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) string {
	rep := analyzeHostDiversity(taskID, as, ts)
	if rep.DistinctHosts < diversityMinScopeHosts || len(rep.HardBlockedHosts) == 0 || len(rep.UntouchedHosts) < 3 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【深度聚焦单主机上限提醒（Lean Mode）】\n")
	b.WriteString("以下单站已达到硬饱和上限（避免在同一死路反复堆叠）：\n")
	hosts := make([]string, 0, len(rep.HardBlockedHosts))
	for h := range rep.HardBlockedHosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		fmt.Fprintf(&b, "- %s（已累计 %d 条意图，已冻结）\n", h, rep.HardBlockedHosts[h])
	}
	b.WriteString("请把并发槽位优先分配给尚未饱和的高潜动态后端应用（每条意图仅聚焦 1–3 台主机，严禁单意图塞入数十台 CT 子域做浅层探活）。\n")
	return b.String()
}

// checkLeanIntentScopeFanout prevents Planner in Lean Mode from stuffing dozens
// of hosts or CT subdomains into one intent (which causes workers to burn their
// turn/time budget on shallow pings and exit exhausted).
func checkLeanIntentScopeFanout(summary string, anchors []int64) error {
	if len(anchors) > leanMaxIntentAssetIDs {
		return fmt.Errorf("【深度聚焦护栏】单条意图最多绑定 %d 个资产（当前传了 %d 个）。把过多主机塞进同一条意图会导致 Worker 浅尝辄止并超时（exhausted）；请拆分为聚焦 1–3 台高潜动态应用的纵深意图",
			leanMaxIntentAssetIDs, len(anchors))
	}
	if m := reLargeBatchHostCount.FindStringSubmatch(summary); len(m) == 2 {
		n := 0
		for _, ch := range m[1] {
			n = n*10 + int(ch-'0')
		}
		if n >= 15 {
			return fmt.Errorf("【深度聚焦护栏】单条意图描述试图批量处理 %d 台主机/子域，极易触发预算耗尽（exhausted）。Lean Mode 下请把每条意图聚焦在 1–3 台已确认的高潜动态后端应用上做深度测试", n)
		}
	}
	return nil
}

// checkPlannerIntentHostDiversity enforces the per-host hard saturation cap on
// planner-generated intents in broad multi-host tasks when multiple other
// in-scope hosts remain untouched.
func checkPlannerIntentHostDiversity(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, summary string, anchors []int64) error {
	rep := analyzeHostDiversity(taskID, as, ts)
	if len(rep.HardBlockedHosts) == 0 || len(rep.UntouchedHosts) < 3 {
		return nil
	}
	known := make(map[string]bool, len(rep.HostCounts))
	for h := range rep.HostCounts {
		known[h] = true
	}
	targets := extractDiversityHosts(summary, known)
	if len(targets) == 0 && len(anchors) > 0 {
		for _, aid := range anchors {
			if h := rep.AssetHosts[aid]; h != "" {
				targets = append(targets, h)
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	// Reject only when EVERY target host in this intent is hard-saturated (so
	// multi-host comparison intents including a fresh host are still allowed).
	blockedHost := ""
	blockedCount := 0
	for _, h := range targets {
		cnt, sat := rep.HardBlockedHosts[h]
		if !sat {
			return nil
		}
		// Honor explicit latest human focus directive mentioning this host.
		if rep.HumanFocusHint != "" && strings.Contains(rep.HumanFocusHint, h) {
			return nil
		}
		blockedHost = h
		blockedCount = cnt
	}
	suggestions := rep.UntouchedHosts
	if len(suggestions) > 8 {
		suggestions = suggestions[:8]
	}
	return fmt.Errorf("【单主机饱和护栏】主机 %s 已累计 %d 条意图（上限 %d），当前任务仍有大量未覆盖产品线。请立即切换目标，优先从以下 0 覆盖/低覆盖主机派发新意图：%s",
		blockedHost, blockedCount, diversityHardHostCap, strings.Join(suggestions, ", "))
}

const zeroProbeWindowIntents = 8

// isZeroProbeBookkeepingIntent identifies planner intents that explicitly
// forbid network testing and only perform offline record/evidence/frontier
// housekeeping. Occasional wrap-up synthesis is fine, but back-to-back
// paperwork intents waste planner+worker turns without advancing verification.
func isZeroProbeBookkeepingIntent(summary string) bool {
	low := strings.ToLower(strings.TrimSpace(summary))
	if low == "" {
		return false
	}
	markers := []string{
		"零发包",
		"零请求",
		"不发任何请求",
		"不发一个包",
		"绝不发任何",
		"只读记录层",
		"证据表裁决性核对",
		"截断存体",
		"口径审计",
		"整理成【已被前沿真正消费",
		"纯离线整理",
		"仅做记录核对",
		"zero-probe",
		"no network request",
		"do not send any request",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// checkPlannerZeroProbeIntentQuota blocks consecutive zero-probe bookkeeping
// intents when the task already dispatched one in the last 8 intents.
func checkPlannerZeroProbeIntentQuota(ts *db.ExplorationStore, summary string) error {
	if ts == nil || !isZeroProbeBookkeepingIntent(summary) {
		return nil
	}
	recent, err := ts.ListByKind(db.KindIntent, zeroProbeWindowIntents)
	if err != nil || len(recent) == 0 {
		return nil
	}
	for _, n := range recent {
		if n == nil || n.State == "deleted" {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if isZeroProbeBookkeepingIntent(p.Summary) {
			return fmt.Errorf("【零发包空转拦截】最近 %d 条意图内已存在零发包/纯记录复核类意图（#%d），禁止连续派发只读文书整理意图消耗算力。请改派携带具体实测目标（新主机/新接口/浏览器抓 XHR/双身份对照/破口纵深验证）的可执行意图；若确已无新方向请结束本轮等待。",
				zeroProbeWindowIntents, n.ID)
		}
	}
	return nil
}

// BuildPlannerBreakthroughFollowupSummary surfaces high/critical findings that
// have not yet received deep follow-up chaining intents on the same host, so
// Planner escalates real footholds before scattering across zero-signal hosts.
func BuildPlannerBreakthroughFollowupSummary(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	findings, err := ts.ListByKind(db.KindFinding, 30)
	if err != nil || len(findings) == 0 {
		return ""
	}
	intents, _ := ts.ListByKind(db.KindIntent, 80)
	return renderPlannerBreakthroughFollowup(findings, intents)
}

func renderPlannerBreakthroughFollowup(findings []*db.Node, intents []*db.Node) string {
	type breakthrough struct {
		ID        int64
		Severity  string
		VulnClass string
		Host      string
		Title     string
	}
	var pending []breakthrough
	seenHost := map[string]bool{}
	for _, f := range findings {
		if f == nil || f.State == "deleted" {
			continue
		}
		var p struct {
			Severity          string `json:"severity"`
			VulnClass         string `json:"vulnclass"`
			Name              string `json:"name"`
			Summary           string `json:"summary"`
			Evidence          string `json:"evidence"`
			Endpoint          string `json:"endpoint"`
			VerificationState string `json:"verification_state"`
			Status            string `json:"status"`
		}
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(p.Severity))
		if sev != "high" && sev != "critical" {
			continue
		}
		vs := strings.ToLower(strings.TrimSpace(p.VerificationState))
		st := strings.ToLower(strings.TrimSpace(p.Status))
		if vs == "false_positive" || st == "false_positive" {
			continue
		}
		hosts := extractDiversityHosts(p.Endpoint+" "+p.Name+" "+p.Summary+" "+p.Evidence, nil)
		if len(hosts) == 0 {
			continue
		}
		host := hosts[0]
		if seenHost[host] {
			continue
		}
		// Count post-finding non-deleted intents targeting the same host.
		postFollowups := 0
		for _, it := range intents {
			if it == nil || it.State == "deleted" {
				continue
			}
			if !f.CreatedAt.IsZero() && !it.CreatedAt.IsZero() && it.CreatedAt.Before(f.CreatedAt) {
				continue
			}
			if it.ID <= f.ID {
				continue
			}
			if strings.Contains(strings.ToLower(string(it.Payload)), host) {
				postFollowups++
			}
		}
		if postFollowups >= 2 {
			continue
		}
		title := strings.TrimSpace(p.Name)
		if title == "" {
			title = strings.TrimSpace(p.Summary)
		}
		seenHost[host] = true
		pending = append(pending, breakthrough{
			ID:        f.ID,
			Severity:  strings.ToUpper(sev),
			VulnClass: strings.TrimSpace(p.VulnClass),
			Host:      host,
			Title:     clipBriefingText(title, 110),
		})
		if len(pending) >= 4 {
			break
		}
	}
	if len(pending) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【高价值破口待纵深跟进（深度优先于盲目广度铺开）】\n")
	b.WriteString("以下主机已拿到高危/严重突破口但尚未完成充分纵深验证，优先派发串联深化意图（利用已获源码路由/凭据/鉴权绕过/写接口进一步验证高权边界或服务层风险），不要刚拿到破口就切走去扫零信息静态站：\n")
	for _, item := range pending {
		fmt.Fprintf(&b, "- finding node#%d [%s/%s] 主机=%s — %s\n", item.ID, item.Severity, item.VulnClass, item.Host, item.Title)
	}
	return b.String()
}
