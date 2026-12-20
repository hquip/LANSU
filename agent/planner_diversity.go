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
)

var diversityURLRe = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)`)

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
