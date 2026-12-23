package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"lansu/db"
)

const (
	workerBriefingMaxFacts       = 12
	workerBriefingMaxReflections = 6
	workerBriefingMaxChars       = 3600
)

// buildWorkerTargetBriefing pre-fetches a compact, target-scoped digest of
// recent observed/inferred facts and failure reflections matching this intent's
// anchored assets or hostnames. Injecting it into the dynamic prompt tail lets
// the worker start with target context immediately instead of burning 10-20
// turns paging list_facts across hundreds of unrelated task facts.
func buildWorkerTargetBriefing(ts *db.ExplorationStore, intent *db.Node, anchoredAssets []*db.Asset) string {
	if ts == nil || intent == nil {
		return ""
	}
	assetIDSet := map[int64]bool{}
	for _, aid := range intentAssetIDs(intent) {
		if aid > 0 {
			assetIDSet[aid] = true
		}
	}
	hostSet := map[string]bool{}
	for _, a := range anchoredAssets {
		if a == nil {
			continue
		}
		if a.ID > 0 {
			assetIDSet[a.ID] = true
		}
		for _, cand := range []string{a.Domain, a.URL, a.RootDomain} {
			if h := normalizeDiversityHost(cand); h != "" {
				hostSet[h] = true
			}
		}
	}
	for _, h := range extractDiversityHosts(string(intent.Payload), hostSet) {
		hostSet[h] = true
	}
	if len(assetIDSet) == 0 && len(hostSet) == 0 {
		return ""
	}

	facts, _ := ts.ListByKind(db.KindFact, 160)
	refs, _ := ts.ListReflections(true, 40)
	return renderWorkerTargetBriefing(facts, refs, assetIDSet, hostSet)
}

func renderWorkerTargetBriefing(facts []*db.Node, refs []db.Reflection, assetIDSet map[int64]bool, hostSet map[string]bool) string {
	matchesHost := func(text string) bool {
		if len(hostSet) == 0 || strings.TrimSpace(text) == "" {
			return false
		}
		low := strings.ToLower(text)
		for h := range hostSet {
			if len(h) >= 4 && strings.Contains(low, h) {
				return true
			}
		}
		return false
	}

	var matchedFacts []string
	for _, f := range facts {
		if f == nil || f.State == db.StateOrigin || f.State == "deleted" {
			continue
		}
		hit := false
		for _, aid := range f.Anchors {
			if assetIDSet[aid] {
				hit = true
				break
			}
		}
		var p struct {
			Summary    string `json:"summary"`
			Confidence string `json:"confidence"`
			Evidence   string `json:"evidence"`
		}
		_ = json.Unmarshal(f.Payload, &p)
		summary := strings.TrimSpace(p.Summary)
		if summary == "" {
			continue
		}
		if !hit && !matchesHost(summary+" "+p.Evidence) {
			continue
		}
		tag := "fact"
		if p.Confidence != "" {
			tag = p.Confidence
		}
		matchedFacts = append(matchedFacts, fmt.Sprintf("- [fact#%d %s] %s", f.ID, tag, clipBriefingText(summary, 220)))
		if len(matchedFacts) >= workerBriefingMaxFacts {
			break
		}
	}

	var matchedRefs []string
	for _, r := range refs {
		if !matchesHost(r.Target + " " + r.FailedAction + " " + r.RootCause) {
			continue
		}
		line := fmt.Sprintf("- [%s ×%d] 目标=%s | 根因=%s",
			r.Category, max(1, r.HitCount),
			clipBriefingText(r.Target, 60),
			clipBriefingText(r.RootCause, 120))
		if ns := strings.TrimSpace(r.NextStrategy); ns != "" {
			line += " | 转向=" + clipBriefingText(ns, 100)
		}
		matchedRefs = append(matchedRefs, line)
		if len(matchedRefs) >= workerBriefingMaxReflections {
			break
		}
	}

	if len(matchedFacts) == 0 && len(matchedRefs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本目标历史事实与避坑简报（平台已自动按主机/资产预取，禁止开局再用 list_facts 翻页重读）】\n")
	if len(matchedFacts) > 0 {
		b.WriteString("已核实相关事实（最新在前，详情按需 node_detail(id)）：\n")
		for _, line := range matchedFacts {
			if b.Len()+len(line)+1 > workerBriefingMaxChars {
				break
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if len(matchedRefs) > 0 && b.Len() < workerBriefingMaxChars-120 {
		b.WriteString("同目标历史失败反思（严禁原样重复）：\n")
		for _, line := range matchedRefs {
			if b.Len()+len(line)+1 > workerBriefingMaxChars {
				break
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func clipBriefingText(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}
