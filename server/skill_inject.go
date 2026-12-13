package server

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"lansu/db"

	"xbai/skill"
)

// Auto-injection of matching Skill playbooks and reusable loot.
//
// Routing (skill_routing.go) narrows the operator-permitted skills to a relevant
// subset but still relies on the model to call the Skill meta-tool to read a
// playbook, and on dispatch_loot_pivots to reuse stored loot. In practice both
// stay idle (skill_usage=0, loot unused), so the model rediscovers from scratch
// and burns output tokens.
//
// These helpers let the server inject, into the agent's dynamic prompt tail, the
// best-matching playbook body (chosen from the already-routed permitted set) and
// a compact, secret-free summary of the task's reusable loot. They widen no
// authorization: selection draws only from in.visible (already operator-granted
// and routed) and loot comes from DerivePivotCandidates, which is same-task,
// asset-gated, and carries labels/rationale only — never raw secret values.

// selectInjectSkills ranks the routable skills in in.visible by how well they
// match the current endpoint and returns at most max of them (most relevant
// first). It returns nil when there is no endpoint signal — auto-injecting a
// playbook with nothing to go on would only add noise and waste tokens.
//
// A skill is a candidate only when at least one of its domains overlaps the
// endpoint's domains. Candidates are ranked by the number of domains that are
// both endpoint-relevant AND still uncovered (so already-exercised domains sink),
// with raw endpoint-domain overlap as a tie-breaker and the original in.visible
// order as the final, deterministic tie-breaker. Core skills and custom skills
// with no known domain are never auto-injected (they are always-on / operator
// specific, not endpoint-matched).
func selectInjectSkills(in routeInputs, max int) []string {
	if max <= 0 {
		return nil
	}
	endpointDomains := endpointDomainSet(in.endpointTech, in.taskText)
	if len(endpointDomains) == 0 {
		return nil
	}
	coveredDomains := coveredDomainSet(in.coveredSkills)

	type scored struct {
		name      string
		order     int
		uncovered int // domains in endpointDomains that are still uncovered
		raw       int // domains in endpointDomains (covered or not)
	}
	var cands []scored
	for i, name := range in.visible {
		if coreSkills[name] {
			continue
		}
		domains, routable := skillDomains[name]
		if !routable {
			continue
		}
		var raw, uncovered int
		for _, d := range domains {
			if endpointDomains[d] {
				raw++
				if !coveredDomains[d] {
					uncovered++
				}
			}
		}
		if raw == 0 {
			continue
		}
		cands = append(cands, scored{name: name, order: i, uncovered: uncovered, raw: raw})
	}
	sort.SliceStable(cands, func(a, b int) bool {
		if cands[a].uncovered != cands[b].uncovered {
			return cands[a].uncovered > cands[b].uncovered
		}
		if cands[a].raw != cands[b].raw {
			return cands[a].raw > cands[b].raw
		}
		return cands[a].order < cands[b].order
	})
	out := make([]string, 0, max)
	for _, c := range cands {
		if len(out) >= max {
			break
		}
		out = append(out, c.name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// renderSkillPlaybookBlock loads each named skill's body from the registry and
// renders a single labeled block. Bodies that fail to load are skipped; each
// body is truncated to capBytes (on a UTF-8 boundary) with a marker. Returns ""
// when nothing could be rendered. reg must be the already-routed registry so no
// skill outside the permitted set is ever loaded here. It also returns the
// names actually rendered (load failures dropped), for usage attribution.
func renderSkillPlaybookBlock(reg *skill.Registry, names []string, capBytes int) (string, []string) {
	if reg == nil || len(names) == 0 {
		return "", nil
	}
	var b strings.Builder
	var rendered []string
	for _, name := range names {
		body, err := reg.LoadBody(name)
		if err != nil {
			continue
		}
		body = strings.TrimSpace(body)
		if body == "" {
			continue
		}
		if capBytes > 0 && len(body) > capBytes {
			body = truncateUTF8(body, capBytes) + "\n…(已截断，完整内容可用 Skill 工具调取)"
		}
		b.WriteString("\n----- " + name + " -----\n")
		b.WriteString(body)
		b.WriteString("\n")
		rendered = append(rendered, name)
	}
	if b.Len() == 0 {
		return "", nil
	}
	return "\n\n【自动挂载的匹配剧本（据目标特征选中，可直接据此执行；完整内容可用 Skill 工具调取）】：" + b.String(), rendered
}

// renderLootGuidanceBlock renders up to max reusable-loot candidates as compact,
// secret-free lines. Each candidate is already same-task and asset-gated by
// DerivePivotCandidates; this only surfaces labels and rationale so the model
// reuses stored loot via dispatch_loot_pivots instead of re-deriving it. Returns
// "" when there are no candidates.
func renderLootGuidanceBlock(cands []*db.LootPivotCandidate, max int, canDispatch bool) string {
	if len(cands) == 0 || max <= 0 {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, c := range cands {
		if c == nil {
			continue
		}
		if n >= max {
			break
		}
		// Labels and rationale can embed a target URL; a signed/presigned URL would
		// carry its signature in the query string. Strip URL queries/fragments so no
		// signing secret ever reaches the prompt (metadata only, never raw secrets).
		b.WriteString("\n- 战利品「" + stripURLQueries(c.LootLabel) + "」(" + c.LootType + "," + c.LootStatus + ")")
		if c.TargetAssetID > 0 {
			b.WriteString(" → 授权资产 #" + strconv.FormatInt(c.TargetAssetID, 10))
			if c.TargetLabel != "" {
				b.WriteString("(" + stripURLQueries(c.TargetLabel) + ")")
			}
		}
		if c.Rationale != "" {
			b.WriteString("：" + stripURLQueries(c.Rationale))
		}
		n++
	}
	if n == 0 {
		return ""
	}
	// Only roles whose tool set actually includes dispatch_loot_pivots (planner) are
	// told to dispatch; a worker cannot call it, so its block is informational only.
	if canDispatch {
		return "\n\n【本任务已沉淀、可在授权范围内复用的战利品（同任务、已过资产门禁；用 dispatch_loot_pivots 在授权资产上调度，切勿越权，不含明文凭据）】：" + b.String()
	}
	return "\n\n【本任务已沉淀、可在授权范围内复用的战利品（同任务、已过资产门禁；作为复用情报参考，发现可复用点按当前意图在授权范围内继续执行，切勿越权，不含明文凭据）】：" + b.String()
}

// stripURLQueries removes the query string and fragment from any http(s) URL in s,
// keeping scheme/host/path. Loot labels and rationale can embed a target URL, and a
// signed/presigned URL puts its signature in the query — this ensures that signing
// secret never reaches a model prompt.
var urlRE = regexp.MustCompile(`https?://[^\s]+`)

func stripURLQueries(s string) string {
	return urlRE.ReplaceAllStringFunc(s, func(u string) string {
		if i := strings.IndexAny(u, "?#"); i >= 0 {
			return u[:i]
		}
		return u
	})
}

// truncateUTF8 returns s cut to at most n bytes, backing off to the nearest
// valid UTF-8 boundary so a multi-byte rune is never split.
func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
