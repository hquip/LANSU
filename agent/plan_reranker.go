package agent

import (
	"fmt"
	"math"
	"strings"
	"unicode"

	"lansu/db"
)

// IntentVOIReport records deterministic Value-of-Information (VOI) scoring and
// active-reflection conflict diagnostics for one candidate intent in add_intent.
type IntentVOIReport struct {
	Index               int      `json:"index"`
	Summary             string   `json:"summary"`
	OriginalPriority    int      `json:"original_priority"`
	AdjustedPriority    int      `json:"adjusted_priority"`
	ExpectedGain        float64  `json:"expected_gain"`
	VOIScore            float64  `json:"voi_score"`
	HasFalsification    bool     `json:"has_falsification"`
	ReflectionConflicts []string `json:"reflection_conflicts,omitempty"`
	Notes               []string `json:"notes,omitempty"`
}

// RerankContext supplies task-level coverage signals to prioritize unlocking
// authenticated paths and untested verification domains before deep-diving
// already-covered surfaces.
type RerankContext struct {
	NeedsAuthBootstrap bool
	HasAdminFinding    bool
	TestedDomains      map[string]bool
}

// RerankIntentCandidates scores and adjusts candidate intent priorities using
// active reflections, falsifiability, expected information gain, auth-bootstrap
// unlock value, domain breadth, and DAG readiness.
// It strictly preserves slice ordering so add_intent's returned ids[] stay 1:1 aligned.
func RerankIntentCandidates(items []intentItem, ts *db.ExplorationStore) ([]intentItem, []IntentVOIReport) {
	if len(items) == 0 {
		return items, nil
	}
	var refs []db.Reflection
	var rctx RerankContext
	if ts != nil {
		refs, _ = ts.ListReflections(true, 60)
		rctx = deriveRerankContext(ts)
	}
	return RerankIntentCandidatesWithContext(items, refs, rctx)
}

func deriveRerankContext(ts *db.ExplorationStore) RerankContext {
	if ts == nil {
		return RerankContext{}
	}
	wm := BuildWorldModelMatrix(ts, "", 64)
	tested := make(map[string]bool, len(wm.TestedDomains))
	for _, d := range wm.TestedDomains {
		tested[d] = true
	}
	hasAuthRoute := false
	hasAdminFinding := false
	for _, e := range wm.Entities {
		if isAuthBootstrapRoute(e.Target) {
			hasAuthRoute = true
		}
		if (e.ConfirmedFindings > 0 || e.UnverifiedFindings > 0) && strings.Contains(strings.ToLower(e.Target), "/admin") {
			hasAdminFinding = true
		}
	}
	if !hasAuthRoute {
		facts, _ := ts.ListByKind(db.KindFact, 120)
		for _, f := range facts {
			if f != nil && reAuthEntrySignal.MatchString(string(f.Payload)) {
				hasAuthRoute = true
				break
			}
		}
	}
	return RerankContext{
		NeedsAuthBootstrap: hasAuthRoute && !worldModelHasAuthenticatedIdentity(wm.TestedIdentities),
		HasAdminFinding:    hasAdminFinding,
		TestedDomains:      tested,
	}
}

// RerankIntentCandidatesWithReflections is the pure, store-independent core of
// the deterministic VOI candidate reranker.
func RerankIntentCandidatesWithReflections(items []intentItem, reflections []db.Reflection) ([]intentItem, []IntentVOIReport) {
	return RerankIntentCandidatesWithContext(items, reflections, RerankContext{})
}

// RerankIntentCandidatesWithContext applies VOI scoring with optional task-level
// auth-bootstrap and domain-breadth context.
func RerankIntentCandidatesWithContext(items []intentItem, reflections []db.Reflection, rctx RerankContext) ([]intentItem, []IntentVOIReport) {
	if len(items) == 0 {
		return items, nil
	}
	out := make([]intentItem, len(items))
	copy(out, items)
	reports := make([]IntentVOIReport, len(items))

	for i := range out {
		it := &out[i]
		orig := it.Priority
		if orig <= 0 {
			orig = 5
		}
		if orig > 10 {
			orig = 10
		}

		gain := it.ExpectedGain
		if gain <= 0 {
			gain = 0.5
		}
		if gain < 0.1 {
			gain = 0.1
		}
		if gain > 1.0 {
			gain = 1.0
		}
		it.ExpectedGain = math.Round(gain*100) / 100

		delta := 0
		voi := float64(orig)*0.6 + gain*4.0
		var notes []string

		switch {
		case gain >= 0.8:
			delta += 2
			notes = append(notes, "high_expected_gain(+2)")
		case gain >= 0.65:
			delta += 1
			notes = append(notes, "good_expected_gain(+1)")
		case gain <= 0.25:
			delta -= 1
			notes = append(notes, "low_expected_gain(-1)")
		}

		hasFalsification := strings.TrimSpace(it.FalsificationCondition) != ""
		if hasFalsification {
			delta += 1
			voi += 1.0
			notes = append(notes, "falsifiable_early_stop(+1)")
		}

		if len(it.DependsOn) > 0 {
			delta -= 1
			voi -= 0.75
			notes = append(notes, "waiting_on_depends_on(-1)")
		}

		// Penalize candidates that collide with active dead-end/WAF/false-positive
		// reflections unless they clearly incorporate the suggested pivot.
		candText := strings.Join([]string{
			it.Summary,
			it.Hypothesis,
			it.SecurityBoundary,
			it.FalsificationCondition,
			strings.Join(it.VerificationPlan, " "),
		}, " ")
		candLower := strings.ToLower(candText)
		candTokens := voiTokenSet(candText)
		pivotTokens := voiTokenSet(it.Hypothesis + " " + it.FalsificationCondition + " " + strings.Join(it.VerificationPlan, " "))

		if rctx.NeedsAuthBootstrap && isAuthBootstrapCandidate(candLower) {
			delta += 3
			voi += 2.5
			notes = append(notes, "auth_bootstrap_priority(+3)")
		} else if rctx.NeedsAuthBootstrap && rctx.HasAdminFinding && isAdminSurfaceCandidate(candLower) {
			delta -= 1
			voi -= 1.0
			notes = append(notes, "defer_admin_detour_until_auth(-1)")
		}
		if len(rctx.TestedDomains) > 0 {
			if dom := candidatePrimaryDomain(candLower); dom != "" && !rctx.TestedDomains[dom] {
				delta += 1
				voi += 1.0
				notes = append(notes, "untested_domain_breadth(+1:"+dom+")")
			}
		}

		var conflicts []string
		refPenalty := 0
		for _, ref := range reflections {
			if !ref.Active {
				continue
			}
			if !reflectionCollides(candLower, candTokens, ref) {
				continue
			}
			if reflectionPivoted(pivotTokens, ref) {
				notes = append(notes, "reflection_pivot_aligned")
				continue
			}
			pen := 2
			if strings.EqualFold(ref.Severity, "high") {
				pen = 3
			}
			if pen > refPenalty {
				refPenalty = pen
			}
			conflicts = append(conflicts, fmt.Sprintf("[%s] target=%s failed=%s -> suggest=%s",
				ref.Category,
				wmClip(ref.Target, 48),
				wmClip(ref.FailedAction, 64),
				wmClip(ref.NextStrategy, 80),
			))
			if len(conflicts) >= 3 {
				break
			}
		}
		if refPenalty > 0 {
			delta -= refPenalty
			voi -= float64(refPenalty) * 1.25
			notes = append(notes, fmt.Sprintf("reflection_conflict(-%d)", refPenalty))
		}

		adj := orig + delta
		if adj < 1 {
			adj = 1
		}
		if adj > 10 {
			adj = 10
		}
		it.Priority = adj

		reports[i] = IntentVOIReport{
			Index:               i,
			Summary:             wmClip(it.Summary, 80),
			OriginalPriority:    orig,
			AdjustedPriority:    adj,
			ExpectedGain:        it.ExpectedGain,
			VOIScore:            math.Round(voi*100) / 100,
			HasFalsification:    hasFalsification,
			ReflectionConflicts: conflicts,
			Notes:               notes,
		}
	}
	return out, reports
}

func reflectionCollides(candLower string, candTokens map[string]bool, ref db.Reflection) bool {
	targetNorm := normalizeWorldModelTarget(ref.Target)
	targetHit := false
	if targetNorm != "" && targetNorm != "global" && len(targetNorm) >= 4 && strings.Contains(candLower, targetNorm) {
		targetHit = true
	}
	refActionTokens := voiTokenSet(ref.FailedAction)
	refTargetTokens := voiTokenSet(ref.Target)
	actionOverlap := tokenOverlapCount(candTokens, refActionTokens)
	targetOverlap := tokenOverlapCount(candTokens, refTargetTokens)

	if targetHit && actionOverlap >= 1 {
		return true
	}
	if targetOverlap >= 1 && actionOverlap >= 2 {
		return true
	}
	return actionOverlap >= 3
}

func reflectionPivoted(pivotTokens map[string]bool, ref db.Reflection) bool {
	nextTokens := voiTokenSet(ref.NextStrategy)
	if len(nextTokens) == 0 {
		return false
	}
	overlap := tokenOverlapCount(pivotTokens, nextTokens)
	if len(nextTokens) <= 2 {
		return overlap >= 1
	}
	return overlap >= 2
}

var voiStopWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true,
	"that": true, "this": true, "http": true, "https": true, "test": true,
	"check": true, "verify": true, "probe": true, "target": true, "api": true,
	"测试": true, "验证": true, "检查": true, "接口": true, "目标": true, "请求": true,
}

func voiTokenSet(s string) map[string]bool {
	out := map[string]bool{}
	var buf strings.Builder
	flush := func() {
		if buf.Len() == 0 {
			return
		}
		tok := strings.ToLower(buf.String())
		buf.Reset()
		if len([]rune(tok)) < 2 || voiStopWords[tok] {
			return
		}
		out[tok] = true
	}
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-':
			if r >= 0x4E00 && r <= 0x9FFF {
				// Emit CJK bigrams so Chinese tokens match reliably without a segmenter.
				flush()
				buf.WriteRune(r)
			} else {
				buf.WriteRune(r)
			}
		default:
			flush()
		}
	}
	flush()
	// Also add CJK 2-grams directly for Chinese phrases.
	var cjk []rune
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			cjk = append(cjk, r)
		} else {
			if len(cjk) >= 2 {
				for i := 0; i < len(cjk)-1; i++ {
					bg := string(cjk[i : i+2])
					if !voiStopWords[bg] {
						out[bg] = true
					}
				}
			}
			cjk = cjk[:0]
		}
	}
	if len(cjk) >= 2 {
		for i := 0; i < len(cjk)-1; i++ {
			bg := string(cjk[i : i+2])
			if !voiStopWords[bg] {
				out[bg] = true
			}
		}
	}
	return out
}

func tokenOverlapCount(a, b map[string]bool) int {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	n := 0
	for k := range a {
		if b[k] {
			n++
		}
	}
	return n
}

func isAuthBootstrapCandidate(lower string) bool {
	for _, kw := range []string{
		"/register", "/signup", "/sign-up", "/login", "/signin", "/auth/",
		"auth_login", "auth_browser", "注册", "登录", "双账号", "双用户", "获取会话", "获取cookie", "认证前置", "登录态",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isAdminSurfaceCandidate(lower string) bool {
	for _, kw := range []string{"/admin", "管理后台", "管理员接口", "admin panel", "admin/"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func candidatePrimaryDomain(lower string) string {
	switch {
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "/fetch") || strings.Contains(lower, "/proxy") || strings.Contains(lower, "内网"):
		return "ssrf"
	case strings.Contains(lower, "竞态") || strings.Contains(lower, "race") || strings.Contains(lower, "coupon") || strings.Contains(lower, "优惠券") || strings.Contains(lower, "redeem") || strings.Contains(lower, "apply") || strings.Contains(lower, "claim") || strings.Contains(lower, "voucher") || strings.Contains(lower, "promo") || strings.Contains(lower, "wallet") || strings.Contains(lower, "状态机"):
		return "logic"
	case strings.Contains(lower, "idor") || strings.Contains(lower, "bola") || strings.Contains(lower, "越权") || strings.Contains(lower, "跨租户") || strings.Contains(lower, "mass assignment") || strings.Contains(lower, "/profile"):
		return "idor"
	case strings.Contains(lower, "hmac") || strings.Contains(lower, "jwt") || strings.Contains(lower, "认证") || strings.Contains(lower, "鉴权"):
		return "auth"
	case strings.Contains(lower, "sqli") || strings.Contains(lower, "sql注入") || strings.Contains(lower, "sql injection"):
		return "sqli"
	case strings.Contains(lower, "路径穿越") || strings.Contains(lower, "path traversal") || strings.Contains(lower, "download") || strings.Contains(lower, "upload"):
		return "upload"
	default:
		return ""
	}
}
