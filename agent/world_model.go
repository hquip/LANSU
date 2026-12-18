package agent

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

// WorldModelEntity aggregates structured per-target knowledge across facts,
// findings, intents, and active reflections so Planner and Workers can inspect
// "target x identity x tested domain x reflection" without re-reading raw prose.
type WorldModelEntity struct {
	Target             string   `json:"target"`
	AssetIDs           []int64  `json:"asset_ids,omitempty"`
	TestedIdentities   []string `json:"tested_identities,omitempty"`
	TestedDomains      []string `json:"tested_domains,omitempty"`
	FactsCount         int      `json:"facts_count"`
	ConfirmedFindings  int      `json:"confirmed_findings"`
	UnverifiedFindings int      `json:"unverified_findings"`
	OpenIntents        int      `json:"open_intents"`
	DoneIntents        int      `json:"done_intents"`
	ActiveReflections  []string `json:"active_reflections,omitempty"`
	SignalScore        int      `json:"signal_score"`
}

// WorldModelMatrix is the deterministic structured world-model summary for a task.
type WorldModelMatrix struct {
	Entities          []WorldModelEntity `json:"entities"`
	TotalEntities     int                `json:"total_entities"`
	TotalFacts        int                `json:"total_facts"`
	TotalFindings     int                `json:"total_findings"`
	ConfirmedFindings int                `json:"confirmed_findings"`
	ActiveReflections int                `json:"active_reflections"`
	TestedIdentities  []string           `json:"tested_identities,omitempty"`
	TestedDomains     []string           `json:"tested_domains,omitempty"`
}

var (
	wmURLPattern      = regexp.MustCompile(`https?://[^\s"'<>()]+`)
	wmEndpointPattern = regexp.MustCompile(`(?i)(?:/(?:api|v[0-9]+|admin|auth|oauth|register|signup|login|signin|graphql|internal|user|users|profile|role|coupons?|redeem|apply|claim|voucher|promo|discount|wallet|balance|points|order|cart|checkout|file|upload|download|import|export|webhook|fetch|proxy|preview|render|check|link|load|avatar|image|ssrf)[a-z0-9_./:-]*)`)
	reAuthEntrySignal = regexp.MustCompile(`(?i)(?:/(?:api/)?(?:register|signup|sign-up|login|signin|sign-in|auth/|oauth|token)\b|注册|登录入口|用户认证)`)
)

func worldModelHasAuthenticatedIdentity(identities []string) bool {
	for _, id := range identities {
		switch strings.ToLower(strings.TrimSpace(id)) {
		case "user_a", "user_b", "admin", "jwt", "cookie", "oauth", "api_key":
			return true
		}
	}
	return false
}

func isAuthBootstrapRoute(target string) bool {
	low := strings.ToLower(target)
	for _, kw := range []string{"/register", "/signup", "/sign-up", "/login", "/signin", "/sign-in", "/auth/", "/oauth", "/token"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isHighValueUncoveredRoute(target string) bool {
	low := strings.ToLower(target)
	for _, kw := range []string{
		"/fetch", "/proxy", "/preview", "/render", "/webhook", "/url", "/import", "/export", "/check", "/link", "/load", "/avatar", "/image", "/ssrf", "/internal",
		"/coupon", "/redeem", "/apply", "/claim", "/voucher", "/promo", "/discount", "/wallet", "/balance", "/points", "/order", "/checkout", "/transfer",
		"/profile", "/users", "/account", "/role", "/admin", "/download", "/upload",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// BuildPlannerGapSummary produces a compact deterministic coverage gap notice
// for the planner user turn when auth bootstrap or discovered high-value routes
// still have zero active/completed exploration intents.
func BuildPlannerGapSummary(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	wm := BuildWorldModelMatrix(ts, "", 64)
	var authRoutes []string
	var uncoveredRoutes []string
	seenAuth := map[string]bool{}
	seenUncov := map[string]bool{}
	for _, e := range wm.Entities {
		if isAuthBootstrapRoute(e.Target) && !seenAuth[e.Target] {
			seenAuth[e.Target] = true
			authRoutes = append(authRoutes, e.Target)
		}
		// Skip routes already investigated (active/done intents, recorded reflections,
		// findings, or confirmed observed facts with tested domains/identities).
		alreadyCovered := e.OpenIntents > 0 ||
			e.DoneIntents > 0 ||
			e.ConfirmedFindings > 0 ||
			e.UnverifiedFindings > 0 ||
			len(e.ActiveReflections) > 0 ||
			(e.FactsCount > 0 && (len(e.TestedDomains) > 0 || len(e.TestedIdentities) > 0))
		if !alreadyCovered && isHighValueUncoveredRoute(e.Target) && !seenUncov[e.Target] {
			seenUncov[e.Target] = true
			uncoveredRoutes = append(uncoveredRoutes, e.Target)
		}
	}
	if len(authRoutes) == 0 {
		facts, _ := ts.ListByKind(db.KindFact, 120)
		for _, f := range facts {
			if f == nil {
				continue
			}
			for _, m := range reAuthEntrySignal.FindAllString(string(f.Payload), 4) {
				if strings.HasPrefix(m, "/") && !seenAuth[m] {
					seenAuth[m] = true
					authRoutes = append(authRoutes, m)
				}
			}
		}
	}
	needsAuth := len(authRoutes) > 0 && !worldModelHasAuthenticatedIdentity(wm.TestedIdentities)
	if len(authRoutes) > 4 {
		authRoutes = authRoutes[:4]
	}
	if len(uncoveredRoutes) > 6 {
		uncoveredRoutes = uncoveredRoutes[:6]
	}
	if !needsAuth && len(uncoveredRoutes) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【当前覆盖缺口提醒（优先调度）】")
	if needsAuth {
		b.WriteString("\n- 认证面未解锁（auth_bootstrap_needed=true）：已发现认证入口 ")
		b.WriteString(strings.Join(authRoutes, "、"))
		b.WriteString("，但尚无已登录会话身份。请先派 1 个认证前置意图完成双普通账号注册/登录并将 Cookie/Token/签名密钥写入 task_loot（不要在已命中管理后台单点漏洞后继续偏航深挖同一入口），再推进登录态业务逻辑与跨租户权限测试。")
	}
	if len(uncoveredRoutes) > 0 {
		b.WriteString("\n- 尚无意图的已发现高价值路由：")
		b.WriteString(strings.Join(uncoveredRoutes, "、"))
		b.WriteString("（请结合当前并发槽安排互不重复的覆盖意图，避免所有槽位扎堆在已出结果的单一路径）。")
	}
	return b.String()
}

var wmIdentityKeywords = []struct {
	Tag      string
	Patterns []string
}{
	{Tag: "anonymous", Patterns: []string{"unauth", "anonymous", "guest", "未登录", "匿名", "无凭证"}},
	{Tag: "user_a", Patterns: []string{"user_a", "usera", "账号a", "用户a", "普通用户", "low_priv", "member"}},
	{Tag: "user_b", Patterns: []string{"user_b", "userb", "账号b", "用户b", "另一用户", "peer", "other_user"}},
	{Tag: "admin", Patterns: []string{"admin", "root", "superadmin", "管理员", "高权限", "operator"}},
	{Tag: "jwt", Patterns: []string{"jwt", "bearer", "access_token", "id_token"}},
	{Tag: "cookie", Patterns: []string{"cookie", "sessionid", "jsessionid", "phpsessid"}},
	{Tag: "api_key", Patterns: []string{"api_key", "apikey", "x-api-key", "ak/sk", "secret_key"}},
	{Tag: "oauth", Patterns: []string{"oauth", "sso", "oidc", "saml"}},
}

var wmDomainKeywords = []struct {
	Tag      string
	Patterns []string
}{
	{Tag: "idor", Patterns: []string{"idor", "bola", "越权", "水平越权", "垂直越权", "bfla"}},
	{Tag: "auth", Patterns: []string{"authn", "authz", "认证", "鉴权", "绕过", "jwt", "session"}},
	{Tag: "sqli", Patterns: []string{"sqli", "sql注入", "sql injection", "union select", "盲注"}},
	{Tag: "ssrf", Patterns: []string{"ssrf", "metadata", "169.254.169.254", "内网探测"}},
	{Tag: "xss", Patterns: []string{"xss", "跨站脚本", "dom xss", "stored xss"}},
	{Tag: "rce", Patterns: []string{"rce", "命令执行", "代码执行", "deserial", "反序列化", "ssti", "模板注入"}},
	{Tag: "upload", Patterns: []string{"upload", "文件上传", "路径遍历", "path traversal", "lfi", "任意文件读"}},
	{Tag: "logic", Patterns: []string{"logic", "业务逻辑", "竞态", "race condition", "重放", "支付", "状态机"}},
	{Tag: "info_leak", Patterns: []string{"泄露", "source leak", "swagger", "actuator", "bucket", "敏感信息", "源码"}},
	{Tag: "csrf_cors", Patterns: []string{"csrf", "cors", "jsonp", "clickjacking"}},
}

type wmEntityAcc struct {
	target             string
	assetIDs           map[int64]bool
	identities         map[string]bool
	domains            map[string]bool
	facts              int
	confirmedFindings  int
	unverifiedFindings int
	openIntents        int
	doneIntents        int
	reflections        []string
	reflectionSeen     map[string]bool
}

func (a *wmEntityAcc) addAssetIDs(ids []int64) {
	for _, id := range ids {
		if id > 0 {
			a.assetIDs[id] = true
		}
	}
}

func (a *wmEntityAcc) addTextSignals(text string, explicitDomain, explicitIdentity string) {
	lower := strings.ToLower(text)
	if explicitIdentity != "" {
		a.identities[strings.ToLower(strings.TrimSpace(explicitIdentity))] = true
	}
	if explicitDomain != "" {
		a.domains[strings.ToLower(strings.TrimSpace(explicitDomain))] = true
	}
	for _, spec := range wmIdentityKeywords {
		for _, p := range spec.Patterns {
			if strings.Contains(lower, p) {
				a.identities[spec.Tag] = true
				break
			}
		}
	}
	for _, spec := range wmDomainKeywords {
		for _, p := range spec.Patterns {
			if strings.Contains(lower, p) {
				a.domains[spec.Tag] = true
				break
			}
		}
	}
}

func normalizeWorldModelTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.TrimRight(raw, ".,;:)】]\"'")
	if strings.HasPrefix(strings.ToLower(raw), "http://") || strings.HasPrefix(strings.ToLower(raw), "https://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			host := strings.ToLower(u.Host)
			path := strings.TrimSpace(u.EscapedPath())
			if path == "" || path == "/" {
				return host
			}
			// Collapse noisy trailing query/ids while keeping top 3 path segments.
			parts := strings.Split(strings.Trim(path, "/"), "/")
			if len(parts) > 3 {
				parts = parts[:3]
			}
			return host + "/" + strings.Join(parts, "/")
		}
	}
	if len(raw) > 96 {
		raw = raw[:96]
	}
	return strings.ToLower(raw)
}

func extractTargetKeys(payload map[string]any, fallbackText string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		k := normalizeWorldModelTarget(raw)
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, k)
	}
	for _, field := range []string{"target", "url", "endpoint", "host", "domain", "asset"} {
		if v, ok := payload[field].(string); ok && strings.TrimSpace(v) != "" {
			add(v)
		}
	}
	for _, m := range wmURLPattern.FindAllString(fallbackText, 4) {
		add(m)
	}
	if len(out) == 0 {
		for _, m := range wmEndpointPattern.FindAllString(fallbackText, 3) {
			add(m)
		}
	}
	if len(out) == 0 {
		add("global")
	}
	return out
}

func wmStringField(payload map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := payload[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func wmClip(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// BuildWorldModelMatrixFromData builds a deterministic structured world-model matrix
// from already-loaded task exploration nodes and reflections.
func BuildWorldModelMatrixFromData(facts, findings, intents []*db.Node, reflections []db.Reflection, targetFilter string, limit int) WorldModelMatrix {
	if limit <= 0 {
		limit = 32
	}
	if limit > 64 {
		limit = 64
	}
	filterLower := strings.ToLower(strings.TrimSpace(targetFilter))

	byTarget := map[string]*wmEntityAcc{}
	getAcc := func(target string) *wmEntityAcc {
		if target == "" {
			target = "global"
		}
		a, ok := byTarget[target]
		if !ok {
			a = &wmEntityAcc{
				target:         target,
				assetIDs:       map[int64]bool{},
				identities:     map[string]bool{},
				domains:        map[string]bool{},
				reflectionSeen: map[string]bool{},
			}
			byTarget[target] = a
		}
		return a
	}

	globalIdentities := map[string]bool{}
	globalDomains := map[string]bool{}
	confirmedTotal := 0

	for _, n := range facts {
		if n == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary := wmStringField(p, "summary", "text", "evidence")
		domain := wmStringField(p, "vuln_domain", "domain", "category")
		identity := wmStringField(p, "identity", "auth_context", "role")
		targets := extractTargetKeys(p, summary+" "+wmStringField(p, "evidence"))
		for _, tgt := range targets {
			acc := getAcc(tgt)
			acc.facts++
			acc.addAssetIDs(n.Anchors)
			acc.addTextSignals(summary+" "+wmStringField(p, "evidence"), domain, identity)
		}
	}

	for _, n := range findings {
		if n == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary := wmStringField(p, "summary", "title", "evidence")
		domain := wmStringField(p, "vulnclass", "vuln_domain", "category")
		identity := wmStringField(p, "identity", "auth_context", "role")
		state := strings.ToLower(strings.TrimSpace(n.State))
		if state == "" {
			state = strings.ToLower(wmStringField(p, "verification_status", "status"))
		}
		isConfirmed := state == "" || state == "confirmed" || state == "open" || state == "verified"
		if state == "false_positive" || state == "unverified" || state == "rejected" || state == "needs_review" {
			isConfirmed = false
		}
		if isConfirmed {
			confirmedTotal++
		}
		targets := extractTargetKeys(p, summary+" "+wmStringField(p, "url", "endpoint", "target"))
		for _, tgt := range targets {
			acc := getAcc(tgt)
			if isConfirmed {
				acc.confirmedFindings++
			} else {
				acc.unverifiedFindings++
			}
			acc.addAssetIDs(n.Anchors)
			acc.addTextSignals(summary, domain, identity)
		}
	}

	for _, n := range intents {
		if n == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary := wmStringField(p, "summary", "hypothesis", "security_boundary")
		domain := wmStringField(p, "vuln_domain", "category")
		identity := wmStringField(p, "identity", "auth_context")
		targets := extractTargetKeys(p, summary+" "+wmStringField(p, "hypothesis"))
		for _, tgt := range targets {
			acc := getAcc(tgt)
			switch strings.ToLower(strings.TrimSpace(n.State)) {
			case "open", "running", "waiting":
				acc.openIntents++
			case "done", "blocked", "exhausted":
				acc.doneIntents++
			}
			acc.addAssetIDs(n.Anchors)
			acc.addTextSignals(summary, domain, identity)
		}
	}

	activeRefCount := 0
	for _, ref := range reflections {
		if !ref.Active {
			continue
		}
		activeRefCount++
		tgt := normalizeWorldModelTarget(ref.Target)
		if tgt == "" {
			tgt = "global"
		}
		acc := getAcc(tgt)
		line := "[" + ref.Category + "] " + wmClip(ref.FailedAction, 64)
		if strings.TrimSpace(ref.NextStrategy) != "" {
			line += " -> " + wmClip(ref.NextStrategy, 72)
		}
		if !acc.reflectionSeen[line] && len(acc.reflections) < 5 {
			acc.reflectionSeen[line] = true
			acc.reflections = append(acc.reflections, line)
		}
		acc.addTextSignals(ref.Target+" "+ref.FailedAction+" "+ref.RootCause+" "+ref.NextStrategy, "", "")
	}

	entities := make([]WorldModelEntity, 0, len(byTarget))
	for _, acc := range byTarget {
		if filterLower != "" && !strings.Contains(strings.ToLower(acc.target), filterLower) {
			continue
		}
		assetIDs := make([]int64, 0, len(acc.assetIDs))
		for id := range acc.assetIDs {
			assetIDs = append(assetIDs, id)
		}
		sort.Slice(assetIDs, func(i, j int) bool { return assetIDs[i] < assetIDs[j] })

		identities := sortedKeys(acc.identities)
		domains := sortedKeys(acc.domains)
		for _, id := range identities {
			globalIdentities[id] = true
		}
		for _, d := range domains {
			globalDomains[d] = true
		}

		score := acc.confirmedFindings*10 + acc.unverifiedFindings*4 + len(acc.reflections)*3 + acc.facts*2 + acc.openIntents*2 + acc.doneIntents + len(domains) + len(identities)
		if acc.target == "global" && len(byTarget) > 1 {
			score -= 100
		}
		entities = append(entities, WorldModelEntity{
			Target:             acc.target,
			AssetIDs:           assetIDs,
			TestedIdentities:   identities,
			TestedDomains:      domains,
			FactsCount:         acc.facts,
			ConfirmedFindings:  acc.confirmedFindings,
			UnverifiedFindings: acc.unverifiedFindings,
			OpenIntents:        acc.openIntents,
			DoneIntents:        acc.doneIntents,
			ActiveReflections:  acc.reflections,
			SignalScore:        score,
		})
	}

	sort.Slice(entities, func(i, j int) bool {
		if entities[i].SignalScore != entities[j].SignalScore {
			return entities[i].SignalScore > entities[j].SignalScore
		}
		return entities[i].Target < entities[j].Target
	})

	totalEntities := len(entities)
	if len(entities) > limit {
		entities = entities[:limit]
	}

	return WorldModelMatrix{
		Entities:          entities,
		TotalEntities:     totalEntities,
		TotalFacts:        len(facts),
		TotalFindings:     len(findings),
		ConfirmedFindings: confirmedTotal,
		ActiveReflections: activeRefCount,
		TestedIdentities:  sortedKeys(globalIdentities),
		TestedDomains:     sortedKeys(globalDomains),
	}
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BuildWorldModelMatrix queries the live exploration store and aggregates the
// structured world-model matrix without any LLM calls.
func BuildWorldModelMatrix(ts *db.ExplorationStore, targetFilter string, limit int) WorldModelMatrix {
	if ts == nil {
		return WorldModelMatrix{}
	}
	facts, _ := ts.ListByKind(db.KindFact, 400)
	findings, _ := ts.ListByKind(db.KindFinding, 200)
	intents, _ := ts.ListByKind(db.KindIntent, 200)
	refs, _ := ts.ListReflections(true, 100)
	return BuildWorldModelMatrixFromData(facts, findings, intents, refs, targetFilter, limit)
}

func (t *ToolSet) worldModelSummary() actool.Tool {
	return t.readExpTool("world_model_summary",
		"结构化世界模型矩阵（确定性聚合、零额外模型成本）：按目标/端点汇总已测身份(tested_identities)、已测验证域(tested_domains)、事实与发现计数、未结/已完成意图以及活跃避坑反思(active_reflections)。规划排重或执行前查覆盖空白时优先调用。",
		obj(map[string]any{
			"target_filter": str("可选：按目标主机或路径子串过滤，不区分大小写"),
			"limit":         intp("返回目标条目上限，默认 32，最大 64"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetFilter string `json:"target_filter"`
				Limit        int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			return jsonResult(BuildWorldModelMatrix(t.ts, a.TargetFilter, a.Limit))
		})
}
