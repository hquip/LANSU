package server

import (
	"encoding/json"
	"sort"
	"strings"

	"lansu/db"
)

// On-demand skill routing.
//
// Historically every skill an operator bound to an execution agent was packed
// into the agent's visible registry at startup, so a worker whose operator had
// enabled all ~28 disk skills saw the full catalog regardless of what it was
// actually testing. routeSkills narrows that visible set per run using two
// signals the worker already has: the current endpoint's features (asset
// technologies + the task text) and the still-uncovered vulnerability frontier
// (domains whose skills have not yet produced a resolved call this task).
//
// Routing only ever REMOVES skills from an already-permitted set; it never adds
// a skill the operator did not grant, and it never touches authorization, asset
// gates, scope gates or MCP gating. A skill-gated MCP is still unlocked only
// when its skill loads — narrowing just means a skill that is irrelevant to the
// endpoint and already covered is not surfaced this run.

// skillDomains maps a skill directory name to the vulnerability domains it
// serves. A skill not listed here is treated as always-on (see coreSkills) when
// it is a known core skill, and otherwise as un-routable (kept as-is) so custom
// operator skills are never silently dropped.
var skillDomains = map[string][]string{
	"sql-injection":               {"sql"},
	"ssrf-observation":            {"ssrf"},
	"oast-callback":               {"oast"},
	"auth-session-testing":        {"auth"},
	"source-leak-audit":           {"auth", "leak"},
	"client-security-testing":     {"xss"},
	"browser-validation":          {"xss"},
	"playwright-cli":              {"xss"},
	"server-parser-testing":       {"parser"},
	"business-logic-testing":      {"logic"},
	"cloud-storage-probe":         {"cloud"},
	"cloud-credential-audit":      {"cloud"},
	"controlplane-exposure-audit": {"exposure"},
	"js-analysis":                 {"js"},
	"component-analysis":          {"component"},
	"android-analysis":            {"mobile"},
	"desktop-security":            {"desktop"},
	"server-browser-security":     {"desktop"},
	"capture-workflow":            {"js"},
}

// coreSkills are never routed out: reconnaissance, the HTTP tool skill,
// reporting and coordination are needed regardless of endpoint or coverage.
var coreSkills = map[string]bool{
	"api-recon":            true,
	"asset-intelligence":   true,
	"api-testing":          true,
	"website-analysis":     true,
	"research-workflow":    true,
	"vulnerability-report": true,
	"software-maintenance": true,
	"agent-coordination":   true,
	"engagement-mode":      true,
	"web-reverse":          true,
}

// techToDomains maps a lower-cased technology-tag substring to the domains it
// implies. The key is matched as a substring of each endpoint technology tag.
var techToDomains = map[string][]string{
	"mysql":       {"sql"},
	"postgres":    {"sql"},
	"mariadb":     {"sql"},
	"mssql":       {"sql"},
	"sqlserver":   {"sql"},
	"oracle":      {"sql"},
	"sqlite":      {"sql"},
	"oauth":       {"auth"},
	"oidc":        {"auth"},
	"openid":      {"auth"},
	"keycloak":    {"auth"},
	"auth0":       {"auth"},
	"saml":        {"auth"},
	"jwt":         {"auth"},
	"cas":         {"auth"},
	"s3":          {"cloud"},
	"oss":         {"cloud"},
	"cos":         {"cloud"},
	"minio":       {"cloud"},
	"bucket":      {"cloud"},
	"aliyun":      {"cloud"},
	"cloudfront":  {"cloud"},
	"actuator":    {"exposure"},
	"spring-boot": {"exposure"},
	"grafana":     {"exposure"},
	"kibana":      {"exposure"},
	"prometheus":  {"exposure"},
	"consul":      {"exposure"},
	"nacos":       {"exposure"},
	"eureka":      {"exposure"},
	"swagger":     {"exposure"},
	"react":       {"xss", "js"},
	"vue":         {"xss", "js"},
	"angular":     {"xss", "js"},
	"jquery":      {"xss", "js"},
	"webpack":     {"js"},
	"next.js":     {"js"},
	"nuxt":        {"js"},
	"graphql":     {"logic"},
	"soap":        {"parser"},
	"xml":         {"parser"},
	"jackson":     {"parser"},
	"fastjson":    {"parser"},
	"struts":      {"parser"},
	"freemarker":  {"parser"},
	"velocity":    {"parser"},
	"thymeleaf":   {"parser"},
	"electron":    {"desktop"},
	"android":     {"mobile"},
	"weapp":       {"mobile"},
	"miniprogram": {"mobile"},
}

// keywordToDomains maps a text keyword (matched as a lower-cased substring of
// the task text) to the domains it implies. Includes Chinese keywords, since the
// operator writes task goals in Chinese.
var keywordToDomains = map[string][]string{
	"sql":            {"sql"},
	"注入":             {"sql"},
	"sqli":           {"sql"},
	"ssrf":           {"ssrf"},
	"服务端请求":          {"ssrf"},
	"webhook":        {"ssrf"},
	"拉取":             {"ssrf"},
	"代理":             {"ssrf"},
	"fetch":          {"ssrf"},
	"proxy":          {"ssrf"},
	"oast":           {"oast"},
	"oob":            {"oast"},
	"回连":             {"oast"},
	"盲打":             {"oast"},
	"xss":            {"xss"},
	"跨站":             {"xss"},
	"dom":            {"xss"},
	"postmessage":    {"xss"},
	"oauth":          {"auth"},
	"登录":             {"auth"},
	"认证":             {"auth"},
	"鉴权":             {"auth"},
	"会话":             {"auth"},
	"session":        {"auth"},
	"越权":             {"auth"},
	"idor":           {"auth"},
	"权限":             {"auth"},
	"mfa":            {"auth"},
	"泄露":             {"leak"},
	"源码":             {"leak"},
	"leak":           {"leak"},
	"git":            {"leak"},
	"sourcemap":      {"leak"},
	"上传":             {"parser"},
	"upload":         {"parser"},
	"xxe":            {"parser"},
	"反序列化":           {"parser"},
	"deserial":       {"parser"},
	"模板":             {"parser"},
	"ssti":           {"parser"},
	"jndi":           {"parser"},
	"命令执行":           {"parser"},
	"rce":            {"parser"},
	"云":              {"cloud"},
	"存储桶":            {"cloud"},
	"bucket":         {"cloud"},
	"对象存储":           {"cloud"},
	"控制面":            {"exposure"},
	"监控":             {"exposure"},
	"未授权":            {"exposure"},
	"逻辑":             {"logic"},
	"业务":             {"logic"},
	"幂等":             {"logic"},
	"工作流":            {"logic"},
	"竞态":             {"logic"},
	"并发":             {"logic"},
	"race condition": {"logic"},
	"toctou":         {"logic"},
	"优惠券":            {"logic"},
	"coupon":         {"logic"},
	"状态机":            {"logic"},
	"核销":             {"logic"},
	"配额":             {"logic"},
	"余额":             {"logic"},
	"扣减":             {"logic"},
	"退款":             {"logic"},
	"组件":             {"component"},
	"component":      {"component"},
	"小程序":            {"mobile"},
	"apk":            {"mobile"},
	"android":        {"mobile"},
	"桌面":             {"desktop"},
	"electron":       {"desktop"},
	"javascript":     {"js"},
	"js":             {"js"},
}

// routeInputs carries the per-run signals routeSkills consumes.
type routeInputs struct {
	// visible is the operator-permitted skill directory names for this agent.
	visible []string
	// endpointTech are technology tags observed on the task's assets.
	endpointTech []string
	// taskText is the task name/goal/description, used for keyword routing.
	taskText string
	// coveredSkills are skill directory names that already produced a resolved
	// call this task (from skill_usage).
	coveredSkills []string
}

// routeSkills returns the subset of in.visible to surface this run. The result
// is always a subset of in.visible, and preserves its order.
//
// Selection: a routable skill is kept when at least one of its domains is
// relevant to the endpoint AND still uncovered, i.e. domains(skill) ∩
// (endpointDomains ∩ uncoveredDomains) ≠ ∅. Core skills and skills with no
// known domain (custom operator skills) are always kept.
//
// Degradation: when there is no routing signal (no endpoint domains and no
// coverage data) or the visible routable set is already small (<= minRoutable),
// in.visible is returned unchanged — there is nothing to gain by narrowing, and
// narrowing on no signal would hide relevant skills.
func routeSkills(in routeInputs) []string {
	const minRoutable = 3

	// Partition visible skills into core/custom (always kept) and routable.
	var routableVisible []string
	for _, name := range in.visible {
		if coreSkills[name] {
			continue
		}
		if _, ok := skillDomains[name]; ok {
			routableVisible = append(routableVisible, name)
		}
	}
	if len(routableVisible) <= minRoutable {
		return in.visible
	}

	endpointDomains := endpointDomainSet(in.endpointTech, in.taskText)
	coveredDomains := coveredDomainSet(in.coveredSkills)

	// Uncovered = domains of the visible routable skills that are not yet covered.
	uncoveredDomains := map[string]bool{}
	for _, name := range routableVisible {
		for _, d := range skillDomains[name] {
			if !coveredDomains[d] {
				uncoveredDomains[d] = true
			}
		}
	}

	// No signal at all: keep everything (honest fallback for an unknown endpoint).
	if len(endpointDomains) == 0 && len(coveredDomains) == 0 {
		return in.visible
	}

	// Target domains: endpoint-relevant AND still uncovered. If the endpoint gave
	// no signal, fall back to all uncovered domains so untested domains still get
	// surfaced (pushing single-run coverage up). If the endpoint gave a signal but
	// every relevant domain is already covered, fall back to the endpoint domains
	// so the relevant skills remain available for follow-up.
	target := map[string]bool{}
	switch {
	case len(endpointDomains) == 0:
		target = uncoveredDomains
	default:
		for d := range endpointDomains {
			if uncoveredDomains[d] {
				target[d] = true
			}
		}
		if len(target) == 0 {
			target = endpointDomains
		}
	}

	keep := map[string]bool{}
	for _, name := range routableVisible {
		for _, d := range skillDomains[name] {
			if target[d] {
				keep[name] = true
				break
			}
		}
	}

	out := make([]string, 0, len(in.visible))
	for _, name := range in.visible {
		if coreSkills[name] {
			out = append(out, name)
			continue
		}
		if _, routable := skillDomains[name]; !routable {
			out = append(out, name) // custom skill: never drop
			continue
		}
		if keep[name] {
			out = append(out, name)
		}
	}
	// Never return empty: if routing somehow eliminated everything, keep visible.
	if len(out) == 0 {
		return in.visible
	}
	return out
}

func endpointDomainSet(tech []string, taskText string) map[string]bool {
	out := map[string]bool{}
	for _, t := range tech {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		for sub, domains := range techToDomains {
			if strings.Contains(t, sub) {
				for _, d := range domains {
					out[d] = true
				}
			}
		}
	}
	text := strings.ToLower(taskText)
	if strings.TrimSpace(text) != "" {
		for kw, domains := range keywordToDomains {
			if strings.Contains(text, kw) {
				for _, d := range domains {
					out[d] = true
				}
			}
		}
	}
	return out
}

func coveredDomainSet(coveredSkills []string) map[string]bool {
	out := map[string]bool{}
	for _, name := range coveredSkills {
		for _, d := range skillDomains[name] {
			out[d] = true
		}
	}
	return out
}

// routedDomainsLabel renders the kept routable domains for guidance/logging,
// sorted for determinism.
func routedDomainsLabel(kept []string) string {
	set := map[string]bool{}
	for _, name := range kept {
		for _, d := range skillDomains[name] {
			set[d] = true
		}
	}
	domains := make([]string, 0, len(set))
	for d := range set {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	return strings.Join(domains, ", ")
}

// routeVisibleSkills gathers this run's endpoint and coverage signals from the
// task's asset store and skill-usage ledger, then narrows the operator-permitted
// visible set via routeSkills. It only reads; on any error it degrades to the
// full visible set.
func routeVisibleSkills(pg *db.DB, assets *db.AssetStore, taskID int64, visible []string) []string {
	return routeSkills(gatherRouteInputs(pg, assets, taskID, visible))
}

// gatherRouteInputs collects this run's endpoint technologies, task text and
// already-covered skills for a task. It only reads; on any error the relevant
// signal is simply left empty. Shared by routeVisibleSkills (to narrow the
// visible set) and the auto-injection path (to pick matching skills), so both
// see identical signals.
func gatherRouteInputs(pg *db.DB, assets *db.AssetStore, taskID int64, visible []string) routeInputs {
	in := routeInputs{visible: visible}
	if assets != nil {
		if rows, err := assets.QueryByTask(taskID, "", 500, 0); err == nil {
			seen := map[string]bool{}
			for _, a := range rows {
				for _, t := range a.Technologies {
					t = strings.TrimSpace(t)
					if t != "" && !seen[strings.ToLower(t)] {
						seen[strings.ToLower(t)] = true
						in.endpointTech = append(in.endpointTech, t)
					}
				}
			}
		}
	}
	if t, err := pg.GetTask(taskID); err == nil && t != nil {
		in.taskText = strings.Join([]string{t.Name, t.Goal, t.Description}, " ")
	}
	// Coverage uses resolved model-issued Skill calls only; automatic prompt
	// impressions (auto_injected) are excluded so an auto-mounted playbook never
	// counts as "covered" and hides a still-relevant skill from a later worker.
	if covered, err := pg.CoveredSkillsByTask(taskID); err == nil {
		in.coveredSkills = append(in.coveredSkills, covered...)
	}
	return in
}

// gatherIntentRouteInputs is the worker-scoped variant of gatherRouteInputs: the
// endpoint signal is taken ONLY from the intent's own anchored target assets, not
// from the whole task, so an anchored worker is never matched to (and injected with)
// a playbook relevant only to an unrelated asset. Task text is deliberately omitted
// for the same reason; coverage stays task-wide. On any error or when the intent has
// no anchored assets the endpoint signal is left empty, so selectInjectSkills returns
// nil and nothing is injected (the explicit Skill mechanism is unchanged).
func gatherIntentRouteInputs(pg *db.DB, assets *db.AssetStore, taskID, explorationID, intentID int64, visible []string) routeInputs {
	in := routeInputs{visible: visible}
	if assets != nil && explorationID > 0 && intentID > 0 {
		if node, err := pg.Exploration(explorationID).GetNode(intentID); err == nil && node != nil {
			if ids := intentAssetIDsFromPayload(node.Payload); len(ids) > 0 {
				if rows, err := assets.GetByIDsInScope(taskID, ids); err == nil {
					seen := map[string]bool{}
					for _, a := range rows {
						for _, t := range a.Technologies {
							t = strings.TrimSpace(t)
							if t != "" && !seen[strings.ToLower(t)] {
								seen[strings.ToLower(t)] = true
								in.endpointTech = append(in.endpointTech, t)
							}
						}
					}
				}
			}
		}
	}
	if covered, err := pg.CoveredSkillsByTask(taskID); err == nil {
		in.coveredSkills = append(in.coveredSkills, covered...)
	}
	return in
}

// intentAssetIDsFromPayload pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence or
// malformed payload. Mirrors agent.intentAssetIDs, kept here to avoid a server→agent
// dependency.
func intentAssetIDsFromPayload(payload json.RawMessage) []int64 {
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return p.AssetIDs
}
