package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"lansu/agent"
	"lansu/db"
)

var (
	reWAFBlockHint        = regexp.MustCompile(`(?i)(?:waf|cloudflare|akamai|imperva|mod_security|modsecurity|rate[\s_-]?limit|too many requests|403\s+forbidden|captcha|拦截页)`)
	reNonWAFMissingSample = regexp.MustCompile(`(?i)(?:无法取得|约束内无法|找不到.*公开|无.*实例链接|无.*测试账号|缺.*账号|shareKey|第三方|en\.wikipedia|duckduckgo|common\s*crawl|mojeek|brave\.com|grep\.app)`)
	reTargetHostOrPath    = regexp.MustCompile(`(?i)(?:https?://[a-z0-9.-]+(?:/[^\s"'<>)\]}，。；、]*)?|[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|org|net|io|dev|app|gov|edu|cn|co|ai|cloud|google)(?:/[^\s"'<>)\]}，。；、]*)?)`)
)

func compactAutoReflectionTarget(summary string) string {
	if m := reTargetHostOrPath.FindString(summary); m != "" {
		return preview(strings.TrimRight(m, "/"), 96)
	}
	return preview(summary, 96)
}

func (s *Server) explorationStrategy() db.ExplorationStrategyConfig {
	if s == nil || s.m == nil || s.m.pg == nil {
		return db.DefaultExplorationStrategyConfig()
	}
	return s.m.pg.GetExplorationStrategyConfig()
}

func (e *Engine) explorationStrategy() db.ExplorationStrategyConfig {
	if e == nil || e.m == nil || e.m.pg == nil {
		return db.DefaultExplorationStrategyConfig()
	}
	return e.m.pg.GetExplorationStrategyConfig()
}

// seedReflexionToolBindings ensures existing DBs receive the default agent
// bindings for record_reflection once without overwriting later user edits.
func (s *Server) seedReflexionToolBindings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const key = "reflexion_tool_binding_v1"
	if s.m.pg.GetBool(key, false) {
		return
	}
	for _, ak := range []string{"worker", "planner", "mainagent", "js_analyst", "component_analyst"} {
		_ = s.m.pg.AddAgentToToolBinding(ak, []string{"record_reflection"})
	}
	_ = s.m.pg.SetBool(key, true)
}

// seedBatchProbeToolBindings ensures existing DBs receive default agent bindings
// for the ReWOO declarative batch_probe primitive without overriding later edits.
func (s *Server) seedBatchProbeToolBindings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const keyV1 = "batch_probe_tool_binding_v1"
	if !s.m.pg.GetBool(keyV1, false) {
		for _, ak := range []string{"worker", "pentest", "mainagent", "retester", "auth_logic_tester", "injection_tester", "client_xss_tester"} {
			_ = s.m.pg.AddAgentToToolBinding(ak, []string{"batch_probe"})
		}
		_ = s.m.pg.SetBool(keyV1, true)
		_ = s.m.pg.SetBool("batch_probe_tool_binding_v2_retester", true)
		return
	}
	const keyV2 = "batch_probe_tool_binding_v2_retester"
	if !s.m.pg.GetBool(keyV2, false) {
		_ = s.m.pg.AddAgentToToolBinding("retester", []string{"batch_probe"})
		_ = s.m.pg.SetBool(keyV2, true)
	}
}

// shouldBootstrapTask decides whether a newly created task should launch via
// the bounded Bootstrap fast-path (skipping the initial planner round).
// Explicit per-task flags always win; otherwise the global setting applies to
// single-target tasks (no multi-company bulk sweeps).
func (s *Server) shouldBootstrapTask(req createTaskReq) bool {
	if req.SeedFirstIntent != nil {
		return *req.SeedFirstIntent
	}
	if req.BootstrapFastPath != nil {
		return *req.BootstrapFastPath
	}
	if len(req.CompanyIDs) > 0 || len(req.SourceTaskIDs) > 0 {
		return false
	}
	return s.explorationStrategy().BootstrapFastPath
}

// seedBootstrapIntent seeds one structured, bounded Bootstrap fast-path intent
// linked from the origin fact so a worker starts immediately once Round-0
// goal & task_constraints decomposition completes.
func (s *Server) seedBootstrapIntent(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	payload := buildBootstrapIntentPayload(t.Description, t.Goal)
	id, err := t.Store.AddIntent(payload, 9, nil, "bootstrap")
	if err != nil {
		log.Printf("[bootstrap] task %s: 下发 Bootstrap 首探意图失败: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[bootstrap] task %s: 已下发 Bootstrap 首探意图 #%d", t.ID, id)
}

func buildBootstrapIntentPayload(description, goal string) map[string]any {
	if agent.ScopeModeFromTask(description, goal) == agent.ScopeModeAutonomous {
		summary := fmt.Sprintf("【Bootstrap 资产面自主收集】自主收集目标厂商公开 SRC/VRP 全部在范围可收资产并排序高价值入口：%s（任务：%s）", goal, description)
		return map[string]any{
			"summary":          summary,
			"bootstrap":        true,
			"scope_mode":       agent.ScopeModeAutonomous,
			"business_purpose": strings.TrimSpace(description),
			"hypothesis":       fmt.Sprintf("先系统收集并核对目标厂商公开 SRC/VRP 范围内的全部可收资产（根域、子域、业务入口、API/JS），排除明确 out-of-scope 项并落库，再交由 Planner 分批并发切入高价值漏洞挖掘：%s", goal),
			"verification_plan": []string{
				"先调用 list_assets / list_companies 查看第 0 轮自主资产收集已落库的在范围根域、存活子域与 HTTP 服务；如尚无资产或需对更多根域/产品线深入扩面，直接调用原生工具 discover_assets(mode=\"vendor_src\" 或 mode=\"subdomains\")（不依赖 Shell 沙箱，内置官方 SRC/VRP 范围+公开赏金库+AssetX+crt.sh/CertSpotter/HackerTarget+DNS+低噪 HTTP 探测并自动落库）",
				"如环境已挂载 assetx/cehui MCP，按需加载 Skill(\"asset-intelligence\") 补充该厂商路径/JS/历史变化情报（严格排除官方 out-of-scope 域名与第三方误挂资产）",
				"基于已落库的真实存活 Web 入口挑选最高价值业务面做首轮低噪指纹与入口探测，并用 record_fact 写清「已收集核心资产面 + 排除项 + 优先攻击面排序」，随后交回 Planner 多分支并发深挖",
			},
			"completion_criteria": []string{
				"已将核实在范围的核心根域/子域/服务资产通过 insert_assets 落库（若某测绘源无数据已如实记录并采用替代低噪收集途径）",
				"已通过 record_fact 写回可核验的资产覆盖面与高价值优先攻击面清单，便于 Planner 立即派发多路漏洞挖掘意图",
			},
		}
	}
	summary := fmt.Sprintf("【Bootstrap 首探快车道】快速指纹摸底、核心攻击面识别与高信号直探：%s（任务：%s）", goal, description)
	return map[string]any{
		"summary":          summary,
		"bootstrap":        true,
		"business_purpose": strings.TrimSpace(description),
		"hypothesis":       fmt.Sprintf("通过有界首探直接定位达成目标「%s」的高价值入口面或可复现弱点，并将真实观察快速沉淀为后续多分支规划的根事实。", goal),
		"verification_plan": []string{
			"严格在任务给定资产范围内识别目标技术栈、核心路由/接口与认证边界，将可核验事实写入 insert_assets 与 record_fact（不得擅自扩出给定范围）",
			"对暴露出的最高信号入口做低噪对照探测，命中真实可复现问题立即 report_finding",
			"若遇复杂多分支或明显阻断，调用 record_reflection 写清根因与替代建议后及时交回规划者",
		},
		"completion_criteria": []string{
			"已写回首轮可核验 observed 事实（或直接证实目标漏洞）",
			"若受阻或目标复杂，已通过 record_reflection 记录避坑线索并收尾交回 Planner",
		},
	}
}

// afterWorkerIntentSettled runs Online Reflexion auto-capture and LATS-Lite
// branch pruning/boosting right after an intent finishes settling.
func (e *Engine) afterWorkerIntentSettled(t *Task, intent *db.Node, finalState string, wrote agent.WriteCounts, runErr error) {
	if e == nil || t == nil || t.Store == nil || intent == nil || intent.ID <= 0 {
		return
	}
	// Never let upstream LLM provider / gateway outages (HTTP 404/503/429,
	// stream_eof, max_tokens truncation, pool exhaustion) pollute the task's
	// Reflexion blackboard or trigger LATS branch demotion.
	if isUpstreamLLMInfraError("", runErr) {
		log.Printf("[reflexion] task %s 意图 #%d 因上游 LLM 基础设施异常收尾，跳过反思沉淀与 LATS 分支降权: %v", t.ID, intent.ID, runErr)
		return
	}
	var intentSummary string
	{
		var p map[string]any
		if json.Unmarshal(intent.Payload, &p) == nil {
			intentSummary, _ = p["summary"].(string)
		}
	}
	e.progressGuardFor(t.ID).recordIntentOutcome(finalState, intent.ID, intentSummary, (wrote.Facts+wrote.Assets+wrote.Findings) > 0)
	cfg := e.explorationStrategy()

	// 1. Auto-record a concise system reflection if the intent stalled/failed
	//    without producing any finding or explicit worker reflection.
	if cfg.AutoReflectOnFailure &&
		(finalState == "exhausted" || finalState == "blocked") &&
		wrote.Findings == 0 && wrote.Reflections == 0 {
		summary := ""
		var p map[string]any
		if json.Unmarshal(intent.Payload, &p) == nil {
			summary, _ = p["summary"].(string)
		}
		summary = strings.TrimSpace(summary)
		if summary == "" {
			summary = fmt.Sprintf("意图 #%d", intent.ID)
		}
		detail := ""
		if runErr != nil {
			detail = strings.TrimSpace(runErr.Error())
		}
		if detail == "" && wrote.Investigation != nil {
			if b := strings.TrimSpace(wrote.Investigation.Blocker); b != "" {
				detail = b
			} else if s := strings.TrimSpace(wrote.Investigation.Summary); s != "" {
				detail = s
			}
		}
		category := "dead_end"
		severity := "medium"
		nextStrategy := "复核该分支前置假设或改换不同入口面/攻击向量，避免重复消耗预算"
		isWAFSignal := detail != "" && reWAFBlockHint.MatchString(detail) && (runErr != nil || !reNonWAFMissingSample.MatchString(detail))
		switch {
		case isWAFSignal:
			category = "waf_blocked"
			severity = "high"
			nextStrategy = "降低探针频率、切换编码/协议解析差异或避开已触发拦截特征的 Payload"
		case finalState == "blocked" || runErr != nil:
			category = "tool_error"
			nextStrategy = "检查前置环境/工具依赖或网络可达性，确认阻塞解除后再考虑重开"
		}
		rootCause := detail
		if rootCause == "" {
			if finalState == "exhausted" {
				rootCause = "执行耗尽步数或时间预算仍未取得实质突破"
			} else {
				rootCause = "执行受阻未能完成既定验证"
			}
		}
		if id, _, err := t.Store.RecordReflection(db.ReflectionInput{
			IntentID:     intent.ID,
			Source:       "system",
			Category:     category,
			Target:       compactAutoReflectionTarget(summary),
			FailedAction: preview(summary, 240),
			RootCause:    preview(rootCause, 400),
			NextStrategy: nextStrategy,
			Severity:     severity,
		}); err == nil && id > 0 {
			log.Printf("[reflexion] task %s 自动沉淀反思 #%d (intent=%d category=%s)", t.ID, id, intent.ID, category)
		}
	}

	// 2. Apply deterministic LATS-Lite branch pruning / finding boosting.
	adjusts, err := t.Store.ApplyBranchPruning(cfg.BranchStallLimit)
	if err != nil {
		log.Printf("[lats] task %s 分支健康度评估失败: %v", t.ID, err)
		return
	}
	for _, adj := range adjusts {
		ids := make([]string, len(adj.AffectedIntentIDs))
		for i, id := range adj.AffectedIntentIDs {
			ids[i] = fmt.Sprintf("#%d", id)
		}
		switch adj.Action {
		case "demote":
			msg := fmt.Sprintf("LATS 分支止损：分支 #%d（%s）连续 %d 次意图未产出有效进展，已自动降权排队意图 %s，优先调度其他健康分支。",
				adj.RootIntentID, preview(adj.RootSummary, 60), adj.ConsecutiveStalls, strings.Join(ids, "、"))
			log.Printf("[lats] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
		case "boost":
			msg := fmt.Sprintf("LATS 优势聚焦：分支 #%d（%s）已产出 %d 条漏洞线索，已自动提权后续排队意图 %s 集中深挖。",
				adj.RootIntentID, preview(adj.RootSummary, 60), adj.FindingsYielded, strings.Join(ids, "、"))
			log.Printf("[lats] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
		}
	}
}

// recordFindingRejectionReflection writes a high-priority live reflection onto
// the originating task's blackboard whenever Retester or a human reviewer marks
// a candidate finding as false_positive, so sibling workers immediately avoid
// chasing the same false-positive signal.
func (s *Server) recordFindingRejectionReflection(finding *db.DBFinding, verdict, actor string) {
	if s == nil || s.m == nil || s.m.pg == nil || finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(verdict), "false_positive") {
		return
	}
	if !s.explorationStrategy().AutoReflectOnFalsePositive {
		return
	}
	taskIDStr := strconv.FormatInt(*finding.TaskID, 10)
	t, ok := s.m.Task(taskIDStr)
	if !ok || t == nil || t.Store == nil {
		return
	}
	var reason, counter string
	_ = s.m.pg.QueryRow(`
		SELECT reason, counter_evidence FROM finding_verification_reviews
		WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, finding.ID).Scan(&reason, &counter)

	source := "retester"
	if strings.EqualFold(strings.TrimSpace(actor), "human") {
		source = "human"
	}
	rootCause := strings.TrimSpace(reason)
	if strings.TrimSpace(counter) != "" {
		if rootCause != "" {
			rootCause += " | 反证：" + strings.TrimSpace(counter)
		} else {
			rootCause = strings.TrimSpace(counter)
		}
	}
	if rootCause == "" {
		rootCause = "独立复核判定为误报，缺乏有效对照或真实安全边界破坏证据"
	}
	target := strings.TrimSpace(finding.Name)
	if target == "" {
		target = strings.TrimSpace(finding.VulnClass)
	}
	failedAction := fmt.Sprintf("上报候选漏洞 #%d [%s] %s", finding.ID, finding.VulnClass, finding.Summary)
	nextStrategy := "核实正常对照组与真实安全影响，避免重复将同类现象/公开行为误判为漏洞；如确有绕过须提供新机制与完整原始对照证据"

	var intentID int64
	if finding.NodeID != nil && *finding.NodeID > 0 {
		if origins, err := t.Store.FindingIntents(); err == nil {
			intentID = origins[*finding.NodeID]
		}
	}
	refID, _, err := t.Store.RecordReflection(db.ReflectionInput{
		IntentID:     intentID,
		FindingID:    finding.ID,
		Source:       source,
		Category:     "false_positive",
		Target:       preview(target, 160),
		FailedAction: preview(failedAction, 260),
		RootCause:    preview(rootCause, 500),
		NextStrategy: nextStrategy,
		Severity:     "high",
	})
	if err != nil {
		log.Printf("[reflexion] finding=%d task=%s 写入误报反思失败: %v", finding.ID, taskIDStr, err)
		return
	}
	log.Printf("[reflexion] finding=%d task=%s 已同步误报反思 #%d (source=%s)", finding.ID, taskIDStr, refID, source)
	if !isTerminalStatus(t.lifecycleSnapshot().Status) {
		t.NotifyReflection(fmt.Sprintf("漏洞 #%d（%s）已被 %s 判为误报：%s", finding.ID, preview(target, 60), source, preview(rootCause, 160)))
	}
}

// ── HTTP API: Task Reflections & Exploration Strategy Settings ──────────────

func (s *Server) taskReflectionsList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	activeOnly := r.URL.Query().Get("active") == "true"
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	refs, err := t.Store.ListReflections(activeOnly, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	activeTotal, totalCount, err := t.Store.CountReflections()
	if err != nil {
		for _, item := range refs {
			if item.Active {
				activeTotal++
			}
		}
		totalCount = len(refs)
	}
	cfg := s.explorationStrategy()
	branches, err := t.Store.EvaluateBranchHealth(cfg.BranchStallLimit)
	if err != nil {
		branches = []db.BranchHealth{}
	}
	writeJSON(w, 200, map[string]any{
		"reflections":   refs,
		"active_total":  activeTotal,
		"total":         totalCount,
		"branch_health": branches,
		"strategy":      cfg,
	})
}

func (s *Server) taskReflectionsCreate(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var in db.ReflectionInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	in.Source = "human"
	id, deduped, err := t.Store.RecordReflection(in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !isTerminalStatus(t.lifecycleSnapshot().Status) {
		t.NotifyReflection(fmt.Sprintf("人工写入反思 #%d [%s]：%s（建议：%s）",
			id, in.Category, preview(in.RootCause, 120), preview(in.NextStrategy, 120)))
	}
	refs, _ := t.Store.ListReflections(false, 50)
	var created *db.Reflection
	for i := range refs {
		if refs[i].ID == id {
			created = &refs[i]
			break
		}
	}
	writeJSON(w, 201, map[string]any{
		"id":           id,
		"deduplicated": deduped,
		"reflection":   created,
	})
}

func (s *Server) taskReflectionsPatch(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil || rid <= 0 {
		writeErr(w, 400, "invalid reflection id")
		return
	}
	var body struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	updated, err := t.Store.SetReflectionActive(rid, body.Active)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !updated {
		writeErr(w, 404, "reflection not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": rid, "active": body.Active})
}

func (s *Server) taskReflectionsDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil || rid <= 0 {
		writeErr(w, 400, "invalid reflection id")
		return
	}
	deleted, err := t.Store.DeleteReflection(rid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "reflection not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": rid})
}

func (s *Server) getExplorationStrategy(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.explorationStrategy())
}

func (s *Server) putExplorationStrategy(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var cfg db.ExplorationStrategyConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	saved, err := s.m.pg.SaveExplorationStrategyConfig(cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, saved)
}
