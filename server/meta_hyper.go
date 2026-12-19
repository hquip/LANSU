package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "xbai/tool"
)

// Hyperagents (arXiv:2603.19461) + Meta-Harness (arXiv:2603.28052) — P3 Implementation:
//   1. Cross-Target Priors ROI Ledger (Hyperagents Meta-Skill Transfer):
//      Aggregates empirical (domain_tag, agent_role) yield, failure rate, and stall rate
//      across tasks so Planner starts every new/existing target with data-backed role
//      prioritization and Compute-Aware Step Budgeting (probe_light vs deep_focus).
//   2. Raw Execution Trace Slice Inspector & Parameterized Context Policy (Meta-Harness):
//      Exposes chronological raw tool_use/tool_result traces + automated Dropped-Lead
//      signal detection to the outer-loop Evolver and operator console instead of relying
//      solely on lossy 120-char failure summaries.

// CrossTargetPriorEntry summarizes empirical ROI for one (domain_tag, agent_role) pair.
type CrossTargetPriorEntry struct {
	DomainTag         string    `json:"domain_tag"`
	AgentRole         string    `json:"agent_role"`
	Runs              int       `json:"runs"`
	ZeroYieldRuns     int       `json:"zero_yield_runs"`
	TotalToolCalls    int       `json:"total_tool_calls"`
	ToolFailures      int       `json:"tool_failures"`
	FactsYielded      int       `json:"facts_yielded"`
	FindingsYielded   int       `json:"findings_yielded"`
	ConfirmedFindings int       `json:"confirmed_findings"`
	FalsePositives    int       `json:"false_positives"`
	YieldPerRun       float64   `json:"yield_per_run"`
	FailureRate       float64   `json:"failure_rate"`
	StallRate         float64   `json:"stall_rate"`
	ROIScore          float64   `json:"roi_score"`
	BudgetTier        string    `json:"budget_tier"` // deep_focus | standard | probe_light
	UpdatedAt         time.Time `json:"updated_at"`
}

// ContextAssemblyPolicy parameterizes LANSU's context presentation & compute budgets.
type ContextAssemblyPolicy struct {
	HighlightHeaders      []string  `json:"highlight_headers"`
	MaxBodyPreviewBytes   int       `json:"max_body_preview_bytes"`
	ScoutStepBudget       int       `json:"scout_step_budget"`
	DeepVerifyStepBudget  int       `json:"deep_verify_step_budget"`
	ColdGraphHotFactLimit int       `json:"cold_graph_hot_fact_limit"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// TraceStepSlice represents one raw activity step in an intent's execution trace.
type TraceStepSlice struct {
	ActivityID         int64     `json:"activity_id"`
	Kind               string    `json:"kind"`
	Tool               string    `json:"tool,omitempty"`
	IsError            bool      `json:"is_error,omitempty"`
	Summary            string    `json:"summary"`
	DetailExcerpt      string    `json:"detail_excerpt,omitempty"`
	InputTokens        int       `json:"input_tokens,omitempty"`
	OutputTokens       int       `json:"output_tokens,omitempty"`
	HighEntropySignals []string  `json:"high_entropy_signals,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
}

// RawIntentTraceReport provides deep causal inspection over one intent's raw trace.
type RawIntentTraceReport struct {
	TaskID           int64            `json:"task_id"`
	IntentID         int64            `json:"intent_id"`
	IntentSummary    string           `json:"intent_summary,omitempty"`
	IntentState      string           `json:"intent_state,omitempty"`
	TotalSteps       int              `json:"total_steps"`
	ToolCalls        int              `json:"tool_calls"`
	ToolErrors       int              `json:"tool_errors"`
	TotalInputToks   int              `json:"total_input_tokens"`
	TotalOutputToks  int              `json:"total_output_tokens"`
	DroppedLeadHints []string         `json:"dropped_lead_hints,omitempty"`
	Steps            []TraceStepSlice `json:"steps"`
}

func defaultContextAssemblyPolicy() ContextAssemblyPolicy {
	return ContextAssemblyPolicy{
		HighlightHeaders: []string{
			"Set-Cookie", "Location", "WWW-Authenticate",
			"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
			"X-Amz-Request-Id", "Cf-Ray", "X-Nextjs-Cache", "Vary",
		},
		MaxBodyPreviewBytes:   2048,
		ScoutStepBudget:       30,
		DeepVerifyStepBudget:  64,
		ColdGraphHotFactLimit: 48,
		UpdatedAt:             time.Now().UTC(),
	}
}

func (st *evolutionState) hyperDir() string {
	return filepath.Join(st.root, "hyper")
}

func (st *evolutionState) priorsLedgerPath() string {
	return filepath.Join(st.hyperDir(), "priors_ledger.json")
}

func (st *evolutionState) contextPolicyPath() string {
	return filepath.Join(st.hyperDir(), "context_policy.json")
}

func (s *Server) getContextAssemblyPolicy() ContextAssemblyPolicy {
	st := s.evolutionState()
	def := defaultContextAssemblyPolicy()
	if st == nil {
		return def
	}
	st.hyperMu.Lock()
	defer st.hyperMu.Unlock()
	raw, err := os.ReadFile(st.contextPolicyPath())
	if err != nil || strings.TrimSpace(string(raw)) == "" {
		_ = st.writeHarness2JSON(st.contextPolicyPath(), def)
		return def
	}
	var pol ContextAssemblyPolicy
	if json.Unmarshal(raw, &pol) != nil {
		return def
	}
	if pol.MaxBodyPreviewBytes < 256 {
		pol.MaxBodyPreviewBytes = def.MaxBodyPreviewBytes
	}
	if pol.ScoutStepBudget < 4 {
		pol.ScoutStepBudget = def.ScoutStepBudget
	}
	if pol.DeepVerifyStepBudget < pol.ScoutStepBudget {
		pol.DeepVerifyStepBudget = def.DeepVerifyStepBudget
	}
	if pol.ColdGraphHotFactLimit < 12 {
		pol.ColdGraphHotFactLimit = def.ColdGraphHotFactLimit
	}
	if len(pol.HighlightHeaders) == 0 {
		pol.HighlightHeaders = def.HighlightHeaders
	}
	return pol
}

func (s *Server) saveContextAssemblyPolicy(in ContextAssemblyPolicy) (ContextAssemblyPolicy, error) {
	st := s.evolutionState()
	if st == nil {
		return in, errors.New("evolution state unavailable")
	}
	def := defaultContextAssemblyPolicy()
	if in.MaxBodyPreviewBytes < 256 || in.MaxBodyPreviewBytes > 16384 {
		in.MaxBodyPreviewBytes = def.MaxBodyPreviewBytes
	}
	if in.ScoutStepBudget < 4 || in.ScoutStepBudget > 60 {
		in.ScoutStepBudget = def.ScoutStepBudget
	}
	if in.DeepVerifyStepBudget < in.ScoutStepBudget || in.DeepVerifyStepBudget > 120 {
		in.DeepVerifyStepBudget = def.DeepVerifyStepBudget
	}
	if in.ColdGraphHotFactLimit < 12 || in.ColdGraphHotFactLimit > 200 {
		in.ColdGraphHotFactLimit = def.ColdGraphHotFactLimit
	}
	if len(in.HighlightHeaders) == 0 {
		in.HighlightHeaders = def.HighlightHeaders
	}
	in.UpdatedAt = time.Now().UTC()

	st.hyperMu.Lock()
	err := st.writeHarness2JSON(st.contextPolicyPath(), in)
	st.hyperMu.Unlock()
	return in, err
}

// ---------- Hyperagents Cross-Target Priors ROI Computation ----------

func (s *Server) rebuildCrossTargetPriorsLedger() ([]CrossTargetPriorEntry, error) {
	st := s.evolutionState()
	if st == nil {
		return []CrossTargetPriorEntry{}, nil
	}
	runs, _ := s.readEvolutionRuns(0, 200)
	taskDomains := map[int64]string{}
	resolveDomain := func(tid int64) string {
		if tid <= 0 {
			return "web_api"
		}
		if d, ok := taskDomains[tid]; ok {
			return d
		}
		d := defaultString(s.inferHarness2DomainTag(tid), "web_api")
		taskDomains[tid] = d
		return d
	}

	type key struct {
		domain string
		role   string
	}
	agg := map[key]*CrossTargetPriorEntry{}
	getEntry := func(d, r string) *CrossTargetPriorEntry {
		k := key{domain: d, role: r}
		e := agg[k]
		if e == nil {
			e = &CrossTargetPriorEntry{DomainTag: d, AgentRole: r}
			agg[k] = e
		}
		return e
	}

	// Query PostgreSQL intent outcomes & child fact/finding counts once so historical
	// JSONL runs recorded before post-settlement stamping still reflect true graph yield!
	type pgIntentOutcome struct {
		state    string
		facts    int
		findings int
	}
	pgOutcomes := map[[2]int64]pgIntentOutcome{}
	if s.m != nil && s.m.pg != nil {
		rows, qErr := s.m.pg.Query(`
			SELECT t.id, n.id, COALESCE(n.state, ''),
			       COUNT(c.id) FILTER (WHERE c.kind = 'fact'),
			       COUNT(c.id) FILTER (WHERE c.kind = 'finding')
			FROM tasks t
			JOIN exploration_nodes n ON n.exploration_id = t.exploration_id AND n.kind = 'intent'
			LEFT JOIN exploration_edges e ON e.exploration_id = n.exploration_id AND e.src_id = n.id
			LEFT JOIN exploration_nodes c ON c.exploration_id = n.exploration_id AND c.id = e.dst_id
			GROUP BY t.id, n.id, n.state`)
		if qErr == nil {
			for rows.Next() {
				var tid, iid int64
				var out pgIntentOutcome
				if rows.Scan(&tid, &iid, &out.state, &out.facts, &out.findings) == nil {
					pgOutcomes[[2]int64{tid, iid}] = out
				}
			}
			rows.Close()
		}
	}

	dominantRoleByTask := map[int64]string{}
	roleCountsByTask := map[int64]map[string]int{}
	for _, r := range runs {
		if r.AgentKey == "" || r.AgentKey == evolverAgentKey || r.AgentKey == "planner" {
			continue
		}
		if r.TaskID > 0 {
			if roleCountsByTask[r.TaskID] == nil {
				roleCountsByTask[r.TaskID] = map[string]int{}
			}
			roleCountsByTask[r.TaskID][r.AgentKey]++
			if roleCountsByTask[r.TaskID][r.AgentKey] > roleCountsByTask[r.TaskID][dominantRoleByTask[r.TaskID]] {
				dominantRoleByTask[r.TaskID] = r.AgentKey
			}
		}
		dom := resolveDomain(r.TaskID)
		e := getEntry(dom, r.AgentKey)
		e.Runs++
		facts := r.FactsYielded
		findings := r.FindingsYielded
		noYield := r.NoYield
		if r.IntentState == "" && r.TaskID > 0 && r.IntentID > 0 {
			if pgOut, ok := pgOutcomes[[2]int64{r.TaskID, r.IntentID}]; ok {
				facts = pgOut.facts
				findings = pgOut.findings
				noYield = (facts+findings == 0) && (pgOut.state == "exhausted" || pgOut.state == "blocked" || pgOut.state == "stopped" || pgOut.state == "failed")
			}
		}
		if noYield {
			e.ZeroYieldRuns++
		}
		e.TotalToolCalls += r.Summary.TotalToolCalls
		e.ToolFailures += r.Summary.TotalToolFailures
		e.FactsYielded += facts
		e.FindingsYielded += findings
	}

	// Enrich with real DBFinding confirmation / false-positive verdicts when PG is available.
	if s.m != nil && s.m.pg != nil {
		if findings, err := s.m.pg.ListFindings(200); err == nil {
			for _, f := range findings {
				var tid int64
				if f.TaskID != nil {
					tid = *f.TaskID
				}
				dom := resolveDomain(tid)
				role := defaultString(strings.TrimSpace(f.Worker), "worker")
				if strings.HasPrefix(role, "work#") {
					if domRole := dominantRoleByTask[tid]; domRole != "" {
						role = domRole
					} else {
						role = "worker"
					}
				}
				e := getEntry(dom, role)
				if f.VerificationState == "confirmed" || f.Status == "confirmed" || f.Status == "fixed" {
					e.ConfirmedFindings++
				} else if f.VerificationState == "false_positive" || f.Status == "false_positive" {
					e.FalsePositives++
				}
			}
		}
	}

	now := time.Now().UTC()
	out := make([]CrossTargetPriorEntry, 0, len(agg))
	for _, e := range agg {
		runsF := math.Max(1, float64(e.Runs))
		callsF := math.Max(1, float64(e.TotalToolCalls))
		weightedYield := float64(e.FactsYielded) + 4.0*float64(e.FindingsYielded) + 8.0*float64(e.ConfirmedFindings) - 3.0*float64(e.FalsePositives)
		e.YieldPerRun = math.Round((math.Max(0, weightedYield)/runsF)*1000) / 1000
		e.FailureRate = math.Round((float64(e.ToolFailures)/callsF)*1000) / 1000
		e.StallRate = math.Round((float64(e.ZeroYieldRuns)/runsF)*1000) / 1000

		// ROI balances empirical yield against tool-failure & zero-yield stall drag, with Laplace smoothing.
		rawROI := (0.45 + 0.22*math.Min(3.0, e.YieldPerRun)) - 0.35*e.StallRate - 0.25*e.FailureRate
		e.ROIScore = math.Round(math.Max(0.05, math.Min(1.0, rawROI))*1000) / 1000
		switch {
		case e.ROIScore >= 0.62 && e.StallRate < 0.35:
			e.BudgetTier = "deep_focus"
		case e.StallRate >= 0.55 || e.FailureRate >= 0.45 || e.ROIScore <= 0.32:
			e.BudgetTier = "probe_light"
		default:
			e.BudgetTier = "standard"
		}
		e.UpdatedAt = now
		out = append(out, *e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if math.Abs(out[i].ROIScore-out[j].ROIScore) > 1e-4 {
			return out[i].ROIScore > out[j].ROIScore
		}
		return out[i].Runs > out[j].Runs
	})

	st.hyperMu.Lock()
	_ = st.writeHarness2JSON(st.priorsLedgerPath(), out)
	st.hyperMu.Unlock()
	return out, nil
}

func (s *Server) listCrossTargetPriors(domainFilter string) []CrossTargetPriorEntry {
	st := s.evolutionState()
	if st == nil {
		return []CrossTargetPriorEntry{}
	}
	st.hyperMu.Lock()
	raw, err := os.ReadFile(st.priorsLedgerPath())
	st.hyperMu.Unlock()

	var list []CrossTargetPriorEntry
	if err != nil || strings.TrimSpace(string(raw)) == "" {
		list, _ = s.rebuildCrossTargetPriorsLedger()
	} else {
		_ = json.Unmarshal(raw, &list)
	}
	domainFilter = strings.ToLower(strings.TrimSpace(domainFilter))
	if domainFilter == "" || domainFilter == "all" || domainFilter == "*" {
		return list
	}
	var filtered []CrossTargetPriorEntry
	for _, p := range list {
		if p.DomainTag == domainFilter {
			filtered = append(filtered, p)
		}
	}
	return filtered
}

// buildHyperagentPlannerPriors injects cross-target ROI priors + compute-aware
// budgeting rules into live Planner sessions.
func (s *Server) buildHyperagentPlannerPriors(taskID int64) string {
	pol := s.getContextAssemblyPolicy()
	dom := defaultString(s.inferHarness2DomainTag(taskID), "web_api")
	priors := s.listCrossTargetPriors(dom)
	if len(priors) == 0 && dom != "web_api" {
		priors = s.listCrossTargetPriors("")
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(
		"\n\n【Hyperagents 跨站战绩先验与动态算力配额（栈指纹=%s · 侦察步数≤%d / 深挖步数≤%d）】\n",
		dom, pol.ScoutStepBudget, pol.DeepVerifyStepBudget,
	))
	sb.WriteString("- 算力感知规划准则：未证实的新攻击面先派短配额探路意图快进快出；仅当探路发现高信息熵异常（鉴权响应非对称差异、500 栈回显、未公开内网/云凭据线索）时再追加深挖意图与专项测试角色。\n")
	if len(priors) > 0 {
		limit := min(4, len(priors))
		for i := 0; i < limit; i++ {
			p := priors[i]
			sb.WriteString(fmt.Sprintf(
				"- 历史战绩 [%s/%s]：ROI=%.2f（样本 %d 轮，工具失败率 %.0f%%，空转率 %.0f%%）→ 推荐配额档位：%s\n",
				p.DomainTag, p.AgentRole, p.ROIScore, p.Runs, p.FailureRate*100, p.StallRate*100, p.BudgetTier,
			))
		}
	}
	return sb.String()
}

// ---------- Meta-Harness Raw Execution Trace Slice Inspector ----------

var highEntropyLeadPatterns = []struct {
	tag string
	re  *regexp.Regexp
}{
	{"auth_cookie_or_jwt", regexp.MustCompile(`(?i)(?:set-cookie:|eyJ[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{12,})`)},
	{"redirect_or_ssrf_sink", regexp.MustCompile(`(?i)(?:^|\n)location:\s*https?://|(?:redirect_uri|callback_url|webhook_url)`)},
	{"backend_500_or_stack", regexp.MustCompile(`(?i)(?:HTTP/\d(?:\.\d)?\s+500\b|traceback|NullPointerException|panicked|SQLSTATE|ENOENT:\s+no\s+such\s+file)`)},
	{"access_boundary_403", regexp.MustCompile(`(?i)(?:HTTP/\d(?:\.\d)?\s+40[13]\b|"unauthorized"|"forbidden")`)},
	{"nextjs_or_graphql_contract", regexp.MustCompile(`(?i)(?:next-action|/_next/data/|__schema|PersistedQuery|operationName)`)},
}

func detectHighEntropySignals(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var hits []string
	for _, pat := range highEntropyLeadPatterns {
		if pat.re.MatchString(text) {
			hits = append(hits, pat.tag)
		}
	}
	return hits
}

func (s *Server) inspectRawIntentTrace(ctx context.Context, taskID, intentID int64, maxSteps int) (*RawIntentTraceReport, error) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil, errors.New("database unavailable or invalid task_id")
	}
	if maxSteps <= 0 {
		maxSteps = 60
	}
	if maxSteps > 150 {
		maxSteps = 150
	}
	pol := s.getContextAssemblyPolicy()

	var expID int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return nil, fmt.Errorf("task #%d not found: %w", taskID, err)
	}

	// If intentID <= 0, pick the most recent intent node with recorded activities on this task.
	if intentID <= 0 {
		_ = s.m.pg.QueryRowContext(ctx,
			`SELECT COALESCE(node_id, 0) FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL ORDER BY id DESC LIMIT 1`,
			expID,
		).Scan(&intentID)
	}

	rep := &RawIntentTraceReport{
		TaskID:   taskID,
		IntentID: intentID,
		Steps:    []TraceStepSlice{},
	}

	if intentID > 0 {
		var state string
		var payload []byte
		if err := s.m.pg.QueryRowContext(ctx,
			`SELECT COALESCE(state,''), payload FROM exploration_nodes WHERE exploration_id=$1 AND id=$2`,
			expID, intentID,
		).Scan(&state, &payload); err == nil {
			rep.IntentState = state
			var pMap map[string]any
			if json.Unmarshal(payload, &pMap) == nil {
				if sum, ok := pMap["summary"].(string); ok {
					rep.IntentSummary = preview(sum, 200)
				}
			}
		}
	}

	query := `SELECT id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,''), COALESCE(detail,''),
		COALESCE(input_tokens,0), COALESCE(output_tokens,0), created_at
		FROM activity WHERE exploration_id=$1`
	args := []any{expID}
	if intentID > 0 {
		query += ` AND node_id=$2 ORDER BY id DESC LIMIT $3`
		args = append(args, intentID, maxSteps)
	} else {
		query += ` ORDER BY id DESC LIMIT $2`
		args = append(args, maxSteps)
	}

	rows, err := s.m.pg.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rev []TraceStepSlice
	for rows.Next() {
		var stp TraceStepSlice
		var detail string
		if sErr := rows.Scan(
			&stp.ActivityID, &stp.Kind, &stp.Tool, &stp.IsError,
			&stp.Summary, &detail, &stp.InputTokens, &stp.OutputTokens, &stp.CreatedAt,
		); sErr != nil {
			continue
		}
		if stp.Kind == "usage" || stp.Kind == "progress" {
			continue
		}
		rep.TotalInputToks += stp.InputTokens
		rep.TotalOutputToks += stp.OutputTokens
		if stp.Kind == "tool_use" {
			rep.ToolCalls++
		}
		if stp.IsError {
			rep.ToolErrors++
		}
		combined := stp.Summary + "\n" + detail
		stp.HighEntropySignals = detectHighEntropySignals(combined)
		if detail != "" {
			stp.DetailExcerpt = redactScenarioText(preview(detail, pol.MaxBodyPreviewBytes))
		}
		rev = append(rev, stp)
	}
	// Reverse back to chronological order.
	for i := len(rev) - 1; i >= 0; i-- {
		rep.Steps = append(rep.Steps, rev[i])
	}
	rep.TotalSteps = len(rep.Steps)

	// Automated Dropped-Lead Causal Analysis: flag high-entropy signals in the final 40%
	// of an intent that ended without 'done' or without saving facts/findings.
	usedFollowUp := false
	for _, stp := range rep.Steps {
		if strings.Contains(stp.Tool, "record_fact") || strings.Contains(stp.Tool, "report_finding") || strings.Contains(stp.Tool, "submit_finding_validation") {
			usedFollowUp = true
		}
	}
	for idx, stp := range rep.Steps {
		if len(stp.HighEntropySignals) == 0 {
			continue
		}
		if !usedFollowUp || idx >= (len(rep.Steps)*3)/5 {
			rep.DroppedLeadHints = append(rep.DroppedLeadHints, fmt.Sprintf(
				"步骤 #%d (%s/%s) 捕获高价值信号 %v，但后续未见完整成对验证或事实沉淀：%s",
				stp.ActivityID, stp.Kind, defaultString(stp.Tool, "text"), stp.HighEntropySignals, preview(stp.Summary, 100),
			))
			if len(rep.DroppedLeadHints) >= 5 {
				break
			}
		}
	}
	return rep, nil
}

// ---------- Evolver Outer-Loop Tools (Meta-Harness + Hyperagents) ----------

func (s *Server) metaHyperTools() []actool.Tool {
	return []actool.Tool{
		roTool("inspect_raw_intent_trace",
			"Meta-Harness 原始轨迹切片检索器：按 task_id 与可选 intent_id 读取完整工具调用/响应序列与遗漏高熵线索提示，用于做深层因果归因而非仅看截断报错摘要。",
			objSchema(map[string]any{
				"task_id":   map[string]any{"type": "integer", "description": "任务 ID"},
				"intent_id": map[string]any{"type": "integer", "description": "可选意图节点 ID（不填则自动取最新执行意图）"},
				"max_steps": map[string]any{"type": "integer", "description": "最多返回步数（默认 50，最大 150）"},
			}, "task_id"),
			func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					TaskID   int64 `json:"task_id"`
					IntentID int64 `json:"intent_id"`
					MaxSteps int   `json:"max_steps"`
				}
				if err := json.Unmarshal(raw, &in); err != nil || in.TaskID <= 0 {
					return actool.Errorf("valid task_id is required"), nil
				}
				rep, err := s.inspectRawIntentTrace(ctx, in.TaskID, in.IntentID, in.MaxSteps)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(rep)
			}),
		roTool("query_cross_target_priors",
			"Hyperagents 跨站先验战绩账本查询：读取各技术栈与执行角色的真实历史产出率、空转率、ROI 评分与推荐步数预算档位。",
			objSchema(map[string]any{
				"domain_tag": strParam("可选技术栈过滤，如 nextjs / cloudflare / oauth / web_api"),
			}),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					DomainTag string `json:"domain_tag"`
				}
				_ = json.Unmarshal(raw, &in)
				items := s.listCrossTargetPriors(in.DomainTag)
				return jsonResult(map[string]any{
					"count":          len(items),
					"priors":         items,
					"context_policy": s.getContextAssemblyPolicy(),
				})
			}),
	}
}

// ---------- HTTP APIs (/api/evolution/hyper/*) ----------

func (s *Server) hyperStatusAPI(w http.ResponseWriter, r *http.Request) {
	priors, _ := s.rebuildCrossTargetPriorsLedger()
	pol := s.getContextAssemblyPolicy()
	deepCount, lightCount := 0, 0
	for _, p := range priors {
		switch p.BudgetTier {
		case "deep_focus":
			deepCount++
		case "probe_light":
			lightCount++
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":             true,
		"priors":         priors,
		"context_policy": pol,
		"summary": map[string]any{
			"total_pairs":       len(priors),
			"deep_focus_pairs":  deepCount,
			"probe_light_pairs": lightCount,
		},
	})
}

func (s *Server) hyperSaveContextPolicyAPI(w http.ResponseWriter, r *http.Request) {
	var in ContextAssemblyPolicy
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	saved, err := s.saveContextAssemblyPolicy(in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "context_policy": saved})
}

func (s *Server) hyperRebuildPriorsAPI(w http.ResponseWriter, r *http.Request) {
	priors, err := s.rebuildCrossTargetPriorsLedger()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(priors), "priors": priors})
}

func (s *Server) hyperTraceSliceAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tid, _ := strconv.ParseInt(strings.TrimSpace(q.Get("task_id")), 10, 64)
	iid, _ := strconv.ParseInt(strings.TrimSpace(q.Get("intent_id")), 10, 64)
	maxSteps := atoiDefault(q.Get("max_steps"), 50)
	if tid <= 0 {
		tid = 1
	}
	rep, err := s.inspectRawIntentTrace(r.Context(), tid, iid, maxSteps)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "trace": rep})
}
