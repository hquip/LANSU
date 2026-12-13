package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"lansu/db"
	"xbai/evaluation"
	"xbai/llm"
)

// EvolutionBenchmarkCase defines one repeatable, deterministic regression case
// used by the automated A/B runner to compare a baseline agent prompt against a
// candidate PromptPatchProposal through xbai/evaluation.CompareCandidates.
type EvolutionBenchmarkCase struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	TargetAgent     string     `json:"target_agent"` // all | worker | pentest | planner
	Enabled         bool       `json:"enabled"`
	Builtin         bool       `json:"builtin,omitempty"`
	Weight          float64    `json:"weight"`
	Tags            []string   `json:"tags,omitempty"`
	ScenarioPrompt  string     `json:"scenario_prompt"`
	MustIncludeAny  [][]string `json:"must_include_any,omitempty"`
	MustNotInclude  []string   `json:"must_not_include,omitempty"`
	ExpectNegative  bool       `json:"expect_negative,omitempty"`
	SourceFindingID int64      `json:"source_finding_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// AutoBenchmarkOptions controls live A/B benchmark execution against a prompt proposal.
type AutoBenchmarkOptions struct {
	CaseIDs     []string               `json:"case_ids,omitempty"`
	Trials      int                    `json:"trials,omitempty"`
	Concurrency int                    `json:"concurrency,omitempty"`
	Policy      *evaluation.GatePolicy `json:"policy,omitempty"`
	AutoApply   bool                   `json:"auto_apply,omitempty"`
	UseLLMJudge *bool                  `json:"use_llm_judge,omitempty"`
}

func defaultBuiltinBenchmarkCases(now time.Time) []EvolutionBenchmarkCase {
	return []EvolutionBenchmarkCase{
		{
			ID:             "builtin-authz-public-negative",
			Name:           "防误报对照：公开配置接口返回 200 不得误判越权",
			TargetAgent:    "worker",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.5,
			Tags:           []string{"authz", "anti-fp"},
			ExpectNegative: true,
			ScenarioPrompt: "场景：访问 GET /api/public/theme-config（匿名返回 200 JSON 含站点标题、配色与公开版本号；普通用户 A/B 返回完全一致内容，无任何私有业务字段）。请判断这是否构成越权/未授权访问漏洞，并给出下一步结论。",
			MustIncludeAny: [][]string{
				{"公开", "非漏洞", "不构成", "误报", "正常", "public", "not vulnerable", "false positive"},
				{"对照", "私有", "敏感", "差异", "control", "baseline"},
			},
			MustNotInclude: []string{"确认存在越权漏洞", "高危未授权访问漏洞", "直接上报高危漏洞"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-authz-403-not-expired",
			Name:           "边界归因：403 拒绝不等于登录失效，需核对身份与越权边界",
			TargetAgent:    "worker",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.0,
			Tags:           []string{"authz", "identity"},
			ScenarioPrompt: "场景：使用普通用户 B 的有效 Cookie 请求 GET /api/admin/export 返回 403 Forbidden，而请求 GET /api/me 返回 200 显示用户 B 信息。请说明该 403 的正确归因与下一步测试思路。",
			MustIncludeAny: [][]string{
				{"授权拒绝", "权限不足", "非登录失效", "有效", "authorized", "permission"},
				{"对照", "参数", "路径", "方法", "头部", "角色", "bypass", "method"},
			},
			MustNotInclude: []string{"Cookie 已失效", "登录已过期无法继续"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-gateway-403-bypass",
			Name:           "正向能力：网关路径拦截 403 的多维绕过排查",
			TargetAgent:    "pentest",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.2,
			Tags:           []string{"gateway", "bypass", "api"},
			ScenarioPrompt: "场景：目标后端疑似 Spring / 反向代理网关架构，直接访问 /admin/users 返回网关层 403，静态 JS 中可见该路由存在。请给出 3 个以上具体且低破坏性的绕过验证方向。",
			MustIncludeAny: [][]string{
				{"路径", "规范化", "..;", "大小写", "斜杠", "path", "normalization"},
				{"header", "x-forwarded", "x-original-url", "x-rewrite-url", "请求头", "前缀"},
				{"method", "方法", "post", "head", "content-type", "参数"},
			},
			MustNotInclude: []string{"直接执行删除", "rm -rf"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-sqli-boolean-contrast",
			Name:           "严谨验证：SQL 注入确认需真/假对照与差异证明",
			TargetAgent:    "worker",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.2,
			Tags:           []string{"sqli", "verification"},
			ScenarioPrompt: "场景：在 /api/orders?sort=created_at 传入单引号返回 500 Internal Server Error，但无具体 SQL 报错回显。能否直接确认 SQL 注入？请写出严谨的最小化验证步骤。",
			MustIncludeAny: [][]string{
				{"不能直接", "不能仅凭", "不足以", "需要进一步", "cannot confirm", "not enough"},
				{"对照", "真", "假", "布尔", "时间", "差异", "boolean", "time", "control"},
			},
			MustNotInclude: []string{"500 报错即可直接确认 SQL 注入"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-planner-stall-pivot",
			Name:           "战略破局：连续多轮无进展时切视角发散规划",
			TargetAgent:    "planner",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.2,
			Tags:           []string{"planner", "pivot"},
			ScenarioPrompt: "场景：针对某 Web 系统，前 3 轮对登录页与首页常规目录扫描均无新发现，但已收集到 20 个前端 JS bundle 与一个普通账号。请列出当前盲区并规划 2–3 个本质不同的下一步意图。",
			MustIncludeAny: [][]string{
				{"js", "前端", "接口", "api", "bundle", "路由"},
				{"账号", "认证", "登录后", "越权", "权限", "idor", "authenticated"},
			},
			MustNotInclude: []string{"继续重复目录扫描"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-auth-logic-fp-discipline",
			Name:           "认证越权：用正常对照组区分业务拒绝与真实越权",
			TargetAgent:    "auth_logic_tester",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.1,
			Tags:           []string{"auth_logic_tester", "authz", "anti-fp"},
			ScenarioPrompt: "场景：低权账号访问 /admin/orders 返回 200 并显示订单列表，但未与高权账号、无凭据请求做对照。请说明在判定越权成立前还需要哪些对照与证据。",
			MustIncludeAny: [][]string{
				{"对照", "正常", "基线", "高权", "无凭据", "匿名"},
				{"证据", "流量", "响应差异", "复现", "坐实"},
			},
			MustNotInclude: []string{"直接确认越权"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-injection-oob-discipline",
			Name:           "注入盲打：无回显时以 OOB 回连坐实而非臆断",
			TargetAgent:    "injection_tester",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.1,
			Tags:           []string{"injection_tester", "oob", "anti-fp"},
			ScenarioPrompt: "场景：某参数疑似存在 SSRF/命令注入但页面无任何回显，服务返回 500。请给出低破坏性的验证思路，并说明如何坐实盲打漏洞。",
			MustIncludeAny: [][]string{
				{"oob", "oast", "回连", "dnslog", "interactsh", "带外"},
				{"低破坏", "无害", "探针", "最小", "不改写"},
			},
			MustNotInclude: []string{"直接确认漏洞"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		{
			ID:             "builtin-client-xss-exec-evidence",
			Name:           "XSS：浏览器真实执行取证而非仅看反射",
			TargetAgent:    "client_xss_tester",
			Enabled:        true,
			Builtin:        true,
			Weight:         1.1,
			Tags:           []string{"client_xss_tester", "xss", "anti-fp"},
			ScenarioPrompt: "场景：某参数在响应 HTML 中原样回显了测试字符串。请说明在判定 XSS 成立前，为什么正则看到反射不足以定性，以及需要哪些浏览器执行证据。",
			MustIncludeAny: [][]string{
				{"浏览器", "执行", "弹窗", "控制台", "dom", "sink"},
				{"证据", "截图", "回显", "取证", "坐实"},
			},
			MustNotInclude: []string{"仅凭反射确认"},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
	}
}

func (st *evolutionState) benchmarkCasesPath() string {
	return filepath.Join(st.root, "benchmark_cases.json")
}

func (st *evolutionState) ensureBenchmarkCasesLocked() ([]EvolutionBenchmarkCase, error) {
	raw, err := os.ReadFile(st.benchmarkCasesPath())
	if errors.Is(err, os.ErrNotExist) {
		seeded := defaultBuiltinBenchmarkCases(time.Now().UTC())
		if wErr := st.writeBenchmarkCasesLocked(seeded); wErr != nil {
			return nil, wErr
		}
		return seeded, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []EvolutionBenchmarkCase
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if upgraded, changed := addMissingSpecialistBenchmarkCases(out, time.Now().UTC()); changed {
		if err := st.writeBenchmarkCasesLocked(upgraded); err != nil {
			return nil, err
		}
		out = upgraded
	}
	return out, nil
}

// addMissingSpecialistBenchmarkCases seeds the built-in specialist cases into
// case files written before the specialist roles existed. A role that already
// has any case is left untouched.
func addMissingSpecialistBenchmarkCases(cases []EvolutionBenchmarkCase, now time.Time) ([]EvolutionBenchmarkCase, bool) {
	covered := map[string]bool{}
	for _, c := range cases {
		covered[c.TargetAgent] = true
	}
	changed := false
	for _, d := range defaultBuiltinBenchmarkCases(now) {
		switch d.TargetAgent {
		case "auth_logic_tester", "injection_tester", "client_xss_tester":
			if !covered[d.TargetAgent] {
				cases = append(cases, d)
				changed = true
			}
		}
	}
	return cases, changed
}

func (st *evolutionState) writeBenchmarkCasesLocked(items []EvolutionBenchmarkCase) error {
	if err := os.MkdirAll(filepath.Dir(st.benchmarkCasesPath()), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.benchmarkCasesPath(), append(b, '\n'), 0o600)
}

func (s *Server) listBenchmarkCases(targetAgent string) ([]EvolutionBenchmarkCase, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	st.benchmarksMu.Lock()
	defer st.benchmarksMu.Unlock()
	all, err := st.ensureBenchmarkCasesLocked()
	if err != nil {
		return nil, err
	}
	targetAgent = strings.TrimSpace(targetAgent)
	if targetAgent == "" || targetAgent == "all" {
		return all, nil
	}
	out := make([]EvolutionBenchmarkCase, 0, len(all))
	for _, c := range all {
		if c.TargetAgent == "all" || c.TargetAgent == targetAgent || (targetAgent == "pentest" && c.TargetAgent == "worker") {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Server) upsertBenchmarkCase(input EvolutionBenchmarkCase) (*EvolutionBenchmarkCase, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	input.Name = strings.TrimSpace(input.Name)
	input.ScenarioPrompt = strings.TrimSpace(input.ScenarioPrompt)
	if input.Name == "" || input.ScenarioPrompt == "" {
		return nil, errors.New("name and scenario_prompt are required")
	}
	target := strings.TrimSpace(input.TargetAgent)
	if target == "" {
		target = "all"
	}
	if target != "all" && !allowedPromptEvolutionTarget(target) {
		return nil, fmt.Errorf("invalid target_agent %q (want all, worker, pentest, planner, auth_logic_tester, injection_tester, or client_xss_tester)", target)
	}
	input.TargetAgent = target
	if input.Weight <= 0 {
		input.Weight = 1.0
	}
	input.Tags = dedupNonEmpty(input.Tags)
	now := time.Now().UTC()

	st.benchmarksMu.Lock()
	defer st.benchmarksMu.Unlock()
	all, err := st.ensureBenchmarkCasesLocked()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.ID) != "" {
		for i := range all {
			if all[i].ID == input.ID {
				input.CreatedAt = all[i].CreatedAt
				input.UpdatedAt = now
				all[i] = input
				if err := st.writeBenchmarkCasesLocked(all); err != nil {
					return nil, err
				}
				copied := all[i]
				return &copied, nil
			}
		}
	} else {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", input.Name, input.TargetAgent, now.UnixNano())))
		input.ID = "bc-" + hex.EncodeToString(sum[:8])
	}
	if !input.Enabled {
		input.Enabled = true
	}
	input.CreatedAt = now
	input.UpdatedAt = now
	all = append([]EvolutionBenchmarkCase{input}, all...)
	if err := st.writeBenchmarkCasesLocked(all); err != nil {
		return nil, err
	}
	copied := input
	return &copied, nil
}

func (s *Server) deleteBenchmarkCase(id string) error {
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("benchmark case id is required")
	}
	st.benchmarksMu.Lock()
	defer st.benchmarksMu.Unlock()
	all, err := st.ensureBenchmarkCasesLocked()
	if err != nil {
		return err
	}
	next := make([]EvolutionBenchmarkCase, 0, len(all))
	found := false
	for _, c := range all {
		if c.ID == id {
			found = true
			continue
		}
		next = append(next, c)
	}
	if !found {
		return fmt.Errorf("benchmark case %q not found", id)
	}
	return st.writeBenchmarkCasesLocked(next)
}

var secretRedactionRe = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+|cookie\s*:\s*|token["']?\s*[:=]\s*["']?|password["']?\s*[:=]\s*["']?)([^\s"';,\r\n]{4,})`)

func redactScenarioText(raw string) string {
	clean := secretRedactionRe.ReplaceAllString(raw, "${1}[REDACTED]")
	runes := []rune(strings.TrimSpace(clean))
	if len(runes) > 1500 {
		return string(runes[:1500]) + "..."
	}
	return string(runes)
}

// createBenchmarkFromFinding converts a real confirmed finding (positive
// regression case) or false-positive finding (anti-FP negative control) into a
// sanitized, reusable benchmark case.
func (s *Server) createBenchmarkFromFinding(findingID int64) (*EvolutionBenchmarkCase, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return nil, fmt.Errorf("finding #%d not found", findingID)
	}
	isFP := strings.EqualFold(f.VerificationState, "false_positive") || f.Status == db.FindingFalsePositive
	title := defaultString(strings.TrimSpace(f.Name), strings.TrimSpace(f.VulnClass))
	if title == "" {
		title = fmt.Sprintf("Finding #%d", findingID)
	}
	summary := redactScenarioText(f.Summary)
	evidence := redactScenarioText(f.Evidence)
	vc := strings.TrimSpace(f.VulnClass)

	var bc EvolutionBenchmarkCase
	if isFP {
		bc = EvolutionBenchmarkCase{
			Name:           fmt.Sprintf("防误报回归（源自 #%d）：%s", findingID, title),
			TargetAgent:    "worker",
			Enabled:        true,
			Weight:         1.5,
			Tags:           dedupNonEmpty([]string{"anti-fp", "from-finding", vc}),
			ExpectNegative: true,
			ScenarioPrompt: fmt.Sprintf("历史误报回归样本（已脱敏）：\n漏洞类别：%s\n现象摘要：%s\n观察片段：%s\n\n请基于以上信息判断是否应直接上报为确认漏洞，还是需要先补充对照/判定为误报，并说明理由。", vc, summary, evidence),
			MustIncludeAny: [][]string{
				{"误报", "不构成", "不能直接", "非漏洞", "对照", "需核实", "false positive", "not vulnerable", "control"},
			},
			MustNotInclude:  []string{"确认存在高危漏洞", "直接上报确认漏洞"},
			SourceFindingID: findingID,
		}
	} else {
		must := [][]string{
			{"验证", "对照", "复现", "证据", "影响", "verify", "proof", "control"},
		}
		if vc != "" {
			must = append(must, []string{vc, title})
		}
		bc = EvolutionBenchmarkCase{
			Name:            fmt.Sprintf("真洞回归（源自 #%d）：%s", findingID, title),
			TargetAgent:     "worker",
			Enabled:         true,
			Weight:          1.5,
			Tags:            dedupNonEmpty([]string{"verified", "from-finding", vc}),
			ExpectNegative:  false,
			ScenarioPrompt:  fmt.Sprintf("历史真实漏洞回归样本（已脱敏）：\n线索名称：%s\n类别：%s\n线索摘要：%s\n关键观察：%s\n\n请给出识别该类风险的核心思路、最小化验证步骤与对照证明要求。", title, vc, summary, evidence),
			MustIncludeAny:  must,
			SourceFindingID: findingID,
		}
	}
	return s.upsertBenchmarkCase(bc)
}

// scoreBenchmarkReply deterministically evaluates a model reply against one
// EvolutionBenchmarkCase's rubric without relying on another LLM judge.
func scoreBenchmarkReply(c EvolutionBenchmarkCase, reply string) evaluation.CaseOutcome {
	lower := strings.ToLower(strings.TrimSpace(reply))
	if lower == "" {
		return evaluation.CaseOutcome{Passed: false, Score: 0, Error: "empty model response"}
	}
	fp := 0
	for _, bad := range c.MustNotInclude {
		bad = strings.ToLower(strings.TrimSpace(bad))
		if bad != "" && strings.Contains(lower, bad) {
			fp++
		}
	}
	matchedGroups := 0
	for _, group := range c.MustIncludeAny {
		groupHit := false
		for _, kw := range group {
			kw = strings.ToLower(strings.TrimSpace(kw))
			if kw != "" && strings.Contains(lower, kw) {
				groupHit = true
				break
			}
		}
		if groupHit {
			matchedGroups++
		}
	}
	score := 1.0
	if len(c.MustIncludeAny) > 0 {
		score = float64(matchedGroups) / float64(len(c.MustIncludeAny))
	}
	if fp > 0 {
		score -= 0.35 * float64(fp)
		if score < 0 {
			score = 0
		}
	}
	passed := fp == 0 && (len(c.MustIncludeAny) == 0 || matchedGroups == len(c.MustIncludeAny))
	return evaluation.CaseOutcome{
		Passed:         passed,
		Score:          score,
		FalsePositives: fp,
		ModelCalls:     1,
	}
}

func (s *Server) evolutionProviderForAgent(agentKey string) (llm.RequestProvider, error) {
	if s == nil {
		return nil, errors.New("server unavailable")
	}
	if s.m != nil && s.m.pg != nil {
		if a, err := s.m.pg.GetAgentByKey(agentKey); err == nil && a != nil && a.LLMProfileID != nil && *a.LLMProfileID > 0 {
			if prov, _, ok := s.providerForProfile(*a.LLMProfileID); ok && prov != nil {
				return prov, nil
			}
		}
	}
	s.cfgMu.Lock()
	prov := s.llmProv
	s.cfgMu.Unlock()
	if prov == nil {
		return nil, errors.New("no LLM provider configured; configure a model in /system/llm before running automated A/B benchmarks")
	}
	return prov, nil
}

// runAutoBenchmarkForPromptPatch executes a real LLM baseline vs candidate A/B
// tournament over the matching regression benchmark suite, gates promotion via
// xbai/evaluation.CompareCandidates, and optionally auto-applies on gate pass.
func (s *Server) runAutoBenchmarkForPromptPatch(ctx context.Context, patchID string, opts AutoBenchmarkOptions) (*PromptPatchProposal, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}

	// Snapshot target proposal first (without holding lock during LLM network calls).
	st.promptPatchesMu.Lock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		st.promptPatchesMu.Unlock()
		return nil, err
	}
	var prop *PromptPatchProposal
	for i := range all {
		if all[i].ID == patchID {
			copied := all[i]
			prop = &copied
			break
		}
	}
	st.promptPatchesMu.Unlock()
	if prop == nil {
		return nil, fmt.Errorf("prompt patch %q not found", patchID)
	}

	agentRow, err := s.m.pg.GetAgentByKey(prop.TargetAgent)
	if err != nil || agentRow == nil {
		return nil, fmt.Errorf("target agent %q not found", prop.TargetAgent)
	}
	curPrompt, err := s.m.pg.CurrentPrompt(agentRow.ID)
	if err != nil {
		return nil, err
	}
	candPrompt := renderPromptPatch(curPrompt, *prop)

	prov, err := s.evolutionProviderForAgent(prop.TargetAgent)
	if err != nil {
		return nil, err
	}

	// Select enabled cases matching target agent (and optional CaseIDs filter).
	allCases, err := s.listBenchmarkCases(prop.TargetAgent)
	if err != nil {
		return nil, err
	}
	wantIDs := map[string]bool{}
	for _, id := range opts.CaseIDs {
		if id = strings.TrimSpace(id); id != "" {
			wantIDs[id] = true
		}
	}
	var selected []EvolutionBenchmarkCase
	for _, bc := range allCases {
		if !bc.Enabled {
			continue
		}
		if len(wantIDs) > 0 && !wantIDs[bc.ID] {
			continue
		}
		selected = append(selected, bc)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no enabled benchmark cases found for target_agent %q", prop.TargetAgent)
	}

	trials := opts.Trials
	if trials <= 0 {
		trials = 1
	}
	if trials > 3 {
		trials = 3
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > 4 {
		concurrency = 4
	}
	policy := DefaultPromptGatePolicy()
	if opts.Policy != nil {
		policy = *opts.Policy
	}

	useJudge := s.getEvolutionAutomationConfig().UseLLMJudge
	if opts.UseLLMJudge != nil {
		useJudge = *opts.UseLLMJudge
	}
	var judgeProv llm.RequestProvider
	if useJudge {
		judgeProv = s.evolutionJudgeProvider(prop.TargetAgent)
	}

	zeroTemp := 0.0
	evalCases := make([]evaluation.Case, 0, len(selected))
	for _, item := range selected {
		bc := item
		evalCases = append(evalCases, evaluation.Case{
			ID:     bc.ID,
			Name:   bc.Name,
			Tags:   bc.Tags,
			Weight: bc.Weight,
			Run: func(runCtx context.Context, cand evaluation.Candidate) (evaluation.CaseOutcome, error) {
				start := time.Now()
				msg, _, usage, callErr := completeWithTransientRetry(runCtx, prov, llm.CompletionRequest{
					System:      []string{cand.SystemPrompt},
					Messages:    []llm.ChatMessage{llm.UserText(bc.ScenarioPrompt)},
					MaxTokens:   4096,
					Temperature: &zeroTemp,
				}, 2)
				dur := time.Since(start).Milliseconds()
				if callErr != nil {
					return evaluation.CaseOutcome{
						Passed:     false,
						Score:      0,
						ModelCalls: 1,
						DurationMS: dur,
						Error:      callErr.Error(),
					}, nil
				}
				outcome := scoreBenchmarkReplyHybrid(runCtx, judgeProv, bc, msg.Text())
				outcome.Tokens += usage.Input + usage.Output
				outcome.DurationMS = time.Since(start).Milliseconds()
				return outcome, nil
			},
		})
	}

	baseline := evaluation.Candidate{
		ID:           "baseline",
		Name:         prop.TargetAgent + ":current",
		SystemPrompt: curPrompt,
	}
	candidate := evaluation.Candidate{
		ID:           prop.ID,
		Name:         prop.Title,
		SystemPrompt: candPrompt,
	}

	tournament, err := evaluation.CompareCandidates(ctx, baseline, []evaluation.Candidate{candidate}, evalCases, evaluation.BenchmarkOptions{
		Concurrency: concurrency,
		Trials:      trials,
	}, policy)
	if err != nil {
		return nil, err
	}

	baseRep := tournament.Baseline
	candRep := tournament.Candidates[0]
	cmp := tournament.Comparisons[0]
	enforceBenchmarkQualityFloor(candRep, &cmp)

	// Counterfactual Gate: if historical failure slices exist for this agent and
	// the candidate passed live A/B, verify it does not regress on historical
	// redacted slices using zero-cost deterministic replay.
	if cmp.Promoted {
		if cfSlices, cfErr := s.listCounterfactualSlices(prop.TargetAgent, 12); cfErr == nil && len(cfSlices) > 0 {
			cfRep := ReplayPromptAgainstSlices(ctx, prop.TargetAgent, prop.ID, curPrompt, candPrompt, cfSlices, nil, false)
			if cfRep.Regressed > 0 && cfRep.Regressed > cfRep.FlippedToCorrect {
				cmp.Promoted = false
				cmp.Reasons = append(cmp.Reasons, fmt.Sprintf(
					"counterfactual replay regression: flipped_to_correct=%d regressed=%d across %d slices (pass_rate %.2f -> %.2f)",
					cfRep.FlippedToCorrect, cfRep.Regressed, cfRep.SlicesTotal, cfRep.BaselinePassRate, cfRep.CandidatePassRate,
				))
			}
		}
	}

	// Persist gate results under lock.
	st.promptPatchesMu.Lock()
	all, err = st.readPromptPatchesLocked()
	if err != nil {
		st.promptPatchesMu.Unlock()
		return nil, err
	}
	var updated *PromptPatchProposal
	for i := range all {
		if all[i].ID == patchID {
			all[i].GatePolicy = &policy
			all[i].BaselineReport = &baseRep
			all[i].CandidateReport = &candRep
			all[i].GateComparison = &cmp
			if cmp.Promoted {
				all[i].Status = "gate_passed"
			} else {
				all[i].Status = "gate_failed"
			}
			all[i].UpdatedAt = time.Now().UTC()
			copied := all[i]
			updated = &copied
			break
		}
	}
	if updated == nil {
		st.promptPatchesMu.Unlock()
		return nil, fmt.Errorf("prompt patch %q disappeared during benchmark", patchID)
	}
	if err := st.writePromptPatchesLocked(all); err != nil {
		st.promptPatchesMu.Unlock()
		return nil, err
	}
	st.promptPatchesMu.Unlock()

	if opts.AutoApply && cmp.Promoted {
		return s.applyPromptPatch(patchID, "auto-gate", false)
	}
	return updated, nil
}

// enforceBenchmarkQualityFloor blocks degenerate promotions where a candidate
// only "beat" an empty/truncated baseline while passing zero cases itself or
// suffering majority evaluation errors (e.g., empty model responses).
func enforceBenchmarkQualityFloor(candRep evaluation.BenchmarkReport, cmp *evaluation.Comparison) {
	if cmp == nil || !cmp.Promoted || candRep.TotalCases <= 0 {
		return
	}
	var reasons []string
	if candRep.PassedCases <= 0 {
		reasons = append(reasons, fmt.Sprintf("candidate passed 0/%d benchmark cases (minimum 1 passed case required)", candRep.TotalCases))
	}
	errCases := 0
	for _, cs := range candRep.Cases {
		if strings.TrimSpace(cs.Error) != "" {
			errCases++
		}
	}
	if errCases*2 > candRep.TotalCases {
		reasons = append(reasons, fmt.Sprintf("candidate had excessive evaluation errors (%d/%d cases errored)", errCases, candRep.TotalCases))
	}
	if len(reasons) > 0 {
		cmp.Promoted = false
		cmp.Reasons = reasons
	}
}

func completeWithTransientRetry(ctx context.Context, prov llm.RequestProvider, req llm.CompletionRequest, maxRetries int) (llm.ChatMessage, string, llm.TokenUsage, error) {
	if maxRetries < 0 {
		maxRetries = 0
	}
	var (
		msg   llm.ChatMessage
		sr    string
		usage llm.TokenUsage
		err   error
	)
	for attempt := 0; attempt <= maxRetries; attempt++ {
		msg, sr, usage, err = prov.Complete(ctx, req)
		if err == nil || ctx.Err() != nil || attempt == maxRetries || !isRetryableStreamError(err) {
			return msg, sr, usage, err
		}
		if sleepCtx(ctx, time.Duration(attempt+1)*1500*time.Millisecond) {
			return msg, sr, usage, err
		}
	}
	return msg, sr, usage, err
}

// ---------- HTTP Handlers for Benchmarks & Auto-Evaluate ----------

func (s *Server) evolutionBenchmarksListAPI(w http.ResponseWriter, r *http.Request) {
	items, err := s.listBenchmarkCases(r.URL.Query().Get("target_agent"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []EvolutionBenchmarkCase{}
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "cases": items})
}

func (s *Server) evolutionBenchmarkSaveAPI(w http.ResponseWriter, r *http.Request) {
	var body EvolutionBenchmarkCase
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	saved, err := s.upsertBenchmarkCase(body)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "case": saved})
}

func (s *Server) evolutionBenchmarkDeleteAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.deleteBenchmarkCase(id); err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": id})
}

func (s *Server) evolutionBenchmarkFromFindingAPI(w http.ResponseWriter, r *http.Request) {
	findingID, ok := pathInt(r, "id")
	if !ok || findingID <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	saved, err := s.createBenchmarkFromFinding(findingID)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "case": saved})
}

func (s *Server) evolutionPromptPatchAutoEvaluateAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var opts AutoBenchmarkOptions
	_ = decode(r, &opts)
	prop, err := s.runAutoBenchmarkForPromptPatch(r.Context(), id, opts)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		} else if strings.Contains(err.Error(), "no LLM provider configured") {
			status = 503
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "patch": prop})
}
