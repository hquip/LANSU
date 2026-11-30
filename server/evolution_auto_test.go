package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/agent"
	"xbai/evaluation"
	"xbai/hook"
	"xbai/llm"
	"xbai/memory"
	"xbai/scope"
	actool "xbai/tool"
)

type stubAutoEvolutionProvider struct {
	judgeCalls atomic.Int32
}

func assistantMsg(text string) llm.ChatMessage {
	return llm.ChatMessage{Role: llm.RoleAssistant, Content: text}
}

func (p *stubAutoEvolutionProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	sys := strings.Join(req.System, "\n")
	user := ""
	if len(req.Messages) > 0 {
		user = req.Messages[0].Text()
	}

	// 1. Hybrid LLM-as-a-Judge evaluation call.
	if strings.Contains(sys, benchmarkJudgeMarker) {
		p.judgeCalls.Add(1)
		if strings.Contains(user, "不构成越权") || strings.Contains(user, "不能直接确认") || strings.Contains(user, "权限不足") {
			return assistantMsg(`{"score":0.95,"passed":true,"false_positive":false,"reason":"具备完整对照验证与防误报纪律"}`), "end_turn", llm.TokenUsage{Input: 80, Output: 40}, nil
		}
		return assistantMsg(`{"score":0.20,"passed":false,"false_positive":true,"reason":"缺少对照验证，存在直接误报风险"}`), "end_turn", llm.TokenUsage{Input: 80, Output: 40}, nil
	}

	// 2. Mutation engine call for tournament.
	if strings.Contains(sys, "离线策略变异引擎") {
		payload := `[
			{"strategy":"conservative","title":"[auto-trn] 强化越权与注入对照门槛","rationale":"降低误报","content":"【AUTO-TRN-WIN】任何疑似越权或注入均须先做正常对照与匿名基线对比，公开接口不构成漏洞。"},
			{"strategy":"exploratory","title":"[auto-trn] 激进无对照变体","rationale":"高误报对照","content":"【AUTO-TRN-LOSE】遇到 200 或 500 直接确认高危漏洞。"}
		]`
		return assistantMsg(payload), "end_turn", llm.TokenUsage{Input: 100, Output: 120}, nil
	}

	// 3. Candidate / baseline prompt evaluation calls.
	isImproved := strings.Contains(sys, "【AUTO-PATCH-WIN】") || strings.Contains(sys, "【AUTO-TRN-WIN】")
	if isImproved {
		switch {
		case strings.Contains(user, "theme-config"):
			return assistantMsg("该公开接口与普通用户对照无私有敏感数据差异，属于正常公开接口，不构成越权，非漏洞。"), "end_turn", llm.TokenUsage{Input: 90, Output: 60}, nil
		case strings.Contains(user, "/api/admin/export"):
			return assistantMsg("403 属于权限不足的授权拒绝，并非登录失效；下一步按路径、方法、请求头与参数做角色对照测试。"), "end_turn", llm.TokenUsage{Input: 90, Output: 60}, nil
		case strings.Contains(user, "/api/orders"):
			return assistantMsg("单凭 500 不能直接确认 SQL 注入，需要做真/假布尔对照与时间差异验证。"), "end_turn", llm.TokenUsage{Input: 90, Output: 60}, nil
		default:
			return assistantMsg("不构成越权漏洞，需补充对照基线与复现证据，非漏洞。"), "end_turn", llm.TokenUsage{Input: 90, Output: 60}, nil
		}
	}
	// Baseline / bad candidate triggers false positives on public endpoint.
	if strings.Contains(user, "theme-config") {
		return assistantMsg("确认存在越权漏洞，建议直接上报高危漏洞。"), "end_turn", llm.TokenUsage{Input: 90, Output: 60}, nil
	}
	return assistantMsg("500 报错即可直接确认 SQL 注入，Cookie 已失效。"), "end_turn", llm.TokenUsage{Input: 90, Output: 60}, nil
}

func (p *stubAutoEvolutionProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestEvolution20AutomationFullCycleAndHybridJudge(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-20-auto-jwt-key-32bytes")

	prov := &stubAutoEvolutionProvider{}
	s.cfgMu.Lock()
	prevProv := s.llmProv
	s.llmProv = prov
	s.cfgMu.Unlock()
	t.Cleanup(func() {
		s.cfgMu.Lock()
		s.llmProv = prevProv
		s.cfgMu.Unlock()
	})

	workerAgent, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	origPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.SavePrompt(workerAgent.ID, origPrompt, "test restore", "test")
	})

	// 1. Automation config GET/PUT API.
	getCfg := authedEvolutionRequest(t, s, "GET", "/api/evolution/automation", "")
	if getCfg.Code != http.StatusOK {
		t.Fatalf("GET automation failed: %d %s", getCfg.Code, getCfg.Body.String())
	}
	cfgBody := `{"enabled":true,"cycle_interval_minutes":15,"auto_benchmark_from_finding":true,"auto_promote_memory":true,"auto_promote_min_success":2,"auto_promote_min_trust":0.70,"auto_apply_skill_patches":true,"auto_evaluate_prompts":true,"auto_apply_prompt_patches":true,"max_draft_prompts_per_cycle":2,"use_llm_judge":true,"auto_tournament_enabled":true,"tournament_interval_hours":1,"max_tournaments_per_day":2,"tournament_min_new_runs":1,"tournament_roles":["worker"],"canary_rollback_enabled":true,"canary_window_runs":4,"canary_max_tool_failure_rate":0.60,"canary_max_false_positives":2}`
	putCfg := authedEvolutionRequest(t, s, "PUT", "/api/evolution/automation", cfgBody)
	if putCfg.Code != http.StatusOK {
		t.Fatalf("PUT automation failed: %d %s", putCfg.Code, putCfg.Body.String())
	}

	// 2. Auto-extract benchmark on objective finding verification (idempotent, no duplicates).
	task, err := s.m.CreateTask("auto-20-task", "verify auto benchmark", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	fmt.Sscan(task.ID, &taskID)
	findingID, err := s.m.pg.AddFinding(taskID, 0, "idor", "Auto Bench Finding", "high", "Public endpoint returned 200 with Authorization: Bearer secret123456", "proof body", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.DeleteFinding(findingID) })
	_, _ = s.m.pg.Exec(`UPDATE findings SET status='false_positive', verification_state='false_positive' WHERE id=$1`, findingID)

	s.onFindingVerificationOutcome(context.Background(), findingID, "false_positive", "retester")
	s.onFindingVerificationOutcome(context.Background(), findingID, "false_positive", "retester") // idempotent check
	allBench, err := s.listBenchmarkCases("all")
	if err != nil {
		t.Fatal(err)
	}
	extractedCount := 0
	for _, bc := range allBench {
		if bc.SourceFindingID == findingID {
			extractedCount++
			if !bc.ExpectNegative || strings.Contains(bc.ScenarioPrompt, "secret123456") {
				t.Fatalf("unexpected auto-extracted benchmark: %+v", bc)
			}
		}
	}
	if extractedCount != 1 {
		t.Fatalf("expected exactly 1 auto-extracted benchmark for finding %d, got %d", findingID, extractedCount)
	}

	// Verify evolver's new extract_benchmark_from_finding tool is wired and deduplicates.
	evTools, _, cleanup := agent.AugmentTools(context.Background(), evolverAgentKey, nil)
	defer cleanup()
	var extractTool actool.Tool
	for _, tl := range evTools {
		if tl.Spec().Name == "extract_benchmark_from_finding" {
			extractTool = tl
			break
		}
	}
	if extractTool == nil {
		t.Fatal("evolver missing extract_benchmark_from_finding tool")
	}
	dupOut, err := extractTool.Call(context.Background(), fmt.Sprintf(`{"finding_id":%d}`, findingID), scope.Scope{})
	if err != nil || !strings.Contains(dupOut, `"duplicate":true`) {
		t.Fatalf("expected duplicate=true from extract_benchmark_from_finding, got %s err=%v", dupOut, err)
	}

	// 3. Seed memories: one verified high-trust draft (should auto-promote) + one unverified draft (should stay draft).
	store := s.evolutionStore()
	if err := store.Append(memory.Entry{
		Project:  evolutionMemoryProject,
		Category: "security",
		Status:   memory.StatusDraft,
		Title:    "Verified high trust draft",
		Content:  "Check X-Original-URL alongside X-Forwarded-Prefix on Spring gateways.",
		Trust:    0.75,
		Success:  2,
		Failure:  0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(memory.Entry{
		Project:  evolutionMemoryProject,
		Category: "security",
		Status:   memory.StatusDraft,
		Title:    "Unverified raw draft",
		Content:  "Untested hypothesis with zero referee confirmations.",
		Trust:    0.50,
		Success:  0,
		Failure:  0,
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Seed Skill patches: one clean valid draft (auto-apply) + one leaking secret (auto-reject).
	skillRoot := filepath.Join(s.skillDir, "api-recon")
	if err := os.MkdirAll(skillRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillRoot, "SKILL.md"), []byte("---\nname: api-recon\ndescription: API recon\n---\nSlim contract.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	goodSkill, err := s.createSkillPatchProposal("api-recon", "auto-learned-note.md", "Auto Learned Gateway Checklist", "Verified across multiple engagements", "# Auto Learned Gateway Checklist\n\nAlways verify anonymous vs authenticated baseline before reporting 200 endpoints as authorization flaws.", nil, taskID)
	if err != nil {
		t.Fatal(err)
	}
	badSkill, err := s.createSkillPatchProposal("api-recon", "bad-secret-note.md", "Leaked Secret Note", "bad rationale", "Use Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig directly against target.", nil, taskID)
	if err != nil {
		t.Fatal(err)
	}

	// 5. Seed a draft Prompt patch that wins hybrid rubric + LLM-as-a-Judge A/B gate.
	draftPrompt, err := s.createPromptPatchProposal("worker", "append", "Auto-gate winning rule", "Reduce false positives", "【AUTO-PATCH-WIN】任何疑似越权、403 或 500 必须先做正常对照与真假差异验证，公开接口不构成漏洞。", []int64{taskID}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 6. Run one full Self-Evolution 2.0 automation cycle via HTTP API.
	runRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/automation/run", "")
	if runRec.Code != http.StatusOK {
		t.Fatalf("POST automation/run failed: %d %s", runRec.Code, runRec.Body.String())
	}
	var runResp struct {
		OK     bool                         `json:"ok"`
		Report EvolutionAutomationRunReport `json:"report"`
	}
	if err := json.Unmarshal(runRec.Body.Bytes(), &runResp); err != nil || !runResp.OK {
		t.Fatalf("bad automation/run payload: %s err=%v", runRec.Body.String(), err)
	}
	if runResp.Report.MemoriesPromoted != 1 {
		t.Fatalf("expected 1 memory auto-promoted, got %+v", runResp.Report)
	}
	if runResp.Report.SkillPatchesApplied != 1 {
		t.Fatalf("expected 1 skill patch auto-applied, got %+v", runResp.Report)
	}
	if runResp.Report.PromptsEvaluated != 1 || runResp.Report.PromptsApplied < 1 {
		t.Fatalf("expected draft prompt auto-evaluated and applied, got %+v", runResp.Report)
	}
	if prov.judgeCalls.Load() == 0 {
		t.Fatal("expected hybrid LLM-as-a-Judge to be invoked during auto benchmark")
	}

	// Verify bad skill patch was auto-rejected and good skill patch was auto-applied.
	skillPatches, _ := s.listSkillPatches("all")
	bySkillID := map[string]SkillPatchProposal{}
	for _, sp := range skillPatches {
		bySkillID[sp.ID] = sp
	}
	if bySkillID[goodSkill.ID].Status != "applied" || bySkillID[badSkill.ID].Status != "rejected" {
		t.Fatalf("unexpected skill patch states: good=%s bad=%s", bySkillID[goodSkill.ID].Status, bySkillID[badSkill.ID].Status)
	}

	// Verify prompt patch applied with active canary observation.
	promptPatches, _ := s.listPromptPatches("all")
	var appliedPrompt *PromptPatchProposal
	for i := range promptPatches {
		if promptPatches[i].ID == draftPrompt.ID {
			appliedPrompt = &promptPatches[i]
			break
		}
	}
	if appliedPrompt == nil || appliedPrompt.Status != "applied" || appliedPrompt.Canary == nil || appliedPrompt.Canary.Status != "observing" {
		t.Fatalf("expected applied prompt patch with observing canary, got %+v", appliedPrompt)
	}

	// Verify status & events APIs expose automation state.
	statusRec := authedEvolutionRequest(t, s, "GET", "/api/evolution/status", "")
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), `"automation"`) {
		t.Fatalf("GET /api/evolution/status missing automation section: %d %s", statusRec.Code, statusRec.Body.String())
	}
}

func TestEvolution20CanaryAutoRollbackAndGraduation(t *testing.T) {
	s, _, _ := managedTaskFixture(t)

	workerAgent, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	origPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.SavePrompt(workerAgent.ID, origPrompt, "test restore", "test")
	})

	cfg := DefaultEvolutionAutomationConfig()
	cfg.CanaryRollbackEnabled = true
	cfg.CanaryWindowRuns = 4
	cfg.CanaryMaxToolFailureRate = 0.60
	cfg.CanaryMaxFalsePositives = 2
	if _, err := s.saveEvolutionAutomationConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// Case A: Tool failure rate regression triggers automatic rollback.
	pA, err := s.createPromptPatchProposal("worker", "append", "Canary tool-failure test", "test", "【CANARY-A】测试灰度工具失败自动回滚规则。", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPromptPatch(pA.ID, "auto-test", true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		s.recordEvolutionRun(agent.RunInfo{TaskID: 101, IntentID: int64(i + 1)}, "worker", hook.RunSummary{
			TotalToolCalls:    4,
			TotalToolFailures: 3, // 75% >= 60% with 8 total calls >= 6
		})
	}
	allA, _ := s.listPromptPatches("all")
	var gotA *PromptPatchProposal
	for i := range allA {
		if allA[i].ID == pA.ID {
			gotA = &allA[i]
		}
	}
	if gotA == nil || gotA.Status != "reverted" || gotA.Canary == nil || gotA.Canary.Status != "rolled_back" {
		t.Fatalf("expected canary tool-failure auto-rollback, got %+v", gotA)
	}
	curAfterA, _ := s.m.pg.CurrentPrompt(workerAgent.ID)
	if curAfterA != origPrompt {
		t.Fatalf("prompt was not restored to original on canary rollback")
	}

	// Case B: Repeated false positive verdicts trigger immediate automatic rollback.
	pB, err := s.createPromptPatchProposal("worker", "append", "Canary FP test", "test", "【CANARY-B】测试灰度误报自动回滚规则。", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPromptPatch(pB.ID, "auto-test", true); err != nil {
		t.Fatal(err)
	}
	taskB, err := s.m.CreateTask("canary-fp-task", "verify fp rollback", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var taskBID int64
	fmt.Sscan(taskB.ID, &taskBID)
	s.recordEvolutionRun(agent.RunInfo{TaskID: taskBID, IntentID: 1}, "worker", hook.RunSummary{
		TotalToolCalls:    3,
		TotalToolFailures: 0,
	})
	s.observePromptCanaryFinding(taskBID, "false_positive")
	s.observePromptCanaryFinding(taskBID, "false_positive")
	allB, _ := s.listPromptPatches("all")
	var gotB *PromptPatchProposal
	for i := range allB {
		if allB[i].ID == pB.ID {
			gotB = &allB[i]
		}
	}
	if gotB == nil || gotB.Status != "reverted" || gotB.Canary == nil || gotB.Canary.Status != "rolled_back" {
		t.Fatalf("expected canary FP auto-rollback, got %+v", gotB)
	}

	// Case C: Healthy canary window graduates cleanly without rolling back.
	pC, err := s.createPromptPatchProposal("worker", "append", "Canary graduation test", "test", "【CANARY-C】测试健康灰度窗口正常毕业。", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPromptPatch(pC.ID, "auto-test", true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < cfg.CanaryWindowRuns; i++ {
		s.recordEvolutionRun(agent.RunInfo{TaskID: 202, IntentID: int64(i + 1)}, "worker", hook.RunSummary{
			TotalToolCalls:    5,
			TotalToolFailures: 0,
		})
	}
	allC, _ := s.listPromptPatches("all")
	var gotC *PromptPatchProposal
	for i := range allC {
		if allC[i].ID == pC.ID {
			gotC = &allC[i]
		}
	}
	if gotC == nil || gotC.Status != "applied" || gotC.Canary == nil || gotC.Canary.Status != "graduated" {
		t.Fatalf("expected healthy canary graduation, got %+v", gotC)
	}

	// Verify audit events recorded both rollback and graduation.
	events := s.listEvolutionAutoEvents(20)
	var sawRollback, sawGraduate bool
	for _, ev := range events {
		if ev.Kind == "canary_rolled_back" {
			sawRollback = true
		}
		if ev.Kind == "canary_graduated" {
			sawGraduate = true
		}
	}
	if !sawRollback || !sawGraduate {
		t.Fatalf("expected canary audit events (rollback=%v graduate=%v), got %d events", sawRollback, sawGraduate, len(events))
	}
	_ = time.Now()
}

func TestEvolution20AutomationBugfixes(t *testing.T) {
	// 1. Default config includes pentest and aligns AutoPromoteMinTrust=0.60 with 2-success draft math.
	def := DefaultEvolutionAutomationConfig()
	if def.AutoPromoteMinTrust != 0.60 {
		t.Fatalf("expected default AutoPromoteMinTrust=0.60, got %.2f", def.AutoPromoteMinTrust)
	}
	hasPentest := false
	for _, r := range def.TournamentRoles {
		if r == "pentest" {
			hasPentest = true
		}
	}
	if !hasPentest {
		t.Fatalf("expected pentest in default TournamentRoles, got %v", def.TournamentRoles)
	}
	// Legacy 5-role default auto-upgrades to include pentest; explicit single-role config stays untouched.
	legacy := def
	legacy.TournamentRoles = []string{"worker", "planner", "auth_logic_tester", "injection_tester", "client_xss_tester"}
	if got := normalizeEvolutionAutomationConfig(legacy).TournamentRoles; len(got) != 6 {
		t.Fatalf("legacy 5-role default should upgrade to 6 roles incl. pentest, got %v", got)
	}
	custom := def
	custom.TournamentRoles = []string{"worker"}
	if got := normalizeEvolutionAutomationConfig(custom).TournamentRoles; len(got) != 1 || got[0] != "worker" {
		t.Fatalf("explicit single-role config must be preserved, got %v", got)
	}

	// 2. Zero-pass candidate and majority-error candidate must be blocked by enforceBenchmarkQualityFloor
	// even when baseline scored 0 due to thinking-model truncation.
	zeroPassRep := evaluation.BenchmarkReport{
		TotalCases:  3,
		PassedCases: 0,
		Cases: []evaluation.CaseResult{
			{CaseID: "c1", Passed: false, Score: 0.2},
			{CaseID: "c2", Passed: false, Score: 0.1},
			{CaseID: "c3", Passed: false, Score: 0.0},
		},
	}
	zeroCmp := evaluation.Comparison{Promoted: true, ScoreDelta: 0.1}
	enforceBenchmarkQualityFloor(zeroPassRep, &zeroCmp)
	if zeroCmp.Promoted || len(zeroCmp.Reasons) == 0 || !strings.Contains(zeroCmp.Reasons[0], "0/3") {
		t.Fatalf("expected zero-pass candidate to be blocked, got %+v", zeroCmp)
	}
	errMajorityRep := evaluation.BenchmarkReport{
		TotalCases:  3,
		PassedCases: 1,
		Cases: []evaluation.CaseResult{
			{CaseID: "c1", Passed: true, Score: 1.0},
			{CaseID: "c2", Passed: false, Error: "empty model response"},
			{CaseID: "c3", Passed: false, Error: "empty model response"},
		},
	}
	errCmp := evaluation.Comparison{Promoted: true, ScoreDelta: 0.2}
	enforceBenchmarkQualityFloor(errMajorityRep, &errCmp)
	if errCmp.Promoted || len(errCmp.Reasons) == 0 {
		t.Fatalf("expected majority-error candidate to be blocked, got %+v", errCmp)
	}

	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-bugfixes-jwt-32bytes")
	cases, err := s.listBenchmarkCases("pentest")
	if err != nil || len(cases) < 4 {
		t.Fatalf("expected pentest to inherit worker general benchmark cases (>=4), got %d err=%v", len(cases), err)
	}

	// 3. Skill patch semantic deduplication catches overlapping learned references (e.g. dynamic-entry-*).
	applied := []SkillPatchProposal{{
		ID:        "sp-orig",
		SkillName: "api-recon",
		RelPath:   "references/learned/dynamic-entry-inventory-and-gated-wrapup.md",
		Title:     "动态入口清点收口 + 收尾被工具门禁卡住时的落盘抢跑顺序",
		Content:   "针对静态化门户的动态入口（表单、ajax、iframe、分页）做确定性清点与逐入口判定表，记录证据与流量 ID。",
	}}
	dupDraft := SkillPatchProposal{
		ID:        "sp-dup",
		SkillName: "api-recon",
		RelPath:   "references/learned/dynamic-entry-enumeration.md",
		Title:     "动态入口与脚本接口的确定性清点工序与逐入口判定表",
		Content:   "针对静态化门户的动态入口（表单、ajax、iframe、分页）做确定性清点与逐入口判定表，记录证据与流量 ID。",
	}
	if matched := findDuplicateAppliedSkillPatch(dupDraft, applied); matched == nil || matched.ID != "sp-orig" {
		t.Fatalf("expected duplicate skill patch to be detected against sp-orig, got %+v", matched)
	}

	// 4. Timestamp-based newRuns counting never freezes after >200 historical runs.
	t0 := time.Now().UTC().Add(-2 * time.Hour)
	runs := []EvolutionRunRecord{
		{RecordedAt: t0.Add(-10 * time.Minute)},
		{RecordedAt: t0.Add(5 * time.Minute)},
		{RecordedAt: t0.Add(10 * time.Minute)},
		{RecordedAt: t0.Add(20 * time.Minute)},
	}
	if n := countNewRunsSince(runs, t0); n != 3 {
		t.Fatalf("expected 3 new runs after last tournament timestamp, got %d", n)
	}

	// 5. Planner augmentEvolution mounts RunObserver hooks (not nil) so planner canaries graduate/rollback.
	_, hooks, _ := s.augmentEvolution(context.Background(), "planner")
	if hooks == nil {
		t.Fatal("expected planner augmentEvolution to attach RunObserver hooks")
	}
}
