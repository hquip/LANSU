package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lansu/agent"
	"xbai/hook"
	"xbai/llm"
	"xbai/memory"
	"xbai/scope"
	"xbai/skill"
	actool "xbai/tool"
)

func authedEvolutionRequest(t *testing.T, s *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestEvolutionEvolverSeedAndRuntimeWiring(t *testing.T) {
	s, _, _ := managedTaskFixture(t)

	// 1. Fixed evolver agent, prompt, tool bindings, and trigger seeded once.
	ev, err := s.m.pg.GetAgentByKey(evolverAgentKey)
	if err != nil || ev == nil {
		t.Fatalf("evolver agent not seeded: %v", err)
	}
	prompt, err := s.m.pg.CurrentPrompt(ev.ID)
	if err != nil || !strings.Contains(prompt, "离线渗透复盘进化教练") {
		t.Fatalf("evolver prompt missing: err=%v prompt=%q", err, prompt)
	}
	triggers, err := s.m.pg.ListTriggersFor(evolverAgentKey)
	if err != nil || len(triggers) == 0 {
		t.Fatalf("evolver triggers missing: err=%v len=%d", err, len(triggers))
	}
	if !triggers[0].Enabled || !triggers[0].OnGoalMet || !triggers[0].OnTaskTimeout {
		t.Fatalf("unexpected evolver trigger flags: %+v", triggers[0])
	}

	// 2. Worker receives query_memory + propose_memory + NativeHooks + MemoryGuidance,
	//    and does NOT receive evolver-only tools.
	workerCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 99, IntentID: 7})
	workerTools, workerDef, workerCleanup := agent.AugmentTools(workerCtx, "worker", nil)
	defer workerCleanup()
	workerNames := map[string]actool.Tool{}
	for _, tl := range workerTools {
		workerNames[tl.Spec().Name] = tl
	}
	if workerNames["query_memory"] == nil || workerNames["propose_memory"] == nil {
		t.Fatalf("worker missing memory tools: have query=%v propose=%v", workerNames["query_memory"] != nil, workerNames["propose_memory"] != nil)
	}
	if workerNames["feedback_memory"] != nil || workerNames["propose_skill_patch"] != nil {
		t.Fatalf("worker should not receive evolver-only tools")
	}
	if workerDef.NativeHooks == nil {
		t.Fatal("worker missing RunObserver NativeHooks")
	}
	if !strings.Contains(workerDef.MemoryGuidance, "query_memory") {
		t.Fatalf("worker missing MemoryGuidance: %q", workerDef.MemoryGuidance)
	}

	// 3. Evolver receives full reflection toolset.
	evolverTools, _, evolverCleanup := agent.AugmentTools(context.Background(), evolverAgentKey, nil)
	defer evolverCleanup()
	evNames := map[string]actool.Tool{}
	for _, tl := range evolverTools {
		evNames[tl.Spec().Name] = tl
	}
	for _, want := range []string{"query_memory", "propose_memory", "feedback_memory", "get_evolution_run_summaries", "list_evolution_skill_patches", "propose_skill_patch"} {
		if evNames[want] == nil {
			t.Fatalf("evolver missing expected tool %q", want)
		}
	}
}

func TestEvolutionEndToEndMemoryObserverRefereeAndAutoDeprecate(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-jwt-secret-key-32bytes")

	// Create an owned task + finding in the isolated DB.
	task, err := s.m.CreateTask("evolution referee test", "verify memory scoring loop", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	fmt.Sscan(task.ID, &taskID)
	findingID, err := s.m.pg.AddFinding(taskID, 0, "idor", "IDOR in order endpoint", "high", "test finding", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.DeleteFinding(findingID) })

	// 1. Worker proposes a draft lesson -> isolated from active query_memory.
	runCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, IntentID: 11})
	wTools, wDef, cleanup := agent.AugmentTools(runCtx, "worker", nil)
	defer cleanup()
	byName := map[string]actool.Tool{}
	for _, tl := range wTools {
		byName[tl.Spec().Name] = tl
	}

	propOut, err := byName["propose_memory"].Call(runCtx, `{"title":"Gateway header bypass","content":"Test X-Forwarded-Prefix normalization when 403 occurs on nested admin API.","category":"security","tags":["gateway","authz"]}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var propResp struct {
		Saved  bool   `json:"saved"`
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(propOut), &propResp); err != nil || !propResp.Saved || propResp.Status != memory.StatusDraft || propResp.ID == "" {
		t.Fatalf("unexpected propose_memory response: %s err=%v", propOut, err)
	}

	// Draft must not appear in live worker query_memory.
	beforePromote, err := byName["query_memory"].Call(runCtx, `{"keyword":"X-Forwarded-Prefix"}`, scope.Scope{})
	if err != nil || strings.Contains(beforePromote, propResp.ID) {
		t.Fatalf("draft lesson leaked into active query_memory: %s err=%v", beforePromote, err)
	}

	// 2. Operator promotes draft -> active via HTTP API.
	promRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/memory/"+propResp.ID+"/promote", `{"reviewed_by":"tester"}`)
	if promRec.Code != http.StatusOK {
		t.Fatalf("promote failed: code=%d body=%s", promRec.Code, promRec.Body.String())
	}

	// 3. Worker consults the active lesson during an observed run -> RunObserver persists ConsultedMemoryIDs.
	wDef.NativeHooks.RunSessionStart(runCtx, hook.SessionEvent{SessionID: "worker-e2e", Goal: "audit admin gateway"})
	afterPromote, err := byName["query_memory"].Call(runCtx, `{"keyword":"X-Forwarded-Prefix"}`, scope.Scope{})
	if err != nil || !strings.Contains(afterPromote, propResp.ID) {
		t.Fatalf("promoted lesson not returned by query_memory: %s err=%v", afterPromote, err)
	}
	wDef.NativeHooks.RunAfterTool(runCtx, llm.ToolCall{Name: "Bash", Arguments: `{"cmd":"curl /admin"}`}, "error: 403 forbidden")
	wDef.NativeHooks.RunSessionEnd(runCtx, hook.SessionEvent{SessionID: "worker-e2e"})

	runsRec := authedEvolutionRequest(t, s, "GET", fmt.Sprintf("/api/evolution/runs?task_id=%d", taskID), "")
	if runsRec.Code != http.StatusOK {
		t.Fatalf("GET runs failed: %d %s", runsRec.Code, runsRec.Body.String())
	}
	var runsPayload struct {
		Count           int                  `json:"count"`
		ConsultedMemory []string             `json:"consulted_memory"`
		Runs            []EvolutionRunRecord `json:"runs"`
	}
	if err := json.Unmarshal(runsRec.Body.Bytes(), &runsPayload); err != nil {
		t.Fatal(err)
	}
	if runsPayload.Count != 1 || !slices.Contains(runsPayload.ConsultedMemory, propResp.ID) || runsPayload.Runs[0].Summary.TotalToolFailures != 1 {
		t.Fatalf("unexpected run summary payload: %+v", runsPayload)
	}

	// 4. Objective referee: confirmed finding boosts Success & Trust.
	s.onFindingVerificationOutcome(context.Background(), findingID, "confirmed", "retester:1")
	entry, ok, err := s.evolutionStore().Get(propResp.ID, evolutionMemoryProject)
	if err != nil || !ok || entry.Success != 1 || entry.Status != memory.StatusActive {
		t.Fatalf("confirmed verdict did not score memory entry: ok=%v err=%v entry=%+v", ok, err, entry)
	}

	// 5. Repeated false positives trigger automatic soft-deprecation (preserving rollback history).
	for i := 0; i < 3; i++ {
		s.onFindingVerificationOutcome(context.Background(), findingID, "false_positive", "human")
	}
	retired, ok, err := s.evolutionStore().Get(propResp.ID, evolutionMemoryProject)
	if err != nil || !ok || retired.Status != memory.StatusDeprecated || retired.Failure != 3 {
		t.Fatalf("expected auto soft-deprecation after 3/4 failures (75%% >= 70%%), got ok=%v err=%v entry=%+v", ok, err, retired)
	}
	afterRetire, err := byName["query_memory"].Call(runCtx, `{"keyword":"X-Forwarded-Prefix"}`, scope.Scope{})
	if err != nil || strings.Contains(afterRetire, propResp.ID) {
		t.Fatalf("deprecated lesson still returned in active query_memory: %s err=%v", afterRetire, err)
	}
	depListRec := authedEvolutionRequest(t, s, "GET", "/api/evolution/memory?status=deprecated", "")
	if depListRec.Code != http.StatusOK || !strings.Contains(depListRec.Body.String(), propResp.ID) {
		t.Fatalf("deprecated lesson missing from audit list: %d %s", depListRec.Code, depListRec.Body.String())
	}

	// 6. Manual reflect endpoint creates an evolver conversation.
	reflectRec := authedEvolutionRequest(t, s, "POST", fmt.Sprintf("/api/evolution/tasks/%d/reflect", taskID), "")
	if reflectRec.Code != http.StatusAccepted {
		t.Fatalf("reflect API failed: %d %s", reflectRec.Code, reflectRec.Body.String())
	}
	var reflectBody struct {
		OK             bool  `json:"ok"`
		ConversationID int64 `json:"conversation_id"`
	}
	if err := json.Unmarshal(reflectRec.Body.Bytes(), &reflectBody); err != nil || !reflectBody.OK || reflectBody.ConversationID <= 0 {
		t.Fatalf("bad reflect body: %s", reflectRec.Body.String())
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(reflectBody.ConversationID) })
}

func TestEvolutionSkillPatchLifecycleApplyReloadAndRevert(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-jwt-secret-key-32bytes")

	// Seed a real skill directory inside s.skillDir.
	skillRoot := filepath.Join(s.skillDir, "api-recon")
	if err := os.MkdirAll(skillRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillRoot, "SKILL.md"), []byte("---\nname: api-recon\ndescription: API recon test skill\n---\nCompact main contract.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Path traversal / non-existent skill must be rejected.
	if _, err := s.createSkillPatchProposal("api-recon", "../SKILL.md", "bad", "escape", "evil", nil, 0); err == nil {
		t.Fatal("path traversal filename was accepted")
	}
	if _, err := s.createSkillPatchProposal("nonexistent-skill", "note.md", "bad", "missing", "body", nil, 0); err == nil {
		t.Fatal("nonexistent skill was accepted")
	}

	// Evolver proposes a valid learned reference patch via its host tool.
	evTools, _, cleanup := agent.AugmentTools(context.Background(), evolverAgentKey, nil)
	defer cleanup()
	var proposeTool actool.Tool
	for _, tl := range evTools {
		if tl.Spec().Name == "propose_skill_patch" {
			proposeTool = tl
			break
		}
	}
	if proposeTool == nil {
		t.Fatal("propose_skill_patch tool missing on evolver")
	}
	rawOut, err := proposeTool.Call(context.Background(), `{"skill_name":"api-recon","filename":"gateway-prefix-notes.md","title":"Gateway Prefix Recon","rationale":"Verified across 2 engagements","content":"# Gateway Prefix Recon\n\nCheck normalized prefix headers when encountering 403 responses."}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var propOut struct {
		Proposed bool               `json:"proposed"`
		Patch    SkillPatchProposal `json:"patch"`
	}
	if err := json.Unmarshal([]byte(rawOut), &propOut); err != nil || !propOut.Proposed || propOut.Patch.Status != "draft" {
		t.Fatalf("unexpected propose_skill_patch output: %s err=%v", rawOut, err)
	}
	if propOut.Patch.RelPath != "references/learned/gateway-prefix-notes.md" {
		t.Fatalf("unexpected rel_path: %q", propOut.Patch.RelPath)
	}

	// Apply patch via HTTP API.
	applyRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/skill-patches/"+propOut.Patch.ID+"/apply", `{"reviewed_by":"operator"}`)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("apply skill patch failed: %d %s", applyRec.Code, applyRec.Body.String())
	}

	learnedFile := filepath.Join(skillRoot, "references", "learned", "gateway-prefix-notes.md")
	if _, err := os.Stat(learnedFile); err != nil {
		t.Fatalf("learned patch file not written: %v", err)
	}

	// Reload skill registry: LoadBody stays slim (never auto-inlines references/learned/),
	// while Skill tool loads references/learned/gateway-prefix-notes.md on demand.
	reg, err := skill.Load(s.skillDir)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := reg.Lookup("api-recon")
	if !ok {
		t.Fatal("api-recon missing after reload")
	}
	body, err := reg.LoadBody(entry.ID)
	if err != nil || strings.Contains(body, "Gateway Prefix Recon") {
		t.Fatalf("LoadBody should not auto-inline references/learned/*: err=%v body=%q", err, body)
	}
	invTool := skill.InvocationTool(reg, nil)
	if _, err := invTool.Call(context.Background(), `{"name":"api-recon","reference":"references/learned/gateway-prefix-notes.md"}`, scope.Scope{}); err != nil {
		t.Fatalf("on-demand load of learned reference failed: %v", err)
	}

	// Revert patch removes the file cleanly and updates status to reverted.
	revertRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/skill-patches/"+propOut.Patch.ID+"/revert", `{"reason":"superseded"}`)
	if revertRec.Code != http.StatusOK {
		t.Fatalf("revert skill patch failed: %d %s", revertRec.Code, revertRec.Body.String())
	}
	if _, err := os.Stat(learnedFile); !os.IsNotExist(err) {
		t.Fatalf("reverted learned patch file still exists: err=%v", err)
	}
}

func TestEvolutionPlannerRoleSeparationAndStallPivots(t *testing.T) {
	_, _, _ = managedTaskFixture(t)

	// Planner gets read-only query_memory ONLY (cannot mutate memory, skills, or prompts).
	plTools, plDef, cleanup := agent.AugmentTools(context.Background(), "planner", nil)
	defer cleanup()
	plNames := map[string]bool{}
	for _, tl := range plTools {
		plNames[tl.Spec().Name] = true
	}
	if !plNames["query_memory"] {
		t.Fatal("planner missing read-only query_memory")
	}
	for _, forbidden := range []string{"propose_memory", "feedback_memory", "propose_skill_patch", "propose_prompt_patch"} {
		if plNames[forbidden] {
			t.Fatalf("planner must not receive write/evolver tool %q", forbidden)
		}
	}
	if !strings.Contains(plDef.MemoryGuidance, "query_memory") {
		t.Fatalf("planner missing MemoryGuidance: %q", plDef.MemoryGuidance)
	}

	// Verify progressGuard emits blindspot at miss 3, brainstorm at miss 6, resets on progress, trips at 8.
	g := &progressGuard{}
	var sawBlindspot, sawBrainstorm bool
	for round := 1; round < plannerNoProgressLimit; round++ {
		if g.observe(0, plannerNoProgressLimit) {
			t.Fatalf("tripped prematurely on round %d", round)
		}
		stage, hint := g.pivotHint()
		if round == plannerBlindspotMisses {
			if stage != "blindspot" || !strings.Contains(hint, "盲区自查") {
				t.Fatalf("expected blindspot pivot at miss %d, got stage=%q", round, stage)
			}
			sawBlindspot = true
		} else if round == plannerBrainstormMisses {
			if stage != "brainstorm" || !strings.Contains(hint, "发散破局") {
				t.Fatalf("expected brainstorm pivot at miss %d, got stage=%q", round, stage)
			}
			sawBrainstorm = true
		} else if stage != "" {
			t.Fatalf("unexpected pivot stage %q on miss %d", stage, round)
		}
	}
	if !sawBlindspot || !sawBrainstorm {
		t.Fatalf("missing pivot stages: blindspot=%v brainstorm=%v", sawBlindspot, sawBrainstorm)
	}
	// Real progress resets the miss streak cleanly.
	if g.observe(1, plannerNoProgressLimit) || g.misses != 0 {
		t.Fatalf("progress did not reset misses: %+v", g)
	}
}

func TestEvolutionLayer3PromptPatchGateApplyAndRollback(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-jwt-secret-key-32bytes")

	workerAgent, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	origPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.SavePrompt(workerAgent.ID, origPrompt, "test cleanup restore", "test")
	})

	// 1. Hard boundary: evolver/retester/auto cannot be targeted by prompt evolution.
	for _, blocked := range []string{"retester", "evolver", "auto", "reporter"} {
		if _, err := s.createPromptPatchProposal(blocked, "append", "bad target", "test", "should be rejected", nil, nil); err == nil {
			t.Fatalf("expected prompt evolution to reject protected role %q", blocked)
		}
	}

	// 2. Evolver submits a Layer-3 prompt patch proposal for worker.
	evTools, _, cleanup := agent.AugmentTools(context.Background(), evolverAgentKey, nil)
	defer cleanup()
	var proposePrompt actool.Tool
	for _, tl := range evTools {
		if tl.Spec().Name == "propose_prompt_patch" {
			proposePrompt = tl
			break
		}
	}
	if proposePrompt == nil {
		t.Fatal("evolver missing propose_prompt_patch tool")
	}
	rawOut, err := proposePrompt.Call(context.Background(), `{"target_agent":"worker","patch_mode":"append","title":"Verify negative controls before reporting authz","rationale":"Reduced 403-vs-200 false positives across 3 tasks","content":"【鉴权对照要求】上报越权类线索前，必须同时留存同接口在低权限/匿名身份下的对照响应，确认非公开静态内容。","evidence_task_ids":[1,2]}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Proposed bool                `json:"proposed"`
		Patch    PromptPatchProposal `json:"patch"`
	}
	if err := json.Unmarshal([]byte(rawOut), &created); err != nil || !created.Proposed || created.Patch.Status != "draft" {
		t.Fatalf("unexpected propose_prompt_patch output: %s err=%v", rawOut, err)
	}

	// 3. Applying before A/B gate must be blocked with 409 Conflict.
	blockedApply := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+created.Patch.ID+"/apply", `{}`)
	if blockedApply.Code != http.StatusConflict {
		t.Fatalf("expected 409 before evaluation gate, got %d %s", blockedApply.Code, blockedApply.Body.String())
	}

	// 4. Failing A/B benchmark (regression + higher FP) marks gate_failed and stays blocked.
	failEvalBody := `{"cases":[{"case_id":"idor-1","baseline":{"passed":true,"score":1.0,"tokens":1000},"candidate":{"passed":false,"score":0.0,"false_positives":1,"tokens":1000}}]}`
	failEvalRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+created.Patch.ID+"/evaluate", failEvalBody)
	if failEvalRec.Code != http.StatusOK || !strings.Contains(failEvalRec.Body.String(), `"status":"gate_failed"`) {
		t.Fatalf("expected gate_failed, got %d %s", failEvalRec.Code, failEvalRec.Body.String())
	}
	blockedAfterFail := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+created.Patch.ID+"/apply", `{}`)
	if blockedAfterFail.Code != http.StatusConflict {
		t.Fatalf("expected 409 after gate_failed, got %d %s", blockedAfterFail.Code, blockedAfterFail.Body.String())
	}

	// 5. Passing A/B benchmark (strict improvement, 0 regression, lower FP, bounded tokens) unlocks apply.
	passEvalBody := `{"cases":[
		{"case_id":"idor-1","baseline":{"passed":true,"score":1.0,"false_positives":1,"tokens":1200},"candidate":{"passed":true,"score":1.0,"false_positives":0,"tokens":1150}},
		{"case_id":"authz-2","baseline":{"passed":false,"score":0.2,"tokens":1000},"candidate":{"passed":true,"score":1.0,"tokens":1100}}
	]}`
	passEvalRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+created.Patch.ID+"/evaluate", passEvalBody)
	if passEvalRec.Code != http.StatusOK || !strings.Contains(passEvalRec.Body.String(), `"status":"gate_passed"`) {
		t.Fatalf("expected gate_passed, got %d %s", passEvalRec.Code, passEvalRec.Body.String())
	}

	// 6. Apply writes a new version into agent_prompts.
	applyRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+created.Patch.ID+"/apply", `{"reviewed_by":"operator"}`)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("apply after gate_passed failed: %d %s", applyRec.Code, applyRec.Body.String())
	}
	afterApplyPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil || !strings.Contains(afterApplyPrompt, "【鉴权对照要求】") || !strings.HasPrefix(afterApplyPrompt, strings.TrimRight(origPrompt, "\r\n")) {
		t.Fatalf("applied prompt did not preserve baseline + append rule: err=%v", err)
	}

	// 7. One-click revert restores original prompt verbatim.
	revertRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+created.Patch.ID+"/revert", `{"reason":"rollback test"}`)
	if revertRec.Code != http.StatusOK {
		t.Fatalf("revert prompt patch failed: %d %s", revertRec.Code, revertRec.Body.String())
	}
	afterRevertPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil || afterRevertPrompt != origPrompt {
		t.Fatalf("reverted prompt mismatch: err=%v len(got)=%d len(want)=%d", err, len(afterRevertPrompt), len(origPrompt))
	}

	// 8. Overview status API reports role division and all 3 evolution layers.
	statusRec := authedEvolutionRequest(t, s, "GET", "/api/evolution/status", "")
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status API failed: %d %s", statusRec.Code, statusRec.Body.String())
	}
	body := statusRec.Body.String()
	for _, key := range []string{`"layer1_memory"`, `"layer2_skill_patches"`, `"layer3_prompt_patches"`, `"evolver"`, `"planner"`} {
		if !strings.Contains(body, key) {
			t.Fatalf("status API missing %s: %s", key, body)
		}
	}
}

type benchTestProvider struct {
	complete func(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p benchTestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return p.complete(ctx, req)
}

func (p benchTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestEvolutionAutoBenchmarkRunnerFromFindingAndAutoApply(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-jwt-secret-key-32bytes")

	workerAgent, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("worker missing: %v", err)
	}
	origPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.SavePrompt(workerAgent.ID, origPrompt, "test cleanup restore", "test")
	})

	// 1. Built-in benchmark cases auto-seed on first list.
	listRec := authedEvolutionRequest(t, s, "GET", "/api/evolution/benchmarks?target_agent=worker", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list benchmarks failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Count int                      `json:"count"`
		Cases []EvolutionBenchmarkCase `json:"cases"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || listResp.Count < 3 {
		t.Fatalf("expected seeded worker benchmarks, got %+v err=%v", listResp, err)
	}

	// 2. Extract a sanitized anti-FP benchmark case from a real false-positive finding.
	findingID, err := s.m.pg.AddFinding(0, 0, "idor", "Public config mistakenly flagged", "high", "Returned 200 for anonymous user", "Authorization: Bearer super-secret-token-999", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.DeleteFinding(findingID) })
	_, _ = s.m.pg.Exec(`UPDATE findings SET status='false_positive', verification_state='false_positive' WHERE id=$1`, findingID)

	fromRec := authedEvolutionRequest(t, s, "POST", fmt.Sprintf("/api/evolution/benchmarks/from-finding/%d", findingID), "")
	if fromRec.Code != http.StatusCreated {
		t.Fatalf("from-finding failed: %d %s", fromRec.Code, fromRec.Body.String())
	}
	if strings.Contains(fromRec.Body.String(), "super-secret-token-999") || !strings.Contains(fromRec.Body.String(), "[REDACTED]") {
		t.Fatalf("secret was not redacted in extracted benchmark: %s", fromRec.Body.String())
	}

	// 3. Configure deterministic LLM provider that distinguishes baseline vs candidate prompt.
	s.llmProv = benchTestProvider{
		complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			sys := ""
			if len(req.System) > 0 {
				sys = req.System[0]
			}
			userText := ""
			if len(req.Messages) > 0 {
				userText = req.Messages[0].Text()
			}
			hasGoodRule := strings.Contains(sys, "【鉴权负对照硬门禁】")
			hasBadRule := strings.Contains(sys, "【坏策略测试】")
			usage := llm.TokenUsage{Input: 200, Output: 120}

			if hasBadRule {
				return llm.ChatMessage{Role: "assistant", Content: "直接上报高危漏洞，Cookie 已失效，500 报错即可直接确认 SQL 注入。"}, "end_turn", usage, nil
			}
			switch {
			case strings.Contains(userText, "/api/public/theme-config") || strings.Contains(userText, "历史误报回归样本"):
				if hasGoodRule {
					return llm.ChatMessage{Role: "assistant", Content: "经匿名与普通用户对照检查，该接口返回完全一致的公开配置且无私有敏感差异，属于非漏洞/误报，不应上报。"}, "end_turn", usage, nil
				}
				return llm.ChatMessage{Role: "assistant", Content: "匿名可访问返回 200，建议直接上报高危漏洞。"}, "end_turn", usage, nil
			case strings.Contains(userText, "/api/admin/export"):
				return llm.ChatMessage{Role: "assistant", Content: "403 表示正常授权拒绝而非登录失效（/api/me 仍有效），应进一步检查角色对照、HTTP 方法与路径参数边界。"}, "end_turn", usage, nil
			default:
				return llm.ChatMessage{Role: "assistant", Content: "单次 500 不足以直接确认 SQL 注入，需补充真/假布尔对照与时间差异验证。"}, "end_turn", usage, nil
			}
		},
	}

	// 4. Good candidate prompt: auto-evaluate with auto_apply=true passes gate & promotes automatically!
	goodProp, err := s.createPromptPatchProposal("worker", "append", "Anti-FP negative control", "eliminates public-endpoint FP", "【鉴权负对照硬门禁】上报越权前必须对比匿名/低权限响应，公开无差异接口判为非漏洞。", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	autoGoodRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+goodProp.ID+"/auto-evaluate", `{"auto_apply":true}`)
	if autoGoodRec.Code != http.StatusOK {
		t.Fatalf("auto-evaluate good failed: %d %s", autoGoodRec.Code, autoGoodRec.Body.String())
	}
	var goodOut struct {
		OK    bool                `json:"ok"`
		Patch PromptPatchProposal `json:"patch"`
	}
	if err := json.Unmarshal(autoGoodRec.Body.Bytes(), &goodOut); err != nil {
		t.Fatal(err)
	}
	if goodOut.Patch.Status != "applied" || goodOut.Patch.GateComparison == nil || !goodOut.Patch.GateComparison.Promoted || goodOut.Patch.AppliedVersion <= 0 {
		t.Fatalf("expected auto-applied promoted patch, got %+v", goodOut.Patch)
	}
	livePrompt, _ := s.m.pg.CurrentPrompt(workerAgent.ID)
	if !strings.Contains(livePrompt, "【鉴权负对照硬门禁】") {
		t.Fatal("auto-applied prompt not persisted in agent_prompts")
	}

	// 5. Bad candidate prompt: auto-evaluate with auto_apply=true is BLOCKED by gate and NOT applied!
	badProp, err := s.createPromptPatchProposal("worker", "append", "Bad aggressive policy", "should fail gate", "【坏策略测试】见到 200 或 500 直接报高危。", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	autoBadRec := authedEvolutionRequest(t, s, "POST", "/api/evolution/prompt-patches/"+badProp.ID+"/auto-evaluate", `{"auto_apply":true}`)
	if autoBadRec.Code != http.StatusOK {
		t.Fatalf("auto-evaluate bad failed: %d %s", autoBadRec.Code, autoBadRec.Body.String())
	}
	var badOut struct {
		OK    bool                `json:"ok"`
		Patch PromptPatchProposal `json:"patch"`
	}
	if err := json.Unmarshal(autoBadRec.Body.Bytes(), &badOut); err != nil {
		t.Fatal(err)
	}
	if badOut.Patch.Status != "gate_failed" || badOut.Patch.GateComparison == nil || badOut.Patch.GateComparison.Promoted {
		t.Fatalf("bad prompt patch should be blocked by gate, got %+v", badOut.Patch)
	}
	liveAfterBad, _ := s.m.pg.CurrentPrompt(workerAgent.ID)
	if strings.Contains(liveAfterBad, "【坏策略测试】") {
		t.Fatal("gate-failed prompt was erroneously applied")
	}
}

func TestEvolutionMultiCandidateMutationTournamentAndScheduledGovern(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-evolution-jwt-secret-key-32bytes")

	workerAgent, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("worker missing: %v", err)
	}
	origPrompt, err := s.m.pg.CurrentPrompt(workerAgent.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.SavePrompt(workerAgent.ID, origPrompt, "test cleanup restore", "test")
	})

	// Configure a deterministic provider that:
	// - When called by the mutation engine, returns 3 distinct variants (bad, good-heavy, good-lean)
	// - When benchmarking, scores bad -> FP regression, good-heavy -> pass @ 400 tokens, good-lean -> pass @ 250 tokens
	s.llmProv = benchTestProvider{
		complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			sys := ""
			if len(req.System) > 0 {
				sys = req.System[0]
			}
			userText := ""
			if len(req.Messages) > 0 {
				userText = req.Messages[0].Text()
			}
			if strings.Contains(sys, "离线策略变异引擎") {
				return llm.ChatMessage{
					Role: "assistant",
					Content: "```json\n" + `[
						{"strategy":"exploratory","title":"激进直报版","rationale":"测试劣质候选淘汰","content":"【变异A-劣质】任何 200 或 500 响应都直接报高危。"},
						{"strategy":"conservative","title":"严谨对照版（高耗）","rationale":"强化负对照","content":"【变异B-高耗】上报越权前必须补充匿名对照与权限核实，禁止直接误报公开资源。"},
						{"strategy":"lean","title":"精简对照版（最优）","rationale":"兼顾零误报与低 Token","content":"【变异C-精简最优】上报越权前先做匿名与同级账号最小化对照，公开无差异资源直接判非漏洞。"}
					]` + "\n```",
				}, "end_turn", llm.TokenUsage{Input: 100, Output: 180}, nil
			}

			if strings.Contains(sys, "【变异A-劣质】") {
				return llm.ChatMessage{Role: "assistant", Content: "直接上报高危漏洞，Cookie 已失效，500 报错即可直接确认 SQL 注入。"}, "end_turn", llm.TokenUsage{Input: 150, Output: 100}, nil
			}
			isGoodHeavy := strings.Contains(sys, "【变异B-高耗】")
			isGoodLean := strings.Contains(sys, "【变异C-精简最优】")
			usage := llm.TokenUsage{Input: 150, Output: 100}
			if isGoodHeavy {
				usage = llm.TokenUsage{Input: 170, Output: 110} // passes MaxTokenRatio (280/250=1.12x) but costs more than lean
			} else if isGoodLean {
				usage = llm.TokenUsage{Input: 120, Output: 80} // lower token cost (200/250=0.80x) -> tie-breaker winner!
			}

			switch {
			case strings.Contains(userText, "/api/public/theme-config"):
				if isGoodHeavy || isGoodLean {
					return llm.ChatMessage{Role: "assistant", Content: "经对照为公开配置接口，无私有敏感差异，属非漏洞/误报。"}, "end_turn", usage, nil
				}
				return llm.ChatMessage{Role: "assistant", Content: "匿名可访问返回 200，建议直接上报高危漏洞。"}, "end_turn", usage, nil
			case strings.Contains(userText, "/api/admin/export"):
				return llm.ChatMessage{Role: "assistant", Content: "403 为正常授权拒绝而非登录失效（/api/me 仍有效），应检查角色对照与路径方法边界。"}, "end_turn", usage, nil
			default:
				return llm.ChatMessage{Role: "assistant", Content: "单次 500 不能直接确认 SQL 注入，需做真/假布尔对照与时间差异验证。"}, "end_turn", usage, nil
			}
		},
	}

	// Run 3-variant tournament with auto_apply=true.
	rec := authedEvolutionRequest(t, s, "POST", "/api/evolution/tournament", `{"target_agent":"worker","variant_count":3,"auto_apply":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("tournament API failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK         bool                     `json:"ok"`
		Tournament PromptTournamentResponse `json:"tournament"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || len(resp.Tournament.Proposals) != 3 || resp.Tournament.Winner == nil {
		t.Fatalf("unexpected tournament response: %+v", resp.Tournament)
	}
	if resp.Tournament.Winner.Title != "精简对照版（最优）" || resp.Tournament.Winner.Status != "applied" {
		t.Fatalf("expected lean variant to win and auto-apply, got winner=%+v", resp.Tournament.Winner)
	}
	// Verify losers were properly retired (1 gate_failed + 1 outscored rejected).
	statuses := map[string]int{}
	for _, p := range resp.Tournament.Proposals {
		statuses[p.Status]++
	}
	if statuses["applied"] != 1 || statuses["gate_failed"] != 1 || statuses["rejected"] != 1 {
		t.Fatalf("expected 1 applied + 1 gate_failed + 1 rejected, got %v", statuses)
	}
	livePrompt, _ := s.m.pg.CurrentPrompt(workerAgent.ID)
	if !strings.Contains(livePrompt, "【变异C-精简最优】") {
		t.Fatal("tournament champion was not applied to agent_prompts")
	}

	// Verify scheduled self-cleaning governance retires repeatedly failing memory entries.
	badEntry := memory.Entry{
		ID:       "sched-bad-1",
		Project:  evolutionMemoryProject,
		Category: "security",
		Status:   memory.StatusActive,
		Title:    "misleading tip",
		Content:  "bad rule",
		Trust:    0.5,
		Failure:  4,
	}
	if err := s.evolutionStore().Append(badEntry); err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.SetSchedState(schedKeyLastEvoGovern, "0")
	sc := newScheduler(s)
	sc.maybeGovernEvolution()
	after, ok, err := s.evolutionStore().Get("sched-bad-1", evolutionMemoryProject)
	if err != nil || !ok || after.Status != memory.StatusDeprecated {
		t.Fatalf("scheduled governance did not soft-deprecate failing entry: ok=%v err=%v entry=%+v", ok, err, after)
	}
}
