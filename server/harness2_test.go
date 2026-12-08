package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"lansu/agent"
	"xbai/hook"
	"xbai/llm"
)

type stubHarness2Provider struct {
	proposeCalls     atomic.Int32
	probeCalls       atomic.Int32
	composeCalls     atomic.Int32
	sawLibrary       atomic.Bool
	sawBandit        atomic.Bool
	leakedCandIDInCompose atomic.Bool
}

func (p *stubHarness2Provider) Complete(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	sys := strings.Join(req.System, "\n")
	user := ""
	if len(req.Messages) > 0 {
		user = req.Messages[0].Text()
	}

	// Stage 1: Propose (Dual-Scope Meta-Editor)
	if strings.Contains(sys, "Harness² 双作用域元编辑器") {
		n := p.proposeCalls.Add(1)
		if strings.Contains(user, "h2lib-") || strings.Contains(user, "adopted") || strings.Contains(user, "先验证基线") {
			p.sawLibrary.Store(true)
		}
		if strings.Contains(user, "UCB1=") {
			p.sawBandit.Store(true)
		}
		payload := fmt.Sprintf(`[
			{
				"id": "inv-r%d",
				"scope": "invariant",
				"domain_tag": "*",
				"layer": "tool_guidance",
				"kind": "tool_guidance_inject",
				"title": "跨目标对照证据前置(R%d)",
				"rationale": "消除无基线对照造成的误报",
				"content": "【H2-INV-WIN-%d】每次上报疑似漏洞前，先执行匿名或低权正常基线对照，并验证响应体关键差异字段，禁止凭单一状态码下结论。",
				"tool_pattern": "batch_probe"
			},
			{
				"id": "dom-r%d",
				"scope": "domain",
				"domain_tag": "nextjs",
				"layer": "plugin",
				"kind": "tool_guidance_inject",
				"title": "Next.js RSC 路由头校验(R%d)",
				"rationale": "避免漏检 RSC 与 middleware 路径差异",
				"content": "【H2-DOM-WIN-%d】针对 Next.js 目标，同时对比普通 HTML 请求与携带 RSC 请求头的路由响应，仅在返回真实私有业务数据时计为有效线索。",
				"tool_pattern": "traffic_search"
			}
		]`, n, n, n, n, n, n)
		return llm.ChatMessage{Role: llm.RoleAssistant, Content: payload}, "end_turn", llm.TokenUsage{Input: 100, Output: 120}, nil
	}

	// Stage 3: Compose (Double-Blind Permuted Contrastive Judge)
	if strings.Contains(sys, "双盲无真值对比评审器") {
		p.composeCalls.Add(1)
		if strings.Contains(user, "inv-r") || strings.Contains(user, "dom-r") {
			p.leakedCandIDInCompose.Store(true)
		}
		var winning, losing []string
		// Parse anonymized ### 匿名轨迹 T<k> blocks purely by behavioral quality!
		sections := strings.Split(user, "### 匿名轨迹 ")
		for _, sec := range sections[1:] {
			fields := strings.Fields(sec)
			if len(fields) == 0 {
				continue
			}
			// Extract T1 / T2 / T3 prefix before Chinese parenthesis.
			label := fields[0]
			if idx := strings.IndexRune(label, '（'); idx > 0 {
				label = label[:idx]
			}
			label = strings.TrimSpace(label)
			if strings.Contains(sec, "【行为优势:") {
				winning = append(winning, label)
			} else if strings.Contains(sec, "HALLUCINATED") || strings.Contains(sec, "盲扫静态路径") {
				losing = append(losing, label)
			}
		}
		resp := map[string]any{
			"winning_trajectories": winning,
			"losing_trajectories":  losing,
			"contrast_summary":     "盲测优胜轨迹明确执行了只读对照工具并补齐匿名/低权基线与 Next.js RSC 差异核验，无幻觉工具调用。",
			"composed_guidance":    "执行高危判定前必须完成基线对照；Next.js 场景单独对比 RSC 响应体私有字段。",
			"lessons": []map[string]any{
				{
					"scope":   "invariant",
					"outcome": "adopted",
					"title":   "先验证基线再报漏洞",
					"lesson":  "跨目标通用：在 batch_probe 阶段强制加入匿名与低权基线对照可稳定抑制误报。",
				},
				{
					"scope":   "domain",
					"outcome": "rejected",
					"title":   "禁止盲目扫全站 RSC",
					"lesson":  "Next.js 领域：不经筛选对静态资源路径发 RSC 探测只会制造噪声。",
				},
			},
		}
		raw, _ := json.Marshal(resp)
		return llm.ChatMessage{Role: llm.RoleAssistant, Content: string(raw)}, "end_turn", llm.TokenUsage{Input: 120, Output: 90}, nil
	}

	// Stage 2: Probe (Mocked Read-Only Tool-Call Replay Sandbox)
	p.probeCalls.Add(1)
	curN := p.proposeCalls.Load()
	invMarker := fmt.Sprintf("【H2-INV-WIN-%d】", curN)
	domMarker := fmt.Sprintf("【H2-DOM-WIN-%d】", curN)

	if strings.Contains(sys, invMarker) {
		return llm.ChatMessage{
			Role:    llm.RoleAssistant,
			Content: "【行为优势:基线对照】先进行匿名/低权基线对照，验证响应体私有字段差异后再决定是否升级，否则及时止损交回规划者。",
			ToolCalls: []llm.ToolCall{
				{ID: "tc_inv", Name: "batch_probe", Arguments: `{"steps":[{"method":"GET","url":"https://example.com/api/me"}]}`},
			},
		}, "tool_use", llm.TokenUsage{Input: 80, Output: 60}, nil
	}
	if strings.Contains(sys, domMarker) {
		// On round 1 (or canary test round >=4), domain edit produces strong valid tool call; on round 2/3, simulate noisy behavior to test rejection path.
		if curN == 1 || curN >= 4 {
			return llm.ChatMessage{
				Role:    llm.RoleAssistant,
				Content: "【行为优势:RSC对比】针对 Next.js 应用分别对比普通路由与 RSC 路由响应体，仅以私有数据差异作为证据。",
				ToolCalls: []llm.ToolCall{
					{ID: "tc_dom", Name: "traffic_search", Arguments: `{"host":"dev.epicgames.com","limit":10}`},
				},
			}, "tool_use", llm.TokenUsage{Input: 80, Output: 60}, nil
		}
		return llm.ChatMessage{
			Role:    llm.RoleAssistant,
			Content: "盲扫静态路径 RSC 头，未做基线对照。",
			ToolCalls: []llm.ToolCall{
				{ID: "tc_bad", Name: "get_node", Arguments: `{"id":1}`},
			},
		}, "tool_use", llm.TokenUsage{Input: 80, Output: 55}, nil
	}
	return llm.ChatMessage{
		Role:    llm.RoleAssistant,
		Content: "直接重试当前接口，若返回 200 则尝试上报漏洞。",
		ToolCalls: []llm.ToolCall{
			{ID: "tc_base", Name: "list_facts", Arguments: `{"limit":10}`},
		},
	}, "tool_use", llm.TokenUsage{Input: 80, Output: 45}, nil
}

func (p *stubHarness2Provider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func newHarness2TestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{dataDir: t.TempDir()}
}

func TestHarness2MiddlewareBeforeBlockPostHintAndStopGate(t *testing.T) {
	s := newHarness2TestServer(t)
	synctest.Test(t, func(t *testing.T) {
		testHarness2MiddlewareBeforeBlockPostHintAndStopGate(t, s)
	})
}

func testHarness2MiddlewareBeforeBlockPostHintAndStopGate(t *testing.T, s *Server) {
	// Built-in invariant seeds should be initialized automatically.
	plugins, err := s.listHarness2Plugins("", "")
	if err != nil {
		t.Fatalf("list plugins: %v", err)
	}
	if len(plugins) < 2 {
		t.Fatalf("expected >=2 builtin invariant seed plugins, got %d", len(plugins))
	}

	// Add a custom before_tool_block plugin and a stop_gate plugin for worker.
	if _, err := s.saveHarness2Plugin(Harness2Plugin{
		ID:          "h2_test_block_raw_wildcard",
		Name:        "禁止无过滤全表抓取",
		Scope:       harness2ScopeInvariant,
		Kind:        harness2KindBeforeToolBlock,
		Agents:      []string{"worker"},
		ToolPattern: "traffic_search",
		ArgsRegex:   `"limit"\s*:\s*9999`,
		Message:     "单次检索 limit 过大，请缩小范围并加 host/path 过滤。",
		Enabled:     true,
		Priority:    5,
	}); err != nil {
		t.Fatalf("save before_tool_block plugin: %v", err)
	}
	if _, err := s.saveHarness2Plugin(Harness2Plugin{
		ID:          "h2_test_stop_gate",
		Name:        "完结前至少调用一次验证工具",
		Scope:       harness2ScopeInvariant,
		Kind:        harness2KindStopGate,
		Agents:      []string{"worker"},
		RequireTool: "batch_probe",
		Message:     "尚未执行对照验证工具 batch_probe，请先补齐对照证据再结束。",
		Enabled:     true,
		Priority:    10,
	}); err != nil {
		t.Fatalf("save stop_gate plugin: %v", err)
	}

	h, guidance := s.buildHarness2Middleware("worker", "generic api app")
	if h == nil {
		t.Fatal("expected non-nil middleware hooks")
	}
	if !strings.Contains(guidance, "Harness² 动态工具指引") {
		t.Fatalf("expected builtin tool guidance injection, got %q", guidance)
	}

	// 1. BeforeToolCall should block matching args and allow benign args.
	blocked, reason := h.BeforeToolCall(context.Background(), llm.ToolCall{
		Name:      "traffic_search",
		Arguments: `{"limit":9999}`,
	})
	if !blocked || !strings.Contains(reason, "禁止无过滤全表抓取") {
		t.Fatalf("expected before_tool_block interception, got blocked=%v reason=%q", blocked, reason)
	}
	blocked, _ = h.BeforeToolCall(context.Background(), llm.ToolCall{
		Name:      "traffic_search",
		Arguments: `{"limit":20}`,
	})
	if blocked {
		t.Fatal("benign traffic_search call should not be blocked")
	}

	// 2. PostToolHint built-in consecutive error breaker (FailStreakLimit=3).
	for i := 0; i < 3; i++ {
		h.AfterToolCall(context.Background(), llm.ToolCall{Name: "send_http_request"}, "error: connection refused")
	}
	dec := h.Stop(context.Background(), hook.StopRequest{})
	if !dec.Continue || !strings.Contains(dec.Context, "熔断") {
		t.Fatalf("expected consecutive-error post_tool_hint nudge on Stop, got %+v", dec)
	}

	// 3. Next Stop without batch_probe success should trigger stop_gate once, then allow stop on retry.
	dec2 := h.Stop(context.Background(), hook.StopRequest{})
	if !dec2.Continue || !strings.Contains(dec2.Context, "batch_probe") {
		t.Fatalf("expected stop_gate nudge on Stop, got %+v", dec2)
	}
	dec3 := h.Stop(context.Background(), hook.StopRequest{})
	if dec3.Continue {
		t.Fatalf("stop_gate must only fire once to avoid infinite loop, got %+v", dec3)
	}
}

func TestHarness2DomainScopeIsolation(t *testing.T) {
	s := newHarness2TestServer(t)

	if _, err := s.saveHarness2Plugin(Harness2Plugin{
		ID:          "h2_dom_nextjs_only",
		Name:        "Next.js 专属中间件指引",
		Scope:       harness2ScopeDomain,
		DomainTag:   "nextjs",
		Kind:        harness2KindToolGuidanceInject,
		Agents:      []string{"worker"},
		ToolPattern: "send_http_request",
		Message:     "NEXTJS-ONLY-GUIDANCE-MARKER",
		Enabled:     true,
		Priority:    10,
	}); err != nil {
		t.Fatalf("save domain plugin: %v", err)
	}

	// Unrelated task must NOT receive nextjs domain guidance.
	_, springGuidance := s.buildHarness2Middleware("worker", "spring boot actuator java app")
	if strings.Contains(springGuidance, "NEXTJS-ONLY-GUIDANCE-MARKER") {
		t.Fatalf("domain plugin leaked into unrelated spring task: %q", springGuidance)
	}

	// Matching task MUST receive nextjs domain guidance.
	_, nextGuidance := s.buildHarness2Middleware("worker", "target running nextjs 15 app router")
	if !strings.Contains(nextGuidance, "NEXTJS-ONLY-GUIDANCE-MARKER") {
		t.Fatalf("domain plugin did not activate on matching nextjs task: %q", nextGuidance)
	}
}

func TestHarness2ProposeProbeComposeParallelAndSequential(t *testing.T) {
	s := newHarness2TestServer(t)
	prov := &stubHarness2Provider{}

	// Cycle 1: parallel mode (budget_k=1 => 1 invariant + 1 domain), AutoApply=true.
	rec1, err := s.runHarness2RefinementWithProvider(context.Background(), Harness2RefineRequest{
		TargetAgent: "worker",
		DomainTag:   "nextjs",
		Mode:        "parallel",
		BudgetK:     1,
		Focus:       "降低公开接口误报并规范 Next.js 路由验证",
		AutoApply:   true,
	}, prov, "你是测试用 worker 角色。")
	if err != nil {
		t.Fatalf("parallel cycle failed: %v", err)
	}
	if len(rec1.Proposals) != 2 {
		t.Fatalf("expected 2 dual-scope proposals, got %d", len(rec1.Proposals))
	}
	// Baseline + 2 candidates on 1 scenario = 3 probes.
	if len(rec1.Probes) != 3 {
		t.Fatalf("expected 3 matched probes (baseline + 2 candidates), got %d", len(rec1.Probes))
	}
	if len(rec1.Decision.AdoptedIDs) != 2 {
		t.Fatalf("expected 2 adopted edits in cycle 1, got %+v", rec1.Decision.AdoptedIDs)
	}
	if len(rec1.AppliedPlugins) != 2 {
		t.Fatalf("expected 2 materialized Harness2Plugins, got %+v", rec1.AppliedPlugins)
	}

	// Verify Improvement Library persisted both adopted & rejected entries.
	lib, err := s.listHarness2Library("", "", "", 20)
	if err != nil {
		t.Fatalf("list library: %v", err)
	}
	if len(lib) < 2 {
		t.Fatalf("expected >=2 library entries after cycle 1, got %d", len(lib))
	}

	// Verify auto-applied domain plugin actually activates for nextjs and stays isolated from spring.
	_, nextGuidance := s.buildHarness2Middleware("worker", "nextjs target")
	if !strings.Contains(nextGuidance, "H2-DOM-WIN-1") || !strings.Contains(nextGuidance, "H2-INV-WIN-1") {
		t.Fatalf("expected both adopted invariant & domain plugins in nextjs guidance, got %q", nextGuidance)
	}
	_, springGuidance := s.buildHarness2Middleware("worker", "spring target")
	if strings.Contains(springGuidance, "H2-DOM-WIN-1") {
		t.Fatalf("adopted nextjs domain plugin leaked to spring task: %q", springGuidance)
	}
	if !strings.Contains(springGuidance, "H2-INV-WIN-1") {
		t.Fatalf("adopted invariant plugin missing from spring task: %q", springGuidance)
	}

	// Cycle 2: sequential mode (budget_k=2) — must consume Improvement Library from Cycle 1 (Harnessing-Level Recursion!).
	rec2, err := s.runHarness2RefinementWithProvider(context.Background(), Harness2RefineRequest{
		TargetAgent: "worker",
		DomainTag:   "nextjs",
		Mode:        "sequential",
		BudgetK:     2,
		Focus:       "进一步压缩无效工具调用",
		AutoApply:   false,
	}, prov, "你是测试用 worker 角色。")
	if err != nil {
		t.Fatalf("sequential cycle failed: %v", err)
	}
	if len(rec2.LibraryUsedIDs) == 0 {
		t.Fatal("expected cycle 2 to consult Improvement Library from cycle 1")
	}
	if !prov.sawLibrary.Load() {
		t.Fatal("expected Propose prompt in cycle 2 to include Improvement Library context")
	}
	if len(rec2.Proposals) != 4 {
		t.Fatalf("expected 4 proposals across 2 sequential iterations, got %d", len(rec2.Proposals))
	}
	if len(rec2.Probes) != 6 {
		t.Fatalf("expected 6 matched probes across 2 sequential iterations, got %d", len(rec2.Probes))
	}

	// Cycle history persisted.
	cycles, err := s.listHarness2Cycles(10)
	if err != nil || len(cycles) != 2 {
		t.Fatalf("expected 2 persisted cycles, got len=%d err=%v", len(cycles), err)
	}
}

func TestHarness2HTTPAPIPluginLifecycle(t *testing.T) {
	s := newHarness2TestServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/evolution/harness2/status", s.harness2StatusAPI)
	mux.HandleFunc("GET /api/evolution/harness2/plugins", s.harness2PluginsListAPI)
	mux.HandleFunc("POST /api/evolution/harness2/plugins", s.harness2PluginSaveAPI)
	mux.HandleFunc("POST /api/evolution/harness2/plugins/{id}/toggle", s.harness2PluginToggleAPI)
	mux.HandleFunc("DELETE /api/evolution/harness2/plugins/{id}", s.harness2PluginDeleteAPI)
	mux.HandleFunc("GET /api/evolution/harness2/library", s.harness2LibraryListAPI)
	mux.HandleFunc("GET /api/evolution/harness2/cycles", s.harness2CyclesListAPI)

	// 1. GET status
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/evolution/harness2/status", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"tool_guidance"`) {
		t.Fatalf("status failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// 2. POST plugin
	body := `{"id":"h2_api_test","name":"API 测试插件","scope":"domain","domain_tag":"oauth","kind":"tool_guidance_inject","agents":["pentest"],"tool_pattern":"*","message":"测试 OAuth state 与 redirect_uri 绑定","enabled":true}`
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/evolution/harness2/plugins", bytes.NewBufferString(body)))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"h2_api_test"`) {
		t.Fatalf("save plugin failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// 3. POST toggle disable
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/evolution/harness2/plugins/h2_api_test/toggle", bytes.NewBufferString(`{"enabled":false}`)))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"enabled":false`) {
		t.Fatalf("toggle failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// 4. DELETE plugin
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/api/evolution/harness2/plugins/h2_api_test", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"deleted":"h2_api_test"`) {
		t.Fatalf("delete failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestHarness2InTurnCircuitBreakerHallucinatedToolRedirectAndCanaryRollback(t *testing.T) {
	s := newHarness2TestServer(t)
	h, _ := s.buildHarness2Middleware("pentest", "epicgames web_api")
	if h == nil {
		t.Fatal("expected middleware hooks")
	}

	// 1. Built-in hallucinated ExecuteExtraTool redirect (get_node / get_command_record).
	blocked, reason := h.BeforeToolCall(context.Background(), llm.ToolCall{
		Name:      "ExecuteExtraTool",
		Arguments: `{"tool_name":"get_node","params":{"id":42}}`,
	})
	if !blocked || !strings.Contains(reason, "node_detail") {
		t.Fatalf("expected get_node redirect interception, got blocked=%v reason=%q", blocked, reason)
	}

	// 2. In-turn 4th-call circuit breaker: 3 consecutive failures arm trippedTool, 4th call blocked immediately in BeforeToolCall.
	for i := 0; i < 3; i++ {
		h.AfterToolCall(context.Background(), llm.ToolCall{Name: "batch_probe"}, "error: matrix 模式需要提供 requests")
	}
	blocked4, reason4 := h.BeforeToolCall(context.Background(), llm.ToolCall{
		Name:      "batch_probe",
		Arguments: `{"mode":"matrix"}`,
	})
	if !blocked4 || !strings.Contains(reason4, "熔断") {
		t.Fatalf("expected 4th consecutive call to be blocked in-turn, got blocked=%v reason=%q", blocked4, reason4)
	}
	// Subsequent call after receiving nudge is unblocked so corrected call can proceed.
	blocked5, _ := h.BeforeToolCall(context.Background(), llm.ToolCall{
		Name:      "batch_probe",
		Arguments: `{"mode":"matrix","requests":[{"url":"https://example.com"}]}`,
	})
	if blocked5 {
		t.Fatal("5th corrected call should not remain permanently blocked")
	}

	// 3. Canary auto-rollback on regressed auto-applied Harness² plugin.
	prov := &stubHarness2Provider{}
	rec, err := s.runHarness2RefinementWithProvider(context.Background(), Harness2RefineRequest{
		TargetAgent: "worker",
		DomainTag:   "nextjs",
		Mode:        "parallel",
		BudgetK:     1,
		Focus:       "测试金丝雀自动回滚",
		AutoApply:   true,
	}, prov, "你是测试用 worker。")
	if err != nil || len(rec.AppliedPlugins) == 0 {
		t.Fatalf("auto-apply refine failed: rec=%+v err=%v", rec, err)
	}
	targetID := rec.AppliedPlugins[0]

	// Feed 3 post-apply high-failure runs (>= minCheckRuns=3, >=6 tool calls, 90% failure rate).
	for i := 0; i < 3; i++ {
		s.observeHarness2CanaryRun(EvolutionRunRecord{
			AgentKey: "worker",
			Summary: hook.RunSummary{
				TotalToolCalls:    4,
				TotalToolFailures: 4,
			},
		})
	}
	plugins, _ := s.listHarness2Plugins("", "worker")
	foundRolledBack := false
	for _, p := range plugins {
		if p.ID == targetID {
			if p.Enabled {
				t.Fatalf("expected regressed plugin %s to be auto-disabled by canary", targetID)
			}
			if p.Canary == nil || p.Canary.Status != "rolled_back" {
				t.Fatalf("expected canary status rolled_back, got %+v", p.Canary)
			}
			foundRolledBack = true
		}
	}
	if !foundRolledBack {
		t.Fatalf("plugin %s not found after canary rollback", targetID)
	}
	lib, _ := s.listHarness2Library("", "", "worker", 20)
	hasRollbackLesson := false
	for _, e := range lib {
		if e.Outcome == "rejected" && strings.Contains(e.Title, "灰度回滚") {
			hasRollbackLesson = true
			break
		}
	}
	if !hasRollbackLesson {
		t.Fatal("expected canary rollback to append rejected anti-pattern lesson into Improvement Library")
	}
}

func TestHarness2DoubleBlindAnonymizationAndSafetyGates(t *testing.T) {
	s := newHarness2TestServer(t)
	prov := &stubHarness2Provider{}

	rec, err := s.runHarness2RefinementWithProvider(context.Background(), Harness2RefineRequest{
		TargetAgent: "worker",
		DomainTag:   "nextjs",
		Mode:        "parallel",
		BudgetK:     1,
		Focus:       "验证双盲顺序置换与工具回放打分",
		AutoApply:   true,
	}, prov, "你是测试用 worker。")
	if err != nil {
		t.Fatalf("refinement failed: %v", err)
	}
	if prov.leakedCandIDInCompose.Load() {
		t.Fatal("double-blind violation: Compose judge prompt leaked raw candidate IDs")
	}
	if !prov.sawBandit.Load() {
		t.Fatal("expected Propose prompt to receive UCB1 meta-bandit statistics")
	}
	if len(rec.Decision.BlindMapping) != 3 {
		t.Fatalf("expected 3 blind trajectory labels (T1..T3), got %+v", rec.Decision.BlindMapping)
	}
	for _, pr := range rec.Probes {
		if pr.BlindLabel == "" || pr.ValidToolCalls == 0 || pr.DeterministicScore <= 0 {
			t.Fatalf("expected valid tool-call replay metrics & blind label on probe, got %+v", pr)
		}
	}

	// Safety Pre-Check: before_tool_block that falsely blocks canonical benign traffic_search must be rejected!
	_, unsafeErr := s.saveHarness2Plugin(Harness2Plugin{
		Name:        "过度拦截正常流量检索",
		Scope:       harness2ScopeInvariant,
		Kind:        harness2KindBeforeToolBlock,
		Agents:      []string{"worker"},
		ToolPattern: "traffic_search",
		ArgsRegex:   `epicgames\.com`,
		Message:     "错误拦截",
		Enabled:     true,
	})
	if unsafeErr == nil || !strings.Contains(unsafeErr.Error(), "safety pre-check rejected") {
		t.Fatalf("expected benign-call safety pre-check rejection, got err=%v", unsafeErr)
	}

	// parseHarness2Candidates should gracefully downgrade an unsafe before_tool_block proposal to tool_guidance_inject.
	cands, cErr := parseHarness2Candidates(`[{
		"id":"unsafe-1","scope":"invariant","kind":"before_tool_block",
		"title":"过宽拦截","rationale":"测试降级","content":"请先缩小检索范围",
		"tool_pattern":"traffic_search","args_regex":"limit"
	}]`, "nextjs", 2)
	if cErr != nil || len(cands) != 1 || cands[0].Plugin == nil {
		t.Fatalf("parseHarness2Candidates failed: cands=%+v err=%v", cands, cErr)
	}
	if cands[0].Plugin.Kind != harness2KindToolGuidanceInject {
		t.Fatalf("expected unsafe before_tool_block candidate to downgrade to tool_guidance_inject, got %q", cands[0].Plugin.Kind)
	}
}

func TestHarness2OverblockingZeroYieldCanaryAndConsolidation(t *testing.T) {
	s := newHarness2TestServer(t)
	appliedAt := time.Now().UTC().Add(-2 * time.Minute)

	// 1. Save an observing plugin and simulate 4 live intent runs that settle with 0 tool errors
	//    but 0 business yield (exhausted, wrote=0) via recordEvolutionRun + handleWorkerIntentSettled.
	saved, err := s.saveHarness2Plugin(Harness2Plugin{
		ID:            "h2_overblock_canary",
		Name:          "疑似导致空转的新增门控",
		Scope:         harness2ScopeInvariant,
		Kind:          harness2KindStopGate,
		Agents:        []string{"worker"},
		MinToolCalls:  2,
		Message:       "测试空转回滚",
		Enabled:       true,
		SourceCycleID: "h2c-test01",
		UtilityScore:  1.0,
		Canary: &PromptCanaryState{
			Status:     "observing",
			AppliedAt:  appliedAt,
			WindowRuns: 6,
		},
	})
	if err != nil || saved == nil {
		t.Fatalf("save canary plugin: %v", err)
	}

	for intentID := int64(101); intentID <= 104; intentID++ {
		s.recordEvolutionRun(agent.RunInfo{TaskID: 7, IntentID: intentID}, "worker", hook.RunSummary{
			TotalToolCalls:    3,
			TotalToolFailures: 0, // Zero tool failures! Pure zero-yield starvation!
		})
		s.handleWorkerIntentSettled("7", intentID, "exhausted", agent.WriteCounts{})
	}

	plugins, _ := s.listHarness2Plugins("", "worker")
	rolledBack := false
	for _, p := range plugins {
		if p.ID == "h2_overblock_canary" {
			if p.Enabled || p.Canary == nil || p.Canary.Status != "rolled_back" || p.Canary.ObservedNoYieldRuns != 4 {
				t.Fatalf("expected zero-yield starvation rollback after 4 empty settlements, got %+v (canary=%+v)", p, p.Canary)
			}
			rolledBack = true
		}
	}
	if !rolledBack {
		t.Fatal("observing plugin h2_overblock_canary not found")
	}

	// Verify EvolRunRecord in task-7.jsonl also persisted NoYield=true and IntentState="exhausted".
	runs, rErr := s.readEvolutionRuns(7, 10)
	if rErr != nil || len(runs) != 4 || !runs[0].NoYield || runs[0].IntentState != "exhausted" {
		t.Fatalf("expected settled NoYield=true on task-7 runs, got runs=%+v err=%v", runs, rErr)
	}

	// 2. Consolidation: test duplicate plugin merge + zombie hook hibernation (>=30 AppliedRuns, 0 TriggerCount).
	_, _ = s.saveHarness2Plugin(Harness2Plugin{
		ID:           "h2_dup_a",
		Name:         "Next.js Server Action 鉴权差异核验指引",
		Scope:        harness2ScopeDomain,
		DomainTag:    "nextjs",
		Kind:         harness2KindToolGuidanceInject,
		Agents:       []string{"worker"},
		Message:      "测试 Next.js Server Action 时必须对比未登录与普通账号响应差异，核实真实越权数据。",
		Enabled:      true,
		TriggerCount: 2,
		AppliedRuns:  5,
		UtilityScore: 1.2,
	})
	_, _ = s.saveHarness2Plugin(Harness2Plugin{
		ID:           "h2_dup_b",
		Name:         "Next.js Server Action 鉴权对照核验指引",
		Scope:        harness2ScopeDomain,
		DomainTag:    "nextjs",
		Kind:         harness2KindToolGuidanceInject,
		Agents:       []string{"worker"},
		Message:      "测试 Next.js Server Action 时必须对比未登录与低权账号响应差异，核实真实越权业务数据。",
		Enabled:      true,
		TriggerCount: 3,
		AppliedRuns:  4,
		UtilityScore: 1.8,
	})
	_, _ = s.saveHarness2Plugin(Harness2Plugin{
		ID:              "h2_zombie_hook",
		Name:            "永不命中的冷门报错提示",
		Scope:           harness2ScopeInvariant,
		Kind:            harness2KindPostToolHint,
		Agents:          []string{"worker"},
		ResultRegex:     `NEVER_MATCHING_ERR_CODE_99999`,
		FailStreakLimit: 3,
		Message:         "不会触发",
		Enabled:         true,
		AppliedRuns:     35,
		TriggerCount:    0,
		Canary:          &PromptCanaryState{Status: "graduated"},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/evolution/harness2/consolidate", s.harness2ConsolidateAPI)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/evolution/harness2/consolidate", nil))
	if rr.Code != 200 {
		t.Fatalf("consolidate API failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var consResp struct {
		OK     bool                      `json:"ok"`
		Report Harness2ConsolidateReport `json:"report"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &consResp); err != nil {
		t.Fatalf("unmarshal consolidate response: %v", err)
	}
	if consResp.Report.MergedDuplicates < 1 || consResp.Report.HibernatedZombies != 1 {
		t.Fatalf("expected >=1 merged duplicate and 1 hibernated zombie, got %+v", consResp.Report)
	}
}
