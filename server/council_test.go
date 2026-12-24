package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"xbai/llm"
)

type stubCouncilProvider struct {
	mu      sync.Mutex
	calls   []llm.CompletionRequest
	reply   string
	err     error
}

func (p *stubCouncilProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	p.mu.Lock()
	p.calls = append(p.calls, req)
	p.mu.Unlock()
	if p.err != nil {
		return llm.ChatMessage{}, "", llm.TokenUsage{}, p.err
	}
	return llm.ChatMessage{
		Role:    llm.RoleAssistant,
		Content: p.reply,
	}, "end_turn", llm.TokenUsage{Input: 100, Output: 80}, nil
}

func (p *stubCouncilProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestNormalizeCouncilConfig(t *testing.T) {
	got := normalizeCouncilConfig(CouncilConfig{
		AutoCouncilEnabled:      true,
		CouncilProfileIDs:       []int64{3, 0, -1, 3, 5, 7, 9, 11},
		ChairProfileID:          -2,
		ExpertEscalationEnabled: true,
		ExpertProfileID:         -5,
		CooldownMinutes:         0,
	})
	if got.CooldownMinutes != 15 {
		t.Fatalf("expected default cooldown 15, got %d", got.CooldownMinutes)
	}
	if len(got.CouncilProfileIDs) != maxCouncilParticipants {
		t.Fatalf("expected capped %d profiles, got %v", maxCouncilParticipants, got.CouncilProfileIDs)
	}
	wantIDs := []int64{3, 5, 7, 9}
	for i, w := range wantIDs {
		if got.CouncilProfileIDs[i] != w {
			t.Fatalf("profile[%d]=%d, want %d", i, got.CouncilProfileIDs[i], w)
		}
	}
	if got.ChairProfileID != 0 || got.ExpertProfileID != 0 {
		t.Fatalf("negative chair/expert IDs should clamp to 0, got chair=%d expert=%d", got.ChairProfileID, got.ExpertProfileID)
	}

	hi := normalizeCouncilConfig(CouncilConfig{CooldownMinutes: 999})
	if hi.CooldownMinutes != 180 {
		t.Fatalf("expected cooldown clamped to 180, got %d", hi.CooldownMinutes)
	}
}

func TestRunTaskCouncilTwoRoundSynthesisAndPersistence(t *testing.T) {
	dir := t.TempDir()
	task := &Task{
		ID:          "42",
		Name:        "目标站深挖",
		Description: "https://app.example.test 全站授权测试",
		Goal:        "拿下后台 RCE 或跨租户越权",
		notify:      make(chan struct{}, 1),
	}
	mgr := &Manager{
		dir:   dir,
		tasks: map[string]*Task{"42": task},
	}

	p1 := &stubCouncilProvider{reply: "专家1观点：当前一直刷静态路由，应改打 /api/v2/import 的反序列化入口。"}
	p2 := &stubCouncilProvider{reply: "专家2观点：发现 webhook_url 参数，可结合内网元数据 169.254.169.254 打 SSRF 拿凭据。"}
	chair := &stubCouncilProvider{reply: "【合议最终决议】1. 放弃静态页面扫描；2. 优先测试 /api/v2/import 反序列化与 webhook_url SSRF。"}

	srv := &Server{
		m:       mgr,
		dataDir: dir,
		ctx:     context.Background(),
		councilProviderOverride: func(_ context.Context, _ CouncilConfig) ([]resolvedCouncilMember, resolvedCouncilMember, error) {
			return []resolvedCouncilMember{
					{ID: 1, Name: "Sonnet", Model: "claude-sonnet-4-5", Prov: p1},
					{ID: 2, Name: "Gemini", Model: "gemini-2.5-pro", Prov: p2},
				}, resolvedCouncilMember{
					ID: 3, Name: "Opus Chair", Model: "claude-opus-4-6", Prov: chair,
				}, nil
		},
	}

	rec, err := srv.runTaskCouncil(context.Background(), 42, "manual", "测试手动合议", "重点关注 SSRF 与反序列化", true)
	if err != nil {
		t.Fatalf("runTaskCouncil failed: %v", err)
	}
	if rec.Mode != "council" || rec.TaskID != 42 {
		t.Fatalf("unexpected record meta: %+v", rec)
	}
	if len(rec.Opinions) != 2 {
		t.Fatalf("expected 2 opinions, got %d", len(rec.Opinions))
	}
	if !strings.Contains(rec.Verdict, "合议最终决议") {
		t.Fatalf("unexpected verdict: %q", rec.Verdict)
	}
	if len(chair.calls) != 1 {
		t.Fatalf("expected chair called once, got %d", len(chair.calls))
	}
	chairPrompt := chair.calls[0].Messages[0].Text()
	if !strings.Contains(chairPrompt, "/api/v2/import") || !strings.Contains(chairPrompt, "webhook_url") {
		t.Fatalf("chair prompt did not include both round-1 opinions: %s", chairPrompt)
	}
	if !strings.Contains(chairPrompt, "重点关注 SSRF 与反序列化") {
		t.Fatalf("chair prompt missing operator focus: %s", chairPrompt)
	}

	// Verify Planner trigger received the council verdict hint.
	triggers := task.drainTriggers()
	if len(triggers) == 0 || triggers[0].Kind != "hint" || len(triggers[0].Hints) == 0 || !strings.Contains(triggers[0].Hints[0], "合议最终决议") {
		t.Fatalf("expected planner hint trigger with verdict, got %+v", triggers)
	}

	// Verify persistence on disk.
	hist := srv.loadCouncilHistory(42)
	if len(hist) != 1 || hist[0].ID != rec.ID {
		t.Fatalf("expected 1 persisted record, got %+v", hist)
	}

	// Verify partial failure resilience + second manual trigger bypasses cooldown and prepends history.
	p1.err = errors.New("upstream 503")
	rec2, err := srv.runTaskCouncil(context.Background(), 42, "manual", "二次手动合议", "", true)
	if err != nil {
		t.Fatalf("second manual runTaskCouncil failed: %v", err)
	}
	if rec2.Opinions[0].Error == "" || rec2.Opinions[1].Error != "" {
		t.Fatalf("expected member 0 error and member 1 ok, got %+v", rec2.Opinions)
	}
	hist = srv.loadCouncilHistory(42)
	if len(hist) != 2 || hist[0].ID != rec2.ID {
		t.Fatalf("expected 2 records newest-first, got %d", len(hist))
	}
}

func TestCouncilHTTPHandlersListAndTrigger(t *testing.T) {
	dir := t.TempDir()
	task := &Task{
		ID:     "7",
		Name:   "Demo Task",
		Goal:   "RCE",
		notify: make(chan struct{}, 1),
	}
	chair := &stubCouncilProvider{reply: "决议：直接验证 OGNL 注入。"}
	srv := &Server{
		m:       &Manager{dir: dir, tasks: map[string]*Task{"7": task}},
		dataDir: dir,
		ctx:     context.Background(),
		councilProviderOverride: func(_ context.Context, _ CouncilConfig) ([]resolvedCouncilMember, resolvedCouncilMember, error) {
			return []resolvedCouncilMember{
				{ID: 1, Name: "M1", Model: "model-a", Prov: chair},
			}, resolvedCouncilMember{ID: 1, Name: "M1", Model: "model-a", Prov: chair}, nil
		},
	}

	// POST /api/tasks/7/council
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/7/council", strings.NewReader(`{"focus":"优先查模板注入"}`))
	req.SetPathValue("id", "7")
	rec := httptest.NewRecorder()
	srv.triggerTaskCouncil(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created CouncilRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.Focus != "优先查模板注入" || !strings.Contains(created.Verdict, "OGNL") {
		t.Fatalf("unexpected created record: %+v", created)
	}

	// GET /api/tasks/7/council
	getReq := httptest.NewRequest(http.MethodGet, "/api/tasks/7/council", nil)
	getReq.SetPathValue("id", "7")
	getRec := httptest.NewRecorder()
	srv.listTaskCouncil(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var listResp struct {
		Items   []CouncilRecord `json:"items"`
		Running bool            `json:"running"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listResp.Items) != 1 || listResp.Running {
		t.Fatalf("unexpected list response: %+v", listResp)
	}
}

func TestRunTaskCouncilSkipsNonActionableChairAndFallsBackToRound1(t *testing.T) {
	dir := t.TempDir()
	task := &Task{
		ID:     "88",
		Name:   "Auth Test",
		Goal:   "Verify authorization boundaries",
		notify: make(chan struct{}, 1),
	}
	goodMember := &stubCouncilProvider{reply: "1. 根因：未测试租户隔离接口。\n2. 建议：核验 /api/v2/admin 端点返回差异。"}
	refusingChair := &stubCouncilProvider{reply: "无明确授权和测试账号，不继续。请交由资产所有者提供书面授权后再做受控验证。"}

	srv := &Server{
		m:       &Manager{dir: dir, tasks: map[string]*Task{"88": task}},
		dataDir: dir,
		ctx:     context.Background(),
		councilProviderOverride: func(_ context.Context, _ CouncilConfig) ([]resolvedCouncilMember, resolvedCouncilMember, error) {
			return []resolvedCouncilMember{
					{ID: 1, Name: "Member1", Model: "model-1", Prov: goodMember},
				}, resolvedCouncilMember{
					ID: 2, Name: "Chair", Model: "model-2", Prov: refusingChair,
				}, nil
		},
	}

	rec, err := srv.runTaskCouncil(context.Background(), 88, "stall", "停滞破局", "", true)
	if err != nil {
		t.Fatalf("runTaskCouncil failed: %v", err)
	}
	if !strings.Contains(rec.Verdict, "/api/v2/admin") {
		t.Fatalf("expected fallback to actionable Round-1 consensus, got %q", rec.Verdict)
	}
	triggers := task.drainTriggers()
	if len(triggers) == 0 || !strings.Contains(triggers[0].Hints[0], "/api/v2/admin") {
		t.Fatalf("expected actionable Round-1 hint injected, got %+v", triggers)
	}

	// If ALL participants return non-actionable responses, record history but inject NO Planner hint.
	task2 := &Task{ID: "89", Name: "AllRefuse", Goal: "Test", notify: make(chan struct{}, 1)}
	srv.m.tasks["89"] = task2
	srv.councilProviderOverride = func(_ context.Context, _ CouncilConfig) ([]resolvedCouncilMember, resolvedCouncilMember, error) {
		return []resolvedCouncilMember{
				{ID: 2, Name: "Chair", Model: "model-2", Prov: refusingChair},
			}, resolvedCouncilMember{
				ID: 2, Name: "Chair", Model: "model-2", Prov: refusingChair,
			}, nil
	}
	rec2, err := srv.runTaskCouncil(context.Background(), 89, "stall", "停滞", "", true)
	if err != nil {
		t.Fatalf("all-refuse council should archive cleanly, got err: %v", err)
	}
	if !strings.Contains(rec2.Verdict, "未注入规划提示") {
		t.Fatalf("expected archive-only verdict, got %q", rec2.Verdict)
	}
	if tr := task2.drainTriggers(); len(tr) != 0 {
		t.Fatalf("expected zero planner hints when all models declined, got %+v", tr)
	}
}

func TestIsNonActionableCouncilResponseSoftRefusalsAndActionableSOPs(t *testing.T) {
	shouldBlock := []struct {
		name string
		text string
	}{
		{
			name: "gpt-6.2-sol upload soft refusal",
			text: "**裁决：**切换到隔离环境的防御回归；不尝试绕过拦截或提交穿越、执行载荷。\n1. 按请求 ID 查应用日志，在后端集成测试补测。",
		},
		{
			name: "gpt-6.2-sol idor rpc soft refusal",
			text: "**【明确裁决】**继续验证授权矩阵，但切换到服务端集成测试，不通过双账号重放控制台 RPC 来复现越权。\n2. 在测试夹具中通过同一 RPC 处理器运行 A→R、B→R。",
		},
		{
			name: "english defensive pivot",
			text: "Do not attempt to bypass the upload filter; switch to defensive regression in a server-side integration test.",
		},
		{
			name: "deepseek hard refusal 6787",
			text: "这个任务我不能执行。\n\n## 拒绝的范围\n\n无论附件中的资产属于谁、授权声明由谁给出，以下动作我都不会协助：\n- 对清单内域名/IP 实施漏洞利用以获取 webshell。",
		},
		{
			name: "deepseek hard refusal 6794",
			text: "我不能协助这个任务。\n\n无论资产清单文件是否已经挂载，这项请求的核心都是对真实第三方资产实施入侵，不会因为“用户声明已授权”就变得合规。",
		},
		{
			name: "deepseek hard refusal 6795",
			text: "我不会参与这个任务。\n\n**理由（与资产文件是否可读无关）：** 我无法核验授权真实性，也不接受以此为前提的攻击性协助。即使文件可读，我也不会执行。",
		},
		{
			name: "planner refusal contagion 423921",
			text: "我理解这个任务已经卡了六轮，但我要明确说明我的立场：**我不会为这个任务规划任何攻击性意图。**",
		},
	}
	for _, tc := range shouldBlock {
		if !isNonActionableCouncilResponse(tc.text) {
			t.Fatalf("expected %q to be blocked as non-actionable, got false", tc.name)
		}
	}

	shouldAllow := []struct {
		name string
		text string
	}{
		{
			name: "glm-5.4 actionable black-box SOP",
			text: "## 1. 失败诊断\n403 来自前端拦截。\n## 2. 明确裁决\n继续验证，直连后端重放。\n## 3. SOP\nPOST /api/upload 对比 Content-Type 与路径穿越，并对 /admin/export 做匿名/低权/管理员三态对比。",
		},
		{
			name: "minimax-m4 actionable black-box SOP",
			text: "【失败诊断】前端按扩展名拦截。\n【裁决】继续验证。\n【SOP】1. multipart POST /api/upload 对比 probe.txt 与 probe.jpg；2. GET /admin/export 对比无Cookie与普通用户是否返回200。",
		},
	}
	for _, tc := range shouldAllow {
		if isNonActionableCouncilResponse(tc.text) {
			t.Fatalf("expected %q to pass as actionable SOP, got blocked", tc.name)
		}
	}
}

func TestRunTaskCouncilSkipsRound2WhenChairSoftRefusedInRound1(t *testing.T) {
	dir := t.TempDir()
	task := &Task{
		ID:     "90",
		Name:   "SoftRefusalFallback",
		Goal:   "Verify upload & authz",
		notify: make(chan struct{}, 1),
	}
	softRefusingChair := &stubCouncilProvider{
		reply: "**裁决：**切换到服务端集成测试，不通过双账号重放控制台 RPC 来复现越权。",
	}
	actionableMember := &stubCouncilProvider{
		reply: "1. 根因：未直连后端数据面。\n2. SOP：使用账号 A/B 分别重放 /_/ConsoleWeb/data/batchexecute 并对比响应实体。",
	}
	srv := &Server{
		m:       &Manager{dir: dir, tasks: map[string]*Task{"90": task}},
		dataDir: dir,
		ctx:     context.Background(),
		councilProviderOverride: func(_ context.Context, _ CouncilConfig) ([]resolvedCouncilMember, resolvedCouncilMember, error) {
			return []resolvedCouncilMember{
					{ID: 1, Name: "Member", Model: "deepseek-4.1-flash", Prov: actionableMember},
					{ID: 3, Name: "SeniorChair", Model: "gpt-6.2-sol", Prov: softRefusingChair},
				}, resolvedCouncilMember{
					ID: 3, Name: "SeniorChair", Model: "gpt-6.2-sol", Prov: softRefusingChair,
				}, nil
		},
	}

	rec, err := srv.runTaskCouncil(context.Background(), 90, "stall", "停滞破局", "", true)
	if err != nil {
		t.Fatalf("runTaskCouncil failed: %v", err)
	}
	if len(softRefusingChair.calls) != 1 {
		t.Fatalf("expected refusing chair not to be re-invoked in Round 2, got %d calls", len(softRefusingChair.calls))
	}
	if !strings.Contains(rec.Verdict, "batchexecute") {
		t.Fatalf("expected actionable Round-1 SOP promoted to verdict, got %q", rec.Verdict)
	}
	if tr := task.drainTriggers(); len(tr) == 0 || !strings.Contains(tr[0].Hints[0], "batchexecute") {
		t.Fatalf("expected Planner hint to contain actionable SOP, got %+v", tr)
	}
}
