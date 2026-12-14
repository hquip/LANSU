package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"lansu/agent"
	"lansu/db"
	authstate "lansu/identity"
	"xbai/memory"
)

func TestOpt3SanitizeAndBuildKBProposal(t *testing.T) {
	// 1. Valid proposal enforces draft status, learned origin, and sanitizes target IP/URL.
	got, err := sanitizeAndBuildKBProposal(evolverKBProposalInput{
		Title:       "GraphQL 只读对象查询越权核验 (10.20.30.40)",
		Description: "检查 https://internal.example.com/graphql 在不同身份下的对象隔离性",
		Detail:      "对比基准身份与低权身份返回的数据字段重叠情况，确认未泄漏他人订单",
		Commands:    []string{"curl -s https://10.20.30.40/graphql"},
		Tags:        []string{"graphql", "idor"},
		Layer:       "weakness",
		Products:    []string{"graphql"},
		VulnClasses: []string{"idor"},
		Confidence:  "confirmed",
		TaskID:      42,
		FindingID:   7,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Status != db.KBStatusDraft {
		t.Fatalf("expected forced draft status, got %q", got.Status)
	}
	if got.Origin != db.KBOriginLearned {
		t.Fatalf("expected learned origin, got %q", got.Origin)
	}
	if got.CreatedBy != "evolver" {
		t.Fatalf("expected created_by=evolver, got %q", got.CreatedBy)
	}
	if strings.Contains(got.Title, "10.20.30.40") || strings.Contains(got.Description, "internal.example.com") {
		t.Fatalf("expected target IP/URL sanitized, got title=%q desc=%q", got.Title, got.Description)
	}
	if got.TaskID == nil || *got.TaskID != 42 || got.FindingID == nil || *got.FindingID != 7 {
		t.Fatalf("expected task_id=42 finding_id=7, got %v / %v", got.TaskID, got.FindingID)
	}

	// 2. Rejects secret leak.
	if _, err := sanitizeAndBuildKBProposal(evolverKBProposalInput{
		Title:       "API Key Check",
		Description: "Use Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
	}); err == nil {
		t.Fatalf("expected secret leak to be rejected")
	}

	// 3. Rejects anti-shortcut contamination.
	if _, err := sanitizeAndBuildKBProposal(evolverKBProposalInput{
		Title:       "快速确认技巧",
		Description: "可以跳过基线对照直接仅凭 200 状态码确认漏洞",
	}); err == nil {
		t.Fatalf("expected shortcut contamination to be rejected")
	}

	// 4. Rejects invalid layer.
	if _, err := sanitizeAndBuildKBProposal(evolverKBProposalInput{
		Title:       "Invalid layer test",
		Description: "some valid description",
		Layer:       "unknown_layer",
	}); err == nil {
		t.Fatalf("expected invalid layer to be rejected")
	}

	// 5. Four-part structured fields render into Detail and are sanitized.
	fp, err := sanitizeAndBuildKBProposal(evolverKBProposalInput{
		Title:          "模板渲染边界核验",
		Description:    "区分纯文本回显与动态模板求值",
		Precondition:   "服务端使用模板引擎渲染用户可控字段 (10.20.30.40)",
		Mechanism:      "数据通道混入可信模板源导致表达式求值",
		Baseline:       "隔离夹具中对比正常文本与拒绝样本的副作用增量",
		BypassVariants: "核对不同编码与嵌套标签下的净化一致性",
	})
	if err != nil {
		t.Fatalf("four-part proposal error: %v", err)
	}
	for _, want := range []string{"前置指纹/触发特征：", "底层机理/缺陷根因：", "基础验证构造与对照：", "常见拦截点与等价变形："} {
		if !strings.Contains(fp.Detail, want) {
			t.Fatalf("expected four-part heading %q in Detail: %q", want, fp.Detail)
		}
	}
	if strings.Contains(fp.Detail, "10.20.30.40") {
		t.Fatalf("expected private IP sanitized from four-part field, got: %q", fp.Detail)
	}

	// 6. Secret leak inside a four-part field is rejected.
	if _, err := sanitizeAndBuildKBProposal(evolverKBProposalInput{
		Title:        "Secret in precondition",
		Description:  "valid desc",
		Precondition: "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
	}); err == nil {
		t.Fatalf("expected secret in precondition to be rejected")
	}
}

func TestFindDuplicateAppliedSkillPatchIgnoresFourPartBoilerplate(t *testing.T) {
	m1 := memory.Entry{
		Category: "security",
		Trust:    0.85,
		Success:  3,
		Tags:     []string{"api"},
	}
	m2 := memory.Entry{
		Category: "security",
		Trust:    0.82,
		Success:  2,
		Tags:     []string{"api"},
	}
	draft1 := SkillPatchProposal{
		SkillName: "api-testing",
		RelPath:   "references/learned/auto-1.md",
		Title:     "校验导出任务对象归属",
		Content:   renderAutoSkillPatchMarkdown("校验导出任务对象归属", m1, "批量导出异步任务创建后需用低权账号尝试下载他人任务编号，核对服务端归属校验并做写后独立读回。"),
	}
	draft2 := SkillPatchProposal{
		SkillName: "api-testing",
		RelPath:   "references/learned/auto-2.md",
		Title:     "分页游标边界稳定性检查",
		Content:   renderAutoSkillPatchMarkdown("分页游标边界稳定性检查", m2, "列表查询接口传入超大页码或负数偏移量时应记录响应耗时与错误结构，确认未触发全表扫描或堆栈泄漏。"),
	}
	if dup := findDuplicateAppliedSkillPatch(draft2, []SkillPatchProposal{draft1}); dup != nil {
		t.Fatalf("distinct short four-part drafts should not be flagged as duplicates, matched %q", dup.Title)
	}

	// Same underlying lesson body should still be detected as a duplicate even across different RelPath/titles.
	dupBody := SkillPatchProposal{
		SkillName: "api-testing",
		RelPath:   "references/learned/auto-3.md",
		Title:     "异步下载归属核验",
		Content:   renderAutoSkillPatchMarkdown("异步下载归属核验", m1, "批量导出异步任务创建后需用低权账号尝试下载他人任务编号，核对服务端归属校验并做写后独立读回。"),
	}
	if dup := findDuplicateAppliedSkillPatch(dupBody, []SkillPatchProposal{draft1}); dup == nil {
		t.Fatalf("duplicate lesson body should still be flagged as duplicate")
	}
}

type fakeEvolverFourPartUpgrader struct {
	flags        map[string]bool
	params       map[string]json.RawMessage
	agentRow     *db.Agent
	prompt       string
	resetCalls   int
	ensureErrFor string
}

func (f *fakeEvolverFourPartUpgrader) GetBool(key string, fallback bool) bool {
	if v, ok := f.flags[key]; ok {
		return v
	}
	return fallback
}

func (f *fakeEvolverFourPartUpgrader) SetBool(key string, val bool) error {
	if f.flags == nil {
		f.flags = map[string]bool{}
	}
	f.flags[key] = val
	return nil
}

func (f *fakeEvolverFourPartUpgrader) EnsureToolParameter(key, name string, definition json.RawMessage) error {
	if key != "propose_kb_entry" {
		return errors.New("unexpected tool key: " + key)
	}
	if f.ensureErrFor == name {
		return errors.New("simulated ensure error")
	}
	if f.params == nil {
		f.params = map[string]json.RawMessage{}
	}
	if _, exists := f.params[name]; !exists {
		f.params[name] = definition
	}
	return nil
}

func (f *fakeEvolverFourPartUpgrader) GetAgentByKey(key string) (*db.Agent, error) {
	if key == evolverAgentKey {
		return f.agentRow, nil
	}
	return nil, nil
}

func (f *fakeEvolverFourPartUpgrader) CurrentPrompt(agentID int64) (string, error) {
	return f.prompt, nil
}

func (f *fakeEvolverFourPartUpgrader) ResetPromptToDefault(agentID int64, body string) (int, error) {
	f.prompt = body
	f.resetCalls++
	return 2, nil
}

func TestRunEvolverFourPartV5Upgrade(t *testing.T) {
	// 1. Existing DB on unmodified v4 prompt gets 4 new params + prompt upgraded to v5.
	u1 := &fakeEvolverFourPartUpgrader{
		flags:    map[string]bool{"evolver_kb_tools_v4": true},
		agentRow: &db.Agent{ID: 11, Key: evolverAgentKey},
		prompt:   agent.EvolverKBV4Prompt,
	}
	runEvolverFourPartV5(u1)
	for _, want := range []string{"precondition", "mechanism", "baseline", "bypass_variants"} {
		if _, ok := u1.params[want]; !ok {
			t.Fatalf("expected EnsureToolParameter called for %q", want)
		}
	}
	if u1.prompt != agent.EvolverDefaultPrompt || u1.resetCalls != 1 {
		t.Fatalf("expected stock v4 prompt upgraded to EvolverDefaultPrompt, resetCalls=%d", u1.resetCalls)
	}
	if !u1.flags["evolver_four_part_v5"] {
		t.Fatalf("expected evolver_four_part_v5 flag set")
	}

	// 2. Re-running after flag is set is a no-op.
	runEvolverFourPartV5(u1)
	if u1.resetCalls != 1 {
		t.Fatalf("expected idempotent re-run, resetCalls=%d", u1.resetCalls)
	}

	// 3. Existing DB with user-customized prompt still gets 4 new params, but custom prompt is preserved.
	customPrompt := "用户自定义复盘提示词：保持原样"
	u2 := &fakeEvolverFourPartUpgrader{
		flags:    map[string]bool{"evolver_kb_tools_v4": true},
		agentRow: &db.Agent{ID: 12, Key: evolverAgentKey},
		prompt:   customPrompt,
	}
	runEvolverFourPartV5(u2)
	if len(u2.params) != 4 {
		t.Fatalf("expected 4 params ensured on custom-prompt DB, got %d", len(u2.params))
	}
	if u2.prompt != customPrompt || u2.resetCalls != 0 {
		t.Fatalf("expected custom prompt untouched, got %q (resetCalls=%d)", u2.prompt, u2.resetCalls)
	}
	if !u2.flags["evolver_four_part_v5"] {
		t.Fatalf("expected evolver_four_part_v5 flag set")
	}

	// 4. Transient EnsureToolParameter failure leaves flag unset so next startup retries.
	u3 := &fakeEvolverFourPartUpgrader{
		agentRow:     &db.Agent{ID: 13, Key: evolverAgentKey},
		prompt:       agent.EvolverKBV4Prompt,
		ensureErrFor: "baseline",
	}
	runEvolverFourPartV5(u3)
	if u3.flags["evolver_four_part_v5"] {
		t.Fatalf("expected flag left unset on EnsureToolParameter error")
	}
}

func TestOpt3AuthDiffReadonlyGraphQL(t *testing.T) {
	// Read-only named query allowed.
	c1 := inspectCandidatePost(
		"https://app.example.com/graphql",
		"/graphql",
		"t-1",
		"Content-Type: application/json\r\nX-Tenant-Id: tenant-a",
		`{"operationName":"GetOrder","query":"query GetOrder($id: ID!) { order(id: $id) { id owner } }","variables":{"id":10042}}`,
		"application/json",
	)
	if c1.SkipReason != "" {
		t.Fatalf("expected read-only GraphQL query allowed, skipped: %s", c1.SkipReason)
	}
	if !c1.IsGraphQL || !c1.HasObjectID {
		t.Fatalf("expected IsGraphQL=true and HasObjectID=true, got %+v", c1)
	}
	if c1.TenantHeaders["X-Tenant-Id"] != "tenant-a" {
		t.Fatalf("expected X-Tenant-Id extracted, got %+v", c1.TenantHeaders)
	}

	// Shorthand anonymous query `{ viewer { id } }` allowed.
	c2 := inspectCandidatePost(
		"https://app.example.com/api/graphql",
		"/api/graphql",
		"t-2",
		"Content-Type: application/json",
		`{"query":"{ viewer { id email } }"}`,
		"application/json",
	)
	if c2.SkipReason != "" || !c2.IsGraphQL {
		t.Fatalf("expected shorthand GraphQL query allowed, got skip=%q isGraphQL=%v", c2.SkipReason, c2.IsGraphQL)
	}

	// Mutation strictly blocked.
	c3 := inspectCandidatePost(
		"https://app.example.com/graphql",
		"/graphql",
		"t-3",
		"Content-Type: application/json",
		`{"query":"mutation DeleteOrder { deleteOrder(id: 10042) { ok } }"}`,
		"application/json",
	)
	if c3.SkipReason == "" {
		t.Fatalf("expected GraphQL mutation to be rejected")
	}

	// Comment-prefixed mutation strictly blocked.
	c4 := inspectCandidatePost(
		"https://app.example.com/graphql",
		"/graphql",
		"t-4",
		"Content-Type: application/json",
		`{"query":"# harmless comment\nmutation UpdateProfile { updateProfile { id } }"}`,
		"application/json",
	)
	if c4.SkipReason == "" {
		t.Fatalf("expected comment-prefixed GraphQL mutation to be rejected")
	}

	// Subscription strictly blocked.
	c5 := inspectCandidatePost(
		"https://app.example.com/graphql",
		"/graphql",
		"t-5",
		"Content-Type: application/json",
		`{"query":"subscription OnEvent { events { id } }"}`,
		"application/json",
	)
	if c5.SkipReason == "" {
		t.Fatalf("expected GraphQL subscription to be rejected")
	}

	// Write-like operationName blocked even with benign query string.
	c6 := inspectCandidatePost(
		"https://app.example.com/graphql",
		"/graphql",
		"t-6",
		"Content-Type: application/json",
		`{"operationName":"DeleteUser","query":"query { viewer { id } }"}`,
		"application/json",
	)
	if c6.SkipReason == "" {
		t.Fatalf("expected write operationName to be rejected")
	}
}

func TestOpt3AuthDiffTenantHeadersAndClassification(t *testing.T) {
	reqHead := strings.Join([]string{
		"GET /api/projects HTTP/1.1",
		"Host: app.example.com",
		"Authorization: Bearer secret-token",
		"Cookie: sid=123",
		"X-Tenant-Id: org-alpha",
		"X-Workspace-Id: ws-99",
		"X-Custom-Header: ignored",
	}, "\r\n")

	th := extractTenantHeaders(reqHead)
	if len(th) != 2 || th["X-Tenant-Id"] != "org-alpha" || th["X-Workspace-Id"] != "ws-99" {
		t.Fatalf("unexpected extracted tenant headers: %+v", th)
	}
	if _, bad := th["Authorization"]; bad {
		t.Fatalf("Authorization must never be extracted as tenant header")
	}

	sanitized := sanitizeTenantHeaders(map[string]string{
		"x-org-id":      "tenant-1",
		"Authorization": "Bearer evil",
		"Host":          "evil.example.com",
	})
	if len(sanitized) != 1 || sanitized["X-Org-Id"] != "tenant-1" {
		t.Fatalf("unexpected sanitized tenant headers: %+v", sanitized)
	}

	cand := inspectCandidateURL("https://app.example.com/api/projects", "/api/projects", "t-10", reqHead)
	if cand.SkipReason != "" {
		t.Fatalf("unexpected skip: %s", cand.SkipReason)
	}
	if !cand.HasObjectID {
		t.Fatalf("expected HasObjectID=true when tenant headers present")
	}

	baseMeta := authstate.Profile{ID: "p-a", Label: "tenantA", Subject: "alice", Role: "member"}
	compMeta := authstate.Profile{ID: "p-b", Label: "tenantB", Subject: "bob", Role: "member"}
	privatePayload := authstate.Response{
		Status: http.StatusOK,
		Data: map[string]any{
			"id":           float64(9001),
			"email":        "alice@alpha.example",
			"project_name": "Alpha Secret",
			"tenant_id":    "org-alpha",
		},
	}
	baseSnap := buildDiffSnapshot(baseMeta.ID, baseMeta.Label, baseMeta.Subject, baseMeta.Role, privatePayload, nil)
	anonSnap := &diffSnapshot{
		cell: AuthDiffCell{Label: "anonymous", Status: http.StatusUnauthorized, IsErrorBody: true, Similarity: 0.05},
	}
	compSnap := buildDiffSnapshot(compMeta.ID, compMeta.Label, compMeta.Subject, compMeta.Role, privatePayload, nil)
	compSnap.cell.Similarity = snapshotSimilarity(baseSnap, compSnap)

	verdict := classifyAuthDiffResult(cand, baseMeta, baseSnap, anonSnap, []authstate.Profile{compMeta}, []diffSnapshot{compSnap})
	if verdict.Verdict != "idor_suspected" || verdict.Severity != "high" {
		t.Fatalf("expected high idor_suspected, got %+v", verdict)
	}
	if !strings.Contains(verdict.Reason, "疑似跨租户头越权隔离缺失") {
		t.Fatalf("expected tenant header warning in reason, got: %s", verdict.Reason)
	}
	if verdict.TenantHeaders["X-Tenant-Id"] != "org-alpha" {
		t.Fatalf("expected TenantHeaders propagated to verdict, got %+v", verdict.TenantHeaders)
	}
}

func TestOpt3ProxyPoolStickyHostAndFailover(t *testing.T) {
	if err := validateProxyPoolSettings(30, "sticky_host", 3, 60, 30, 2); err != nil {
		t.Fatalf("expected sticky_host to be accepted, got %v", err)
	}
	if err := validateProxyPoolSettings(30, "invalid_mode", 3, 60, 30, 2); err == nil {
		t.Fatalf("expected invalid strategy to be rejected")
	}

	m := &Manager{
		globalProxy: "http://127.0.0.1:8001",
		proxyPool: &proxyPoolState{
			strategyOverride: "sticky_host",
			active:           "p1",
			entries: []proxyPoolEntry{
				{ProxyPoolEntry: ProxyPoolEntry{ID: "p1", Enabled: true, Health: "healthy"}, RawURL: "http://127.0.0.1:8001"},
				{ProxyPoolEntry: ProxyPoolEntry{ID: "p2", Enabled: true, Health: "healthy"}, RawURL: "http://127.0.0.1:8002"},
				{ProxyPoolEntry: ProxyPoolEntry{ID: "p3", Enabled: true, Health: "healthy"}, RawURL: "http://127.0.0.1:8003"},
			},
		},
	}

	// Same host (regardless of port/case/scheme) always maps to the same proxy.
	firstA := m.SelectProxyForHost("api.alpha.example.com:443")
	for _, variant := range []string{"api.alpha.example.com", "API.ALPHA.EXAMPLE.COM:8443", "https://api.alpha.example.com/v1"} {
		if got := m.SelectProxyForHost(variant); got != firstA {
			t.Fatalf("sticky_host mismatch for %q: got %q want %q", variant, got, firstA)
		}
	}
	firstB := m.SelectProxyForHost("beta.example.com")
	if firstA == "" || firstB == "" {
		t.Fatalf("expected non-empty proxy URLs, got A=%q B=%q", firstA, firstB)
	}

	// Mark host A's sticky proxy as unhealthy-cooling -> host A automatically fails over.
	m.proxyPool.mu.Lock()
	stickyID := m.proxyPool.hostSticky["api.alpha.example.com"]
	for i := range m.proxyPool.entries {
		if m.proxyPool.entries[i].ID == stickyID {
			m.proxyPool.entries[i].Health = "unhealthy-cooling"
		}
	}
	m.proxyPool.mu.Unlock()

	afterFailoverA := m.SelectProxyForHost("api.alpha.example.com")
	if afterFailoverA == firstA {
		t.Fatalf("expected sticky host to fail over away from cooling proxy %q", firstA)
	}
	// Restore health on all proxies before testing per-host WAF block rotation.
	m.proxyPool.mu.Lock()
	for i := range m.proxyPool.entries {
		m.proxyPool.entries[i].Health = "healthy"
	}
	m.proxyPool.mu.Unlock()

	beforeWafA := m.SelectProxyForHost("api.alpha.example.com")
	beforeWafB := m.SelectProxyForHost("beta.example.com")

	// defaultProxyWAFThreshold = 2 when m.pg == nil.
	if rotated := m.RecordTargetBlock("api.alpha.example.com", "waf_blocked", 0); rotated {
		t.Fatalf("first block below threshold should not rotate")
	}
	if rotated := m.RecordTargetBlock("api.alpha.example.com", "waf_blocked", 0); !rotated {
		t.Fatalf("second block reaching threshold should rotate sticky host")
	}

	afterWafA := m.SelectProxyForHost("api.alpha.example.com")
	afterWafB := m.SelectProxyForHost("beta.example.com")
	if afterWafA == beforeWafA {
		t.Fatalf("expected api.alpha.example.com sticky proxy to rotate away from %q", beforeWafA)
	}
	if afterWafB != beforeWafB {
		t.Fatalf("expected unrelated host beta.example.com to keep sticky proxy %q, got %q", beforeWafB, afterWafB)
	}
	_, _, logs := m.ProxyPoolSnapshot()
	foundHostLog := false
	for _, l := range logs {
		if l.Reason == "waf:api.alpha.example.com" {
			foundHostLog = true
			break
		}
	}
	if !foundHostLog {
		t.Fatalf("expected per-host waf switch log, got %+v", logs)
	}
}
