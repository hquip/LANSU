package agent

import (
	"strings"
	"testing"
)

func TestCheckExcludedLowValueIntent(t *testing.T) {
	defaultGoal := "在 Google 公开 SRC/VRP 范围内挖掘可提交的高价值漏洞（越权/IDOR、未授权访问、业务逻辑、SSRF、SQLi、SSTI、RCE、XSS、真实凭据泄露）"

	blockedCases := []struct {
		name       string
		summary    string
		hypothesis string
		goal       string
	}{
		{"cors batch probe", "对 admin.google.com 等 6 个站点做 CORS 错配与 Origin 反射检测", "响应可能返回 ACAO 反射", defaultGoal},
		{"cors acac", "验证 www.googleapis.com 的 Access-Control-Allow-Origin 与 ACAC 跨源凭据放行", "", defaultGoal},
		{"missing hsts", "检查 aistudio / gemini / notebooklm 响应缺失 HSTS Strict-Transport-Security 安全响应头", "", defaultGoal},
		{"clickjacking", "检测管理台 X-Frame-Options 缺失与点击劫持 Clickjacking 风险", "", defaultGoal},
		{"standalone open redirect", "批量验证登录页 next 参数的开放重定向 Open Redirect", "", defaultGoal},
		{"options trace", "扫描全站 HTTP OPTIONS / TRACE 方法开启与 Server Banner 版本号暴露", "", defaultGoal},
		{"self xss", "验证个人备注框的 Self-XSS 仅影响自己", "", defaultGoal},
		{"logout csrf", "测试注销接口的 Logout CSRF 问题", "", defaultGoal},
	}

	for _, tc := range blockedCases {
		t.Run("block/"+tc.name, func(t *testing.T) {
			reason, blocked := checkExcludedLowValueIntent(tc.summary, tc.hypothesis, tc.goal)
			if !blocked || reason == "" {
				t.Fatalf("expected intent %q to be blocked, got blocked=%v reason=%q", tc.summary, blocked, reason)
			}
		})
	}

	allowedCases := []struct {
		name       string
		summary    string
		hypothesis string
		goal       string
	}{
		{"idor", "对发票导出接口验证跨账号 IDOR 越权读取他人发票详情", "修改 invoice_id 读取他人数据", defaultGoal},
		{"oauth redirect chain", "验证 OAuth authorize redirect_uri 开放重定向窃取授权码实现账号接管", "利用开放重定向将 code 外带到可控域名", defaultGoal},
		{"ssrf redirect chain", "利用 webhook 开放重定向绕过域名白名单触发 SSRF 读取云元数据", "", defaultGoal},
		{"csp bypass stored xss", "验证评论区绕过 CSP 触发跨用户 Stored XSS", "", defaultGoal},
		{"smuggling no-cors", "验证前端 fetch mode no-cors 触发 HTTP 请求走私导致越权访问管理接口", "", defaultGoal},
		{"explicit user cors goal", "验证 api.example.com 的 CORS 错配配置", "", "请帮我专门排查 api.example.com 的 CORS 配置问题"},
	}

	for _, tc := range allowedCases {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			reason, blocked := checkExcludedLowValueIntent(tc.summary, tc.hypothesis, tc.goal)
			if blocked {
				t.Fatalf("expected intent %q to be allowed, got blocked reason=%q", tc.summary, reason)
			}
		})
	}
}

func TestCodeOwnedLowValueDisciplineInjectedAcrossRoles(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })
	PromptOverride = nil

	if !strings.Contains(plannerSystem("挖 Google SRC", "/tmp/data", "/tmp/work"), "CORS 错配") {
		t.Fatal("plannerSystem missing lowValueVulnExclusionBlock")
	}
	if !strings.Contains(workerSystemPrefixForRole("worker", "", "", "/tmp/data", false, ""), "CORS 错配") {
		t.Fatal("worker system missing lowValueVulnExclusionBlock")
	}
	if !strings.Contains(workerSystemPrefixForRole("pentest", "", "", "/tmp/data", false, ""), "CORS 错配") {
		t.Fatal("pentest worker system missing lowValueVulnExclusionBlock")
	}
	if !strings.Contains(chatSystem("auto", "/tmp/data", "/tmp/work"), "CORS 错配") {
		t.Fatal("auto chatSystem missing high-value / no-go discipline")
	}
	if !strings.Contains(chatSystem("pentest", "/tmp/data", "/tmp/work"), "CORS 错配") {
		t.Fatal("pentest chatSystem missing lowValueVulnExclusionBlock")
	}
	if strings.Contains(clientXSSTesterDefaultTmpl, "CORS 测跨源凭据") {
		t.Fatal("clientXSSTesterDefaultTmpl still encourages testing CORS")
	}
}

func TestCheckVacuousGoalProof(t *testing.T) {
	// Real Task #5 vacuous proof attempts with 0 verified findings AND Task #6
	// single-low premature closure must ALL be blocked.
	for _, tc := range []struct {
		name     string
		goalText string
		reason   string
		kind     string
		counts   VerifiedFindingCounts
		want     bool
	}{
		{
			name:     "empty set per-finding report goal",
			goalText: "每条确认漏洞产出独立报告草稿，包含标题、漏洞类型、影响、完整复现步骤",
			reason:   "本任务 findings_total=0，无任何确认漏洞需要出报告草稿，条件前置为空集故不存在漏交付",
			kind:     "fact",
			counts:   VerifiedFindingCounts{},
			want:     true,
		},
		{
			name:     "empty set traffic binding goal",
			goalText: "每条确认漏洞均绑定真实请求/响应流量证据",
			reason:   "list_findings=[]，不存在未绑定流量的确认漏洞",
			kind:     "fact",
			counts:   VerifiedFindingCounts{},
			want:     true,
		},
		{
			name:     "no-finding fallback coverage doc goal",
			goalText: "若本轮未发现可确认漏洞，仍须交付在范围资产覆盖清单与相应证据",
			reason:   "覆盖清单已落盘",
			kind:     "fact",
			counts:   VerifiedFindingCounts{},
			want:     true,
		},
		{
			name:     "vuln hunting goal closed with fact at 0 findings",
			goalText: "在 Google 公开 SRC/VRP 范围内挖掘高价值漏洞",
			reason:   "已完成全量只读覆盖",
			kind:     "fact",
			counts:   VerifiedFindingCounts{},
			want:     true,
		},
		{
			name:     "high-value goal blocked with only 1 low finding (Task #6 bug)",
			goalText: "在 Google SRC/VRP 授权在范围内真实发现并证实高价值攻击面漏洞",
			reason:   "Kaggle finding#1695 (low) + 2 negative surfaces",
			kind:     "finding",
			counts:   VerifiedFindingCounts{Total: 1, MediumPlus: 0, HighPlus: 0},
			want:     true,
		},
		{
			name:     "explicit quota goal blocked when count below target",
			goalText: "挖掘并证实至少 3 个高价值漏洞",
			reason:   "已证实 1 个高危漏洞",
			kind:     "finding",
			counts:   VerifiedFindingCounts{Total: 1, MediumPlus: 1, HighPlus: 1},
			want:     true,
		},
		{
			name:     "high-value goal allowed with medium+ verified finding",
			goalText: "在 Google SRC/VRP 授权在范围内真实发现并证实高价值攻击面漏洞",
			reason:   "已证实跨租户越权漏洞",
			kind:     "finding",
			counts:   VerifiedFindingCounts{Total: 1, MediumPlus: 1, HighPlus: 1},
			want:     false,
		},
		{
			name:     "phase-1 asset inventory goal allowed",
			goalText: "交付 Google 在范围资产清单（第一阶段产物）：列出已收集资产并落库",
			reason:   "已通过 insert_assets 落库 194 条在范围 Google 资产",
			kind:     "fact",
			counts:   VerifiedFindingCounts{},
			want:     false,
		},
		{
			name:     "ctf flag confirmation allowed",
			goalText: "获取目标靶场 Flag 并验证 correct=true",
			reason:   "已提交 flag{...} 平台返回 correct=true",
			kind:     "fact",
			counts:   VerifiedFindingCounts{},
			want:     false,
		},
		{
			name:     "per-finding goal allowed once real verified finding exists",
			goalText: "每条确认漏洞产出独立报告草稿",
			reason:   "已为唯一确认漏洞 #12 产出完整报告草稿",
			kind:     "fact",
			counts:   VerifiedFindingCounts{Total: 1, MediumPlus: 1},
			want:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, blocked := checkVacuousGoalProof(tc.goalText, tc.reason, tc.kind, tc.counts)
			if blocked != tc.want {
				t.Fatalf("blocked=%v want %v (msg=%q)", blocked, tc.want, msg)
			}
		})
	}
}

func TestExtractLootSkipsSyntheticRejectedProbeTokens(t *testing.T) {
	// Rejected 401 probe with synthetic Bearer token must NOT become session loot.
	loot := ExtractLootFromLoginResponse(
		"batch_probe",
		`{"url":"https://api.example.com/v1/me","headers":{"Authorization":"Bearer bogusprobe_999888777"}}`,
		`{"status":401,"body":"{\"error\":\"UNAUTHENTICATED\"}"}`,
		nil,
	)
	if len(loot) != 0 {
		t.Fatalf("expected rejected 401 synthetic probe token to be skipped, got %+v", loot)
	}
}
