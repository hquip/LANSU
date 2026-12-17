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
