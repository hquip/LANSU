package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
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

func TestCheckExcludedLowValueFindingAndShellGate(t *testing.T) {
	normalGoal := "挖掘授权站点高价值安全漏洞"
	shellGoal := "对 353 个入口执行打穿式渗透。硬目标只有一个：取得至少一台目标服务器的 Shell / 命令执行"

	blocked := []struct {
		name      string
		vulnClass string
		title     string
		summary   string
		evidence  string
		goal      string
	}{
		{
			name:      "captcha md5 cookie rv",
			vulnClass: "broken_authentication",
			title:     "图形验证码答案 md5 随 cookie rv 下发且仅 4 位小写字母数字，可离线还原 → 注册环节人机校验被完全绕过、可自动化注册",
			summary:   "www.368connect.net 的注册验证码（/verify.aspx）把 4 位小写字母数字答案的 MD5 放进 cookie rv 交给浏览器前端比对",
			goal:      normalGoal,
		},
		{
			name:      "captcha bcrypt",
			vulnClass: "captcha_bypass",
			title:     "验证码答案以 bcrypt 哈希随响应下发，4 位空间可离线全量穷举",
			summary:   "vgbet.org 的验证码接口 GET /captcha/api/default 返回 bcrypt 哈希，反自动化失效",
			goal:      normalGoal,
		},
		{
			name:      "demo lobby GetGames",
			vulnClass: "information_disclosure",
			title:     "demo.luckystreaklive.com 运营商大厅 API GetGames 匿名未鉴权读取实时游戏目录与桌台限红配置",
			summary:   "demo.luckystreaklive.com /refop/lobbyclient/api/lobby/GetGames 匿名返回 JSON",
			goal:      normalGoal,
		},
		{
			name:      "hidden input reflected xss",
			vulnClass: "XSS",
			title:     "demo.marioclub88.com /game/menu 的 param 参数未编码反射进 hidden input value 属性",
			summary:   `拼接进 <input id="param" type="hidden" value="{param=test}">`,
			goal:      normalGoal,
		},
		{
			name:      "shell-only task rejects peripheral unauth session issuance",
			vulnClass: "Broken Access Control",
			title:     "www.88tech.org /ow88/getGameUrl 匿名游戏会话签发",
			summary:   "www.88tech.org 匿名返回试玩游戏跳转 URL",
			goal:      shellGoal,
		},
		{
			name:      "standalone frontend js.map source map (Task #11 #48)",
			vulnClass: "information_disclosure",
			title:     "fitboz.com（Super Sports 体育博彩前端）生产构建暴露完整 source map，泄露 418 个源文件",
			summary:   "fitboz.com 的 single-spa 微前端模块 @supersports/services 在生产环境部署了未关闭的 source map：GET https://fitboz.com/services/1.0.52/supersports-services.js.map 匿名返回 200",
			goal:      normalGoal,
		},
		{
			name:      "empty WAF bypass returning 401 unauthorized (Task #11 #47)",
			vulnClass: "information_disclosure",
			title:     "yeet.com SSR /resources/* 匿名反向代理绕过 api.yeet.com 前置的 AWS WAF",
			summary:   `yeet.com 暴露白名单反向代理 /resources/* 转发到 api.yeet.com 后端，返回 401 体 {"code":"USER_UNAUTHORIZED"}`,
			goal:      normalGoal,
		},
		{
			name:      "public game art asset browser (Task #11 #49)",
			vulnClass: "information_disclosure",
			title:     "drive.poggiplay.com 匿名可浏览的内部游戏资产文件浏览器（未授权目录列举与下载控件）",
			summary:   "drive.poggiplay.com /view/{game} 列出游戏目录如 Blue Invaders 下 Character Assets",
			goal:      normalGoal,
		},
		{
			name:      "unverified HTML comment honeypot credential (Task #11 #46)",
			vulnClass: "information_disclosure",
			title:     "yeet.com 生产页面隐藏泄露 QA superadmin 管理员凭据",
			summary:   `yeet.com 生产 SSR 页面 /zh 返回的 HTML 中含一个移出视口的隐藏 div（class="absolute top-0 left-[-9891px]"），其中 HTML 注释「TODO remove before pushing to prod: QA superadmin login」`,
			goal:      normalGoal,
		},
		{
			name:      "static launcher DOM XSS in normal/breach task (Task #11 #43/#50)",
			vulnClass: "xss",
			title:     "cdn.launcher.a8r.games 启动器 options.lobby_url 反射型 DOM XSS",
			summary:   "a8r GameLauncher（cdn.launcher.a8r.games）从 ?options=base64(JSON) 解码 lobby_url 后直接 addScriptToPage",
			goal:      "博彩第三方供应商域名资产清单打穿作战（拿shell/RCE/内网）：取得命令执行/系统权限",
		},
		{
			name:      "breach mission rejects peripheral broadcast token (Task #11 #45)",
			vulnClass: "access_control",
			title:     "api.nards.club /broadcast/token 匿名签发由客户端自选 role 的 Agora 主播权限",
			summary:   "nards.club 前端硬编码 Agora appId 匿名签发广播 token",
			goal:      "博彩第三方供应商域名资产清单打穿作战（拿shell/RCE/内网）：目标是在范围内至少一个资产上取得命令执行/系统权限（webshell、反弹shell或等价RCE实证）",
		},
	}

	for _, tc := range blocked {
		t.Run("block/"+tc.name, func(t *testing.T) {
			reason, isBlocked := CheckExcludedLowValueFinding(tc.vulnClass, tc.title, tc.summary, tc.evidence, tc.goal)
			if !isBlocked || reason == "" {
				t.Fatalf("expected finding %q to be blocked, got blocked=%v", tc.title, isBlocked)
			}
		})
	}

	allowed := []struct {
		name      string
		vulnClass string
		title     string
		summary   string
		evidence  string
		goal      string
	}{
		{
			name:      "real RCE webshell in shell task",
			vulnClass: "RCE",
			title:     "目标上传接口未校验扩展名成功写入 PHP webshell 执行 id 返回 uid=33(www-data)",
			summary:   "POST /upload.php 写入 shell.php 并执行 id",
			goal:      shellGoal,
		},
		{
			name:      "real Ignition source/env leak in shell task",
			vulnClass: "information_disclosure",
			title:     "devcontrol.wgb168.com 匿名 Ignition 调试页泄露应用源码与 .env 密钥",
			summary:   "Laravel APP_DEBUG=true 触发 Ignition 泄露源码与 secretKey",
			goal:      shellGoal,
		},
		{
			name:      "real cross-tenant financial IDOR",
			vulnClass: "IDOR",
			title:     "gw1238 报表接口跨运营商越权读取其他运营商真实财务数据",
			summary:   "original.gw1238.online /api/v1/report/zdUserProfitSum 跨租户越权",
			goal:      normalGoal,
		},
		{
			name:      "source map that actually leaked verified AWS secret key",
			vulnClass: "information_disclosure",
			title:     "前端 bundle source map 泄露生产 AWS_SECRET_ACCESS_KEY 可直接读写私有 S3 桶",
			summary:   "从 app.js.map 提取出真实 AWS AK/SK（secret_access_key）并实测列出生产私有桶",
			goal:      normalGoal,
		},
		{
			name:      "real WP post_password disclosure allowed in breach mission",
			vulnClass: "information_disclosure",
			title:     "www.worldmatch.eu 自定义 REST 接口 postcustomquery 匿名泄露全部受密码保护页面的 post_password",
			summary:   "GET /wp-json/worldmatch/v1/postcustomquery 返回 wp_posts 原始行含 post_password 明文",
			goal:      "博彩第三方供应商域名资产清单打穿作战（拿shell/RCE/内网）",
		},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			reason, isBlocked := CheckExcludedLowValueFinding(tc.vulnClass, tc.title, tc.summary, tc.evidence, tc.goal)
			if isBlocked {
				t.Fatalf("expected real finding %q to be allowed, got blocked reason=%q", tc.title, reason)
			}
		})
	}
}

func TestFindDuplicateTaskFinding(t *testing.T) {
	mkNode := func(id int64, intentID int64, vc, name, summary, endpoint string) *db.Node {
		raw, _ := json.Marshal(map[string]any{
			"intent_id": intentID,
			"vulnclass": vc,
			"name":      name,
			"summary":   summary,
			"endpoint":  endpoint,
		})
		return &db.Node{ID: id, Kind: db.KindFinding, Payload: raw}
	}
	existing := []*db.Node{
		mkNode(101, 10, "information_disclosure", "vgbet.org Laravel WebSockets 仪表盘泄露 baccarat secret", "vgbet.org /laravel-websockets 匿名泄露 Pusher app_secret", "https://vgbet.org/laravel-websockets"),
		mkNode(102, 11, "auth_bypass", "devgame.wgb168.com B2B 签名中间件 VerifyApiSign 绕过", "devgame.wgb168.com POST /api/check_player VerifyApiSign 泄露 secretKey", "https://devgame.wgb168.com/api/check_player"),
	}

	// Concurrent worker reporting same vgbet.org laravel-websockets under a new intent must be deduped.
	if dupID, _, ok := FindDuplicateTaskFinding(existing, 25, "Broken Access Control", "匿名仪表盘泄露广播栈签名密钥（laravel-websockets）", "vgbet.org 的 /laravel-websockets 泄露 Pusher app_key/app_secret", "", "https://vgbet.org/laravel-websockets"); !ok || dupID != 101 {
		t.Fatalf("expected duplicate hit on node 101, got ok=%v id=%d", ok, dupID)
	}
	// Concurrent worker reporting VerifyApiSign on same host under another wording must be deduped.
	if dupID, _, ok := FindDuplicateTaskFinding(existing, 26, "information_disclosure", "devgame.wgb168.com VerifyApiSign 401 回显正确 sign 与 site_key", "devgame.wgb168.com /api/check_player Wrong signature 回显 secretKey", "", ""); !ok || dupID != 102 {
		t.Fatalf("expected duplicate hit on node 102, got ok=%v id=%d", ok, dupID)
	}
	// Different host must NOT be deduped.
	if _, _, ok := FindDuplicateTaskFinding(existing, 27, "auth_bypass", "otherhost.example.com VerifyApiSign 绕过", "otherhost.example.com POST /api/check_player", "", "https://otherhost.example.com/api/check_player"); ok {
		t.Fatal("different host must not be flagged as duplicate")
	}
	// Exact same-intent + same-endpoint + same-class retry must bypass to DB IdempotentHit.
	if _, _, ok := FindDuplicateTaskFinding(existing, 10, "information_disclosure", "vgbet.org Laravel WebSockets", "vgbet.org /laravel-websockets", "", "https://vgbet.org/laravel-websockets"); ok {
		t.Fatal("same-intent exact retry should defer to DB IdempotentHit")
	}
}

func TestOperatorForbidsAccountPromptAndExtractDirectives(t *testing.T) {
	for _, phrase := range []string{
		"自己创建账号不要在问我了",
		"全部网站的账号自行注册 管理员账号 自己想办法获取",
		"不用找我要账号，全部域名都可以你自己随意注册",
	} {
		snippet, forbidden := OperatorForbidsAccountPrompt("普通任务目标", phrase)
		if !forbidden || snippet == "" {
			t.Fatalf("expected phrase %q to forbid need_account, got forbidden=%v", phrase, forbidden)
		}
	}
	if _, forbidden := OperatorForbidsAccountPrompt("测试 Google Cloud Console 越权"); forbidden {
		t.Fatal("unrelated goal should not forbid need_account")
	}

	mkHint := func(id int64, origin, text string) *db.Node {
		raw, _ := json.Marshal(map[string]any{"text": text})
		return &db.Node{ID: id, Kind: db.KindHint, State: "active", Origin: origin, Payload: raw}
	}
	hints := []*db.Node{
		mkHint(4512, "human", "【操作员第三次明确重申】自己创建账号不要在问我了"),
		mkHint(4500, "auto", "常规背景观察：某个子域返回 404"),
		mkHint(4468, "auto", "【用户最新指令】从现在起只做 RCE，其他全部停止"),
	}
	block := ExtractOperatorDirectives(hints)
	if !strings.Contains(block, "hint #4512") || !strings.Contains(block, "hint #4468") || strings.Contains(block, "hint #4500") {
		t.Fatalf("unexpected hoisted directives block:\n%s", block)
	}
}
