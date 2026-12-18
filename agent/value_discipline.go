package agent

import (
	"regexp"
	"strings"
)

// lowValueVulnExclusionBlock is code-owned, non-editable hunting discipline
// aligned with research-workflow/references/library/rules/cors-vuln-report-priority.md,
// src-value-hunting.md, and report/SKILL.md. Because it is appended at runtime
// (like opsecPromptBlock / artifactSpec), existing DB-stored agent prompts
// inherit it immediately without overwriting operator edits.
const lowValueVulnExclusionBlock = `

【高价值挖洞纪律与垃圾漏洞禁挖清单（硬约束，遵循 cors-vuln-report-priority.md / src-value-hunting.md）】
1. **永久禁挖清单**（除非用户当次任务目标明确点名要求测试其中某项，否则**禁止规划意图、禁止探测验证、禁止写入提示、禁止上报漏洞**）：
   - **CORS 错配 / ACAO 反射 / 跨源凭据放行**：永久不挖（CORS = 不挖，无论是否返回 Access-Control-Allow-Credentials: true，不把 CORS 当常规测项或批量筛查项）。
   - **安全响应头缺失类**：缺失 HSTS（Strict-Transport-Security）、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Permissions-Policy，以及孤立 Cookie 缺少 HttpOnly/Secure/SameSite 属性。
   - **点击劫持（Clickjacking / UI Redressing）**。
   - **无利用链的孤立开放重定向（Open Redirect）**：仅在能直接串联 OAuth/SSO redirect_uri 窃取 code/token 或 SSRF 跳转链时作为链路上游利用，不单独刷开放重定向洞。
   - **低质配置与信息噪声**：OPTIONS/TRACE 方法开启、TLS/SSL 弱加密套件、仅版本号/Server Banner/框架指纹暴露、普通 robots.txt/公开前端配置/可发布客户端公钥（如 pk_live_）、无私密凭据或越界效果的普通 500 报错回显。
   - **无真实越界危害的弱信号**：仅影响自身的 Self-XSS、登录/注销或无核心状态变更的泛 CSRF、仅少量请求未触发限流/短码空间推测（无真实越界实证）、纯存储不解析的普通文件上传、正常公开只读接口 200。
   - **SQL 注入禁令**：禁止使用 OR 系恒真（OR 1=1 等）、双竖线 || 拼接以及任何 DDL/DML 写库语句。
2. **精力聚焦真高价值面**：
   - 优先打：**越权/IDOR（跨用户/跨租户/权限提升）、未授权敏感业务读/写、认证接管（ATO/OAuth/SSO/重置/换绑）、注入（SQLi/SSTI/命令注入/RCE/反序列化）、有实际内网/元数据读取或官方靶场实证的 SSRF、可跨用户触发的 Stored/DOM XSS、核心业务逻辑/资金/状态机/并发竞态、真实私密凭据/源码泄露**。
   - **冷门口优先**：优先下探冷门/边缘/内部/签票/导出/回调/管理接口，避免在主流程标准只读口或垃圾低危项上消耗步数。
3. **未授权先打透 → 需要登录主动推送要账号（不干等）**：
   - 先充分挖掘未授权/公开面（公开 API、JS Bundle 隐藏接口与源码 sink、认证/OAuth 链、边缘子域、未授权读写、SSRF/RCE 入口）。
   - 当某一产品线未授权面已测完、且发现高价值登录后业务功能（越权/IDOR、计费/状态机/权限管理）但 auth_list_identities 暂无可用账号，或遇到验证码/人机/人工决策阻塞时，**主动调用 notify_operator(kind="need_account"|"blocked"|"need_decision")** 经系统推送通道提醒操作员（写明目标 URL、功能点和所需账号角色，绝不夹带明文凭据）。
   - **发完提醒不要原地干等或停机**：立即切往其它未测未登录面或用 discover_assets 扩新产品线继续挖；后续轮次一旦 auth_list_identities 出现用户补录的已验证身份，立即自动切回深入测试登录后业务越权与逻辑漏洞。`

var (
	reIntentCORS = regexp.MustCompile(`(?i)(?:\bcors\b|access-control-allow-origin|\bacao\b|跨[域源]资源共享|跨[域源].{0,6}(?:错配|配置|反射|漏洞|凭据|绕过))`)
	reIntentNoCORSOnly = regexp.MustCompile(`(?i)\bno-cors\b`)

	reIntentMissingHeaders = regexp.MustCompile(`(?i)(?:\bhsts\b|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|安全(?:响应)?头缺失|响应头缺失|缺失.{0,12}(?:hsts|csp|x-frame-options|安全头|httponly|samesite|secure)|cookie.{0,10}(?:缺少|缺失|未设).{0,10}(?:httponly|secure|samesite))`)
	reIntentClickjacking   = regexp.MustCompile(`(?i)(?:clickjacking|点击劫持|ui\s*redressing|iframe\s*嵌套劫持)`)
	reIntentOpenRedirect   = regexp.MustCompile(`(?i)(?:open[\s_-]?redirect|开放重定向|任意(?:url)?跳转|url\s*跳转)`)
	reIntentMethodBanner   = regexp.MustCompile(`(?i)(?:http\s*(?:options|trace)\s*(?:方法|启用|开启)|(?:options|trace)\s*方法(?:开启|暴露|检测)|server\s*banner|版本号暴露|弱加密套件|tls\s*弱算法|ssl\s*低版本)`)
	reIntentSelfXSS        = regexp.MustCompile(`(?i)(?:self[\s_-]?xss|自反型?\s*xss)`)
	reIntentTrivialCSRF    = regexp.MustCompile(`(?i)(?:(?:登录|注销|登出|退出|login|logout)\s*csrf)`)

	// High-impact chain markers: if an intent uses e.g. open redirect or CSP
	// strictly as a step in an OAuth ATO / SSRF / Stored-XSS chain, allow it.
	reIntentHighImpactChain = regexp.MustCompile(`(?i)(?:oauth|oidc|sso|redirect_uri|授权码|ssrf|sqli|sql\s*注入|rce|命令执行|代码执行|ssti|xxe|反序列化|idor|越权|提权|账号接管|账户接管|\bato\b|stored\s*xss|存储型\s*xss|dom\s*xss|文件上传|路径穿越|逻辑漏洞|竞态|改价|资金|凭据泄露|密钥泄露|ak/sk|源码泄露)`)

	// Vacuous-completion detection: prevents Planner from closing a vulnerability-
	// hunting or per-finding conditional goal using a routine fact / coverage doc
	// when verifiedFindings == 0 ("empty set satisfies for-all findings"), OR
	// closing a high-value vulnerability goal with only low-severity findings.
	reVacuousGoalText   = regexp.MustCompile(`(?i)(?:每条(?:确认)?漏洞|每条发现|for\s+each.{0,16}finding|若(?:本轮)?未发现.{0,12}漏洞|无确认漏洞.{0,12}(?:清单|交付)|发现并证实.{0,12}漏洞|产出可提交.{0,12}漏洞|挖掘.{0,12}高价值漏洞)`)
	reVacuousReason     = regexp.MustCompile(`(?i)(?:findings_total\s*=\s*0|0\s*条.{0,8}漏洞|无(?:任何)?(?:确认|已验证|可确认)?漏洞|条件前置为空集|前提为空集|空集故不存在|list_findings\s*(?:=|返回)\s*(?:\[\]|空)|未发现(?:任何)?(?:可确认)?漏洞|无确认漏洞情形)`)
	reHighValueVulnGoal = regexp.MustCompile(`(?i)(?:高价值.{0,10}漏洞|高危|严重漏洞|critical\s*漏洞|high\s*漏洞)`)
	reExplicitVulnQuota = regexp.MustCompile(`(?:至少|不少于)\s*(\d+)\s*(?:个|条).{0,12}(?:确认|已证实|高价值|高危|有效)?漏洞`)
)

// VerifiedFindingCounts summarizes verified findings by severity for prove_goal
// quality gating.
type VerifiedFindingCounts struct {
	Total      int
	MediumPlus int // medium, high, critical
	HighPlus   int // high, critical
}

// checkVacuousGoalProof blocks Planner from closing vulnerability-hunting or
// per-finding conditional goals prematurely:
//  1. 0 verified findings + plain fact with vacuous/empty-set reasoning or vuln goal.
//  2. Explicit high-value/high-severity vuln goal when ALL verified findings are low/info.
//  3. Explicit numeric finding quota ("至少 N 个/条漏洞") not yet reached.
func checkVacuousGoalProof(goalText, reason, evidenceKind string, counts VerifiedFindingCounts) (string, bool) {
	gt := strings.TrimSpace(goalText)
	rs := strings.TrimSpace(reason)
	if counts.Total == 0 && evidenceKind == "fact" {
		if reVacuousReason.MatchString(rs) || reVacuousGoalText.MatchString(gt) {
			return "禁止以「0 漏洞 / 空集前提满足」或覆盖清单文档 fact 标记漏洞目标达成（goal_met）：当前尚无已通过独立验证的漏洞。请继续派发新意图深挖未触达的产品线/冷门接口/JS 源码/业务链；如确实无法继续推进，应等待超时收尾或人工暂停，不得伪造目标达成。", true
		}
	}
	if reHighValueVulnGoal.MatchString(gt) && counts.Total > 0 && counts.MediumPlus == 0 {
		return "禁止仅凭 low 级低危发现关闭「高价值漏洞」目标（goal_met）：当前已证实漏洞均为 low 级（尚无 medium/high/critical 级高价值漏洞）。请继续深挖升级现有线索的危害边界或拓展其他高价值攻击面，不要拿低危加阴性面凑数收尾。", true
	}
	if m := reExplicitVulnQuota.FindStringSubmatch(gt); len(m) == 2 {
		want := 0
		for _, ch := range m[1] {
			want = want*10 + int(ch-'0')
		}
		if want > 1 && counts.Total < want {
			return "尚未达到目标要求的漏洞数量门槛（已证实 " + m[1] + " 条中的部分，当前不足），禁止提前标记目标达成（goal_met）；请继续派发新意图深挖。", true
		}
	}
	return "", false
}

// checkExcludedLowValueIntent returns a non-empty rejection reason when an
// automated Planner intent targets a permanently excluded garbage/low-value
// vulnerability class (CORS, missing HSTS/security headers, clickjacking,
// standalone open redirect, OPTIONS/TRACE/banner noise, Self-XSS, login/logout
// CSRF) that was NOT explicitly requested by the operator in the task goal.
func checkExcludedLowValueIntent(summary, hypothesis, taskGoal string) (string, bool) {
	head := strings.TrimSpace(summary)
	if head == "" {
		return "", false
	}
	goal := strings.TrimSpace(taskGoal)
	// Strip no-cors tokens before testing for CORS so HTTP smuggling tests that
	// merely mention fetch({mode:'no-cors'}) are never false-positived.
	headClean := reIntentNoCORSOnly.ReplaceAllString(head, "")
	goalClean := reIntentNoCORSOnly.ReplaceAllString(goal, "")

	// 1. CORS = permanently excluded unless the task goal explicitly asks for CORS.
	if reIntentCORS.MatchString(headClean) && !reIntentCORS.MatchString(goalClean) {
		return "已拦截禁挖意图（CORS）：按规则 cors-vuln-report-priority.md / src-value-hunting.md，CORS 永久不挖，请转向越权/IDOR、未授权敏感读写、认证接管、注入/SSRF/RCE/XSS 或业务逻辑等高价值方向", true
	}

	// If the intent clearly describes a high-impact chain (e.g., OAuth redirect_uri
	// takeover, SSRF redirect chain, CSP bypass -> Stored XSS), allow it.
	combined := head + "\n" + strings.TrimSpace(hypothesis)
	hasHighImpact := reIntentHighImpactChain.MatchString(combined)

	if reIntentMissingHeaders.MatchString(head) && !reIntentMissingHeaders.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（安全响应头/HSTS/Cookie属性缺失）：此类配置项在 SRC 中通常不收或无效，请转向高价值业务与服务端漏洞", true
	}
	if reIntentClickjacking.MatchString(head) && !reIntentClickjacking.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（点击劫持/Clickjacking）：常规 SRC 不收，请转向高价值业务与服务端漏洞", true
	}
	if reIntentOpenRedirect.MatchString(head) && !reIntentOpenRedirect.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（孤立开放重定向）：无 OAuth/SSO 窃取凭据或 SSRF 利用链的孤立开放重定向不单独挖掘，请转向高价值方向或明确利用链", true
	}
	if reIntentMethodBanner.MatchString(head) && !reIntentMethodBanner.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（OPTIONS/TRACE/版本号Banner/弱TLS套件）：纯配置噪声不值得消耗步数，请转向高价值方向", true
	}
	if reIntentSelfXSS.MatchString(head) && !reIntentSelfXSS.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（Self-XSS）：仅影响自身无跨用户触发链，请转向跨用户 Stored/DOM XSS 或其他高价值方向", true
	}
	if reIntentTrivialCSRF.MatchString(head) && !reIntentTrivialCSRF.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（登录/注销 CSRF）：无核心状态篡改危害，请转向高价值业务/权限漏洞", true
	}
	return "", false
}
