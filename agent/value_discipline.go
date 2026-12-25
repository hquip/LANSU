package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"lansu/db"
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
   - **图形验证码弱实现 / 人机校验绕过 / 防刷类（CAPTCHA Bypass）**：如 4 位验证码 MD5/bcrypt 哈希随 Cookie/响应下发可离线穷举、客户端比对验证码、登录/注册未校验验证码导致可自动化注册/刷接口——**禁止单独上报为漏洞**（若能用来突破登录去打后续高危漏洞，仅作内部跳板写 ` + "`record_fact`" + ` 即可，绝不调 ` + "`report_finding`" + ` 刷垃圾洞）。
   - **公开 Demo / 试玩站本身的功能接口**：` + "`demo.*`" + ` 演示站公开试玩大厅目录（如 GetGames/限红展示）、匿名试玩启动接口（getGameUrl/demo launch），属于公开试玩功能而非安全漏洞，禁止当越权或信息泄露上报。
   - **孤立前端 SourceMap / 静态资源噪声**：仅生产环境暴露前端 ` + "`.js.map`" + ` / webpack bundle 源码映射，未从中提取出真实服务端密钥（AK/SK、数据库口令、签名密钥）或打出后端未授权/注入漏洞的，**禁止报为高危或独立漏洞**（只记 ` + "`record_fact`" + ` 供后续分析接口）。
   - **空 WAF 绕过（后端仍 401/403）**：仅绕过前置 WAF/CDN 触达后端接口但仍返回 ` + "`401 Unauthorized`" + ` / ` + "`403 Forbidden`" + `、未取得任何越权数据或写入效果的，属于中间跳板，只写 ` + "`record_fact`" + ` 禁止调 ` + "`report_finding`" + `。
   - **未验证登录的页面注释/隐藏 div 假凭据**：HTML 注释（如 ` + "`TODO remove before prod`" + `）或移出视口隐藏元素中的账号口令极易为前端蜜罐或废弃占位符；**必须实测登录成功拿到真实后台会话后**才可上报，未验证前只写 ` + "`record_fact`" + `。
   - **公开静态文件/游戏美术素材浏览 & 无登录态静态壳启动器 XSS**：公开宣传/游戏角色素材目录浏览，以及无主站登录态的 CDN/S3 静态游戏启动器外壳（` + "`exit_url`/`lobby_url`" + `）DOM XSS，不作为高危或打穿成果上报。
   - **安全响应头缺失类**：缺失 HSTS（Strict-Transport-Security）、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Permissions-Policy，以及孤立 Cookie 缺少 HttpOnly/Secure/SameSite 属性。
   - **点击劫持（Clickjacking / UI Redressing）**。
   - **无利用链的孤立开放重定向（Open Redirect）**：仅在能直接串联 OAuth/SSO redirect_uri 窃取 code/token 或 SSRF 跳转链时作为链路上游利用，不单独刷开放重定向洞。
   - **低质配置与信息噪声**：OPTIONS/TRACE 方法开启、TLS/SSL 弱加密套件、仅版本号/Server Banner/框架指纹暴露、普通 robots.txt/公开前端配置/可发布客户端公钥（如 pk_live_）、无私密凭据或越界效果的普通 500 报错回显。
   - **无真实越界危害的弱信号**：仅影响自身的 Self-XSS、<input type="hidden"> 等不可自动触发的静态属性反射、登录/注销或无核心状态变更的泛 CSRF、仅少量请求未触发限流/短码空间推测（无真实越界实证）、纯存储不解析的普通文件上传、正常公开只读接口 200。
   - **SQL 注入禁令**：禁止使用 OR 系恒真（OR 1=1 等）、双竖线 || 拼接以及任何 DDL/DML 写库语句。
2. **精力聚焦真高价值面 & 目标对齐**：
   - 优先打：**越权/IDOR（跨用户/跨租户/权限提升）、未授权敏感业务读/写、认证接管（ATO/OAuth/SSO/重置/换绑）、注入（SQLi/SSTI/命令注入/RCE/反序列化）、有实际内网/元数据读取或官方靶场实证的 SSRF、可跨用户触发的 Stored/DOM XSS、核心业务逻辑/资金/状态机/并发竞态、真实私密凭据/源码泄露**。
   - **打穿/拿 Shell 任务硬约束**：若任务目标或操作员指令明确要求「拿 Shell / RCE / 命令执行 / 打穿服务器」，外围非 RCE/非高危凭据类线索一律只写 ` + "`record_fact`" + `，不要调 ` + "`report_finding`" + ` 刷屏；同一主机同一接口/同类根因严禁重复上报多条漏洞。
   - **冷门口优先**：优先下探冷门/边缘/内部/签票/导出/回调/管理接口，避免在主流程标准只读口或垃圾低危项上消耗步数。
3. **测试账号获取顺序（优先自行注册，严禁无视操作员指令反复要账号）**：
   - **最高优先级遵守【操作员强制指令】**：若操作员在目标或提示中已说明「自行注册 / 自己创建账号 / 不要再问我 / 管理员账号自己想办法」，**严禁再调用 ` + "`notify_operator(kind=\"need_account\")`" + `**。
   - **默认优先自行注册**：目标站存在公开注册/试玩/自建租户入口时，直接自行注册测试账号并复用，不打扰操作员；无注册入口的管理后台优先通过弱口令/认证绕过/SQLi/源码与密钥泄露等攻击面推进，或转向其它高价值面。
   - 仅当目标确实关闭公开注册、该入口价值极高且**操作员未禁止要账号**时，才可调用 ` + "`notify_operator(kind=\"need_account\")`" + ` 推送一次提醒（发完立刻切往其他未登录面，不原地干等）。`

var (
	reIntentCORS       = regexp.MustCompile(`(?i)(?:\bcors\b|access-control-allow-origin|\bacao\b|跨[域源]资源共享|跨[域源].{0,6}(?:错配|配置|反射|漏洞|凭据|绕过))`)
	reIntentNoCORSOnly = regexp.MustCompile(`(?i)\bno-cors\b`)

	reIntentMissingHeaders = regexp.MustCompile(`(?i)(?:\bhsts\b|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|安全(?:响应)?头缺失|响应头缺失|缺失.{0,12}(?:hsts|csp|x-frame-options|安全头|httponly|samesite|secure)|cookie.{0,10}(?:缺少|缺失|未设).{0,10}(?:httponly|secure|samesite))`)
	reIntentClickjacking   = regexp.MustCompile(`(?i)(?:clickjacking|点击劫持|ui\s*redressing|iframe\s*嵌套劫持)`)
	reIntentOpenRedirect   = regexp.MustCompile(`(?i)(?:open[\s_-]?redirect|开放重定向|任意(?:url)?跳转|url\s*跳转)`)
	reIntentMethodBanner   = regexp.MustCompile(`(?i)(?:http\s*(?:options|trace)\s*(?:方法|启用|开启)|(?:options|trace)\s*方法(?:开启|暴露|检测)|server\s*banner|版本号暴露|弱加密套件|tls\s*弱算法|ssl\s*低版本)`)
	reIntentSelfXSS        = regexp.MustCompile(`(?i)(?:self[\s_-]?xss|自反型?\s*xss)`)
	reIntentTrivialCSRF    = regexp.MustCompile(`(?i)(?:(?:登录|注销|登出|退出|login|logout)\s*csrf)`)

	// New garbage classes observed in real production hunts (Task #8):
	// 1. Standalone CAPTCHA / anti-bot bypass (e.g. md5/bcrypt hash in cookie/JSON, unvalidated VerifyCode, automated registration).
	reIntentCaptcha = regexp.MustCompile(`(?i)(?:captcha[\s_-]*bypass|图形验证码.{0,18}(?:绕过|穷举|爆破|破解|md5|bcrypt|哈希|弱|未校验|不校验|失效)|验证码.{0,18}(?:离线还原|离线穷举|全量穷举|md5|bcrypt|不校验|未校验|随\s*cookie|放进\s*cookie|反自动化失效)|人机(?:校验|验证|门槛).{0,12}(?:绕过|失效|无效)|可自动化注册)`)
	// 2. Public demo / trial game lobby read-only endpoints (demo.* GetGames / demo launch).
	reIntentDemoPublic = regexp.MustCompile(`(?i)(?:(?:demo\.[a-z0-9.-]+|演示站|试玩启动|演示大厅)[^。\n]{0,60}(?:getgames|游戏目录|大厅\s*api|试玩启动|试玩会话|匿名游戏会话|getgameurl|限红配置))`)
	// 3. Reflected value inside <input type="hidden"> without real executable XSS trigger.
	reIntentHiddenInputXSS = regexp.MustCompile(`(?i)(?:(?:hidden\s*input|type\s*=\s*["']?hidden["']?|隐藏字段).{0,45}(?:反射|xss)|(?:反射|xss).{0,45}(?:hidden\s*input|type\s*=\s*["']?hidden["']?|隐藏字段))`)

	// Additional low-value / false-positive classes observed in real production hunts (Task #11):
	// 4. Standalone frontend JS SourceMap (.js.map / webpack source map) without leaked server secrets or backend exploit.
	reFindingSourceMap = regexp.MustCompile(`(?i)(?:\.js\.map\b|source[\s_-]*map|sourcemap|源码映射|微前端.{0,24}source[\s_-]*map|webpack.{0,24}map)`)
	reFindingVerifiedServerSecret = regexp.MustCompile(`(?i)(?:\bak/sk\b|secret_access_key|aws_secret|app_secret|secretkey|db_password|mysql://|postgres(?:ql)?://|redis://|mongodb://|-----begin\s+(?:rsa|ec|openssh|private)\s+key|jwt_secret|signing_key|verifyapisign|\brce\b|命令执行|sql\s*注入|\bsqli\b|\bssrf\b|任意文件读|任意文件上传|跨租户越权|跨账号越权|\bidor\b)`)
	// 5. Empty WAF/CDN bypass where backend still rejects with 401/403 Unauthorized.
	reFindingWAFBypass = regexp.MustCompile(`(?i)(?:绕过.{0,24}(?:aws\s*)?waf|waf\s*绕过|反向代理绕过|白名单反向代理|bypass.{0,20}waf)`)
	reFindingStillUnauthorized = regexp.MustCompile(`(?i)(?:user_unauthorized|unauthenticated|返回\s*401|401\s*体|401\s*unauthorized|403\s*forbidden)`)
	reFindingActualUnauthImpact = regexp.MustCompile(`(?i)(?:返回\s*200.{0,30}(?:敏感|用户|订单|密码|token|数据|管理)|未授权(?:读取|修改|删除|写入|创建|执行)|成功(?:读取|导出|篡改|接管|执行))`)
	// 6. Public game media / promotional asset browser (not internal source/secrets/PII).
	reFindingPublicAssetBrowser = regexp.MustCompile(`(?i)(?:游戏资产文件浏览器|character\s*assets|美术素材|游戏素材目录|宣传素材|公开静态资源浏览)`)
	// 7. HTML comment / off-screen hidden div honeypot credentials without verified login success.
	reFindingCommentHoneypotCred = regexp.MustCompile(`(?i)(?:html\s*注释.{0,40}(?:todo|superadmin|admin|凭据|口令|密码|login)|移出视口的隐藏\s*div|left-\[-\d+px\]|todo\s+remove\s+before\s+pushing\s+to\s+prod)`)
	reFindingVerifiedLogin = regexp.MustCompile(`(?i)(?:登录成功|成功登录|认证成功|已登录后台|进入管理后台|返回有效.{0,12}(?:session|token|jwt|cookie)|实测登录.{0,12}(?:200|成功))`)
	// 8. Static S3/CloudFront game-launcher shell DOM XSS without main-site session takeover.
	reFindingStaticLauncherXSS = regexp.MustCompile(`(?i)(?:(?:launch\.|cdn\.launcher|gamelauncher|axis\s*shell|游戏启动器|启动器|静态\s*react\s*外壳)[^。\n]{0,120}(?:dom\s*xss|反射型.{0,12}xss|exit_url|lobby_url|addscripttopage))`)
	reIntentStaticLauncherOnly = regexp.MustCompile(`(?i)(?:(?:launcher|launch\.|启动器家族|静态外壳|游戏启动器)[^。\n]{0,80}(?:客户端|dom\s*xss|exit_url|lobby_url|反射))`)
	// 9. Standalone public OpenAPI / Swagger API documentation endpoint returning 200 without unauthorized business exploit.
	reFindingOpenAPIDocOnly = regexp.MustCompile(`(?i)(?:(?:匿名可读|公开|未鉴权|暴露).{0,24}(?:openapi|swagger)|(?:openapi|swagger).{0,24}(?:文档|schema|spec|json|ui).{0,24}(?:暴露|可读|200|泄露))`)

	// High-impact chain markers: if an intent uses e.g. open redirect or CSP
	// strictly as a step in an OAuth ATO / SSRF / Stored-XSS chain, allow it.
	reIntentHighImpactChain = regexp.MustCompile(`(?i)(?:oauth|oidc|sso|redirect_uri|授权码|ssrf|sqli|sql\s*注入|rce|命令执行|代码执行|ssti|xxe|反序列化|idor|越权|提权|账号接管|账户接管|\bato\b|stored\s*xss|存储型\s*xss|dom\s*xss|文件上传|路径穿越|逻辑漏洞|竞态|改价|资金|凭据泄露|密钥泄露|ak/sk|服务端源码泄露)`)

	// Operator self-registration / no-account-asking directives.
	reOperatorNoAccount = regexp.MustCompile(`(?i)(?:自行注册|自己注册|自己创建账号|自行创建账号|随意注册|不要(?:再)?(?:问|找)我(?:要账号|要)?|不用找我要账号|不得再因.{0,10}需要账号|不要再请示.{0,12}账号|管理员账号.{0,16}自己想办法|self[\s_-]*register|do\s+not\s+ask.{0,24}account)`)

	// Operator directives worth hoisting above large read-only hint JSON blobs.
	reOperatorDirectiveHint = regexp.MustCompile(`(?i)(?:操作员|用户最新指令|原话|自行注册|自己创建|不要再问|不要找我|不用找我|只做|只要\s*rce|目标收窄|硬性止损|最终授权|禁止再|强制指令|最高优先级)`)

	// Shell/RCE/Breach hard objective detector (from task goal or operator hints).
	reShellOnlyGoal = regexp.MustCompile(`(?i)(?:硬目标只有一个.{0,32}(?:shell|命令执行|rce)|只要\s*rce|只做.{0,24}(?:rce|shell|命令执行)|唯一算成果.{0,28}(?:命令执行|webshell|rce)|其它(?:漏洞类别|一律)(?:不再投入|不要)|打穿作战.{0,24}(?:shell|rce|内网)|拿\s*shell\s*/\s*rce|取得命令执行\s*/\s*系统权限|取得至少一台.{0,16}(?:shell|命令执行))`)

	// Findings allowed to pass under a strict Shell/RCE/Breach mission: RCE, webshell,
	// executable upload, SQLi, SSTI, deserialization, internal SSRF, server-side
	// config/secret/DB/admin takeover (excludes frontend .js.map & static launcher XSS).
	reFindingShellCapable = regexp.MustCompile(`(?i)(?:\brce\b|命令执行|代码执行|webshell|反弹\s*shell|任意文件上传|任意文件写|文件上传.{0,24}(?:php|jsp|aspx|shell|执行|写盘)|sql\s*注入|\bsqli\b|\bssti\b|模板注入|反序列化|\bxxe\b|\bssrf\b|路径穿越|任意文件读|\.env\b|服务端源码泄露|后端源码泄露|\.git/config|ignition|app_debug|secretkey|app_secret|签名密钥|ak/sk|secret_access_key|ssh\s*(?:私钥|登录|密码)|mysql|postgres|redis|mongodb|后台.{0,16}(?:接管|未授权|rce|登录成功|凭据|绕过)|跨运营商.{0,16}(?:财务|收益|越权)|生产钱包|verifyapisign|post_password)`)

	// Vacuous-completion detection: prevents Planner from closing a vulnerability-
	// hunting or per-finding conditional goal using a routine fact / coverage doc
	// when verifiedFindings == 0 ("empty set satisfies for-all findings"), OR
	// closing a high-value vulnerability goal with only low-severity findings.
	reVacuousGoalText   = regexp.MustCompile(`(?i)(?:每条(?:确认)?漏洞|每条发现|for\s+each.{0,16}finding|若(?:本轮)?未发现.{0,12}漏洞|无确认漏洞.{0,12}(?:清单|交付)|发现并证实.{0,12}漏洞|产出可提交.{0,12}漏洞|挖掘.{0,12}高价值漏洞)`)
	reVacuousReason     = regexp.MustCompile(`(?i)(?:findings_total\s*=\s*0|0\s*条.{0,8}漏洞|无(?:任何)?(?:确认|已验证|可确认)?漏洞|条件前置为空集|前提为空集|空集故不存在|list_findings\s*(?:=|返回)\s*(?:\[\]|空)|未发现(?:任何)?(?:可确认)?漏洞|无确认漏洞情形)`)
	reHighValueVulnGoal = regexp.MustCompile(`(?i)(?:高价值.{0,10}漏洞|高危|严重漏洞|critical\s*漏洞|high\s*漏洞)`)
	reExplicitVulnQuota = regexp.MustCompile(`(?:至少|不少于)\s*(\d+)\s*(?:个|条).{0,12}(?:确认|已证实|高价值|高危|有效)?漏洞`)

	reExtractURL = regexp.MustCompile(`(?i)https?://[a-z0-9.-]+(?::\d+)?(?:/[^\s"'<>）)】,，。]*)?`)
	reExtractDom = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+\.(?:com|net|org|io|app|online|live|dev|kg|cc|cn|co|ai|gg|tv|bet|vip|top|xyz|club|site|pro|info|biz|uk|jp|kr|sg|hk|tw|de|fr|eu|me|us|in|au|ca|cloud))\b`)
)

// OperatorForbidsAccountPrompt reports whether the task goal/description or any
// active operator hint explicitly tells agents to self-register / obtain accounts
// themselves and stop asking the operator for credentials.
func OperatorForbidsAccountPrompt(texts ...string) (string, bool) {
	for _, raw := range texts {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if loc := reOperatorNoAccount.FindStringIndex(s); loc != nil {
			start := loc[0] - 24
			if start < 0 {
				start = 0
			}
			end := loc[1] + 48
			if end > len(s) {
				end = len(s)
			}
			// Trim safely on UTF-8 rune boundaries by converting the slice after taking a window,
			// or simply slice on runes directly for clean Chinese snippets.
			runes := []rune(s)
			matched := reOperatorNoAccount.FindString(s)
			snippet := matched
			if len(runes) <= 90 {
				snippet = s
			} else if idx := strings.Index(s, matched); idx >= 0 {
				prefix := []rune(s[:idx])
				tail := []rune(s[idx:])
				pStart := len(prefix) - 12
				if pStart < 0 {
					pStart = 0
				}
				tEnd := 60
				if tEnd > len(tail) {
					tEnd = len(tail)
				}
				snippet = strings.TrimSpace(string(prefix[pStart:]) + string(tail[:tEnd]))
			}
			return snippet, true
		}
	}
	return "", false
}

// ExtractOperatorDirectives distills the most recent operator-authored or
// operator-relaid directives from active hint nodes so they can be hoisted into
// a top-priority section in Worker & Planner prompts (never drowned inside 50KB+
// read-only overview JSON).
func ExtractOperatorDirectives(hints []*db.Node) string {
	if len(hints) == 0 {
		return ""
	}
	const maxItems = 6
	const maxItemRunes = 360
	const maxTotalRunes = 1800

	var lines []string
	totalRunes := 0
	for _, h := range hints {
		if h == nil || (h.State != "" && h.State != "active") {
			continue
		}
		var p struct {
			Text   string `json:"text"`
			Author string `json:"author"`
		}
		if json.Unmarshal(h.Payload, &p) != nil {
			continue
		}
		text := strings.TrimSpace(p.Text)
		if text == "" {
			continue
		}
		isOp := strings.EqualFold(strings.TrimSpace(h.Origin), "human") ||
			strings.EqualFold(strings.TrimSpace(p.Author), "human") ||
			reOperatorDirectiveHint.MatchString(text)
		if !isOp {
			continue
		}
		// Collapse excessive blank lines while preserving key structure.
		compact := strings.Join(strings.Fields(text), " ")
		runes := []rune(compact)
		if len(runes) > maxItemRunes {
			compact = string(runes[:maxItemRunes]) + "…"
		}
		entry := fmt.Sprintf("- [hint #%d] %s", h.ID, compact)
		rLen := len([]rune(entry))
		if totalRunes+rLen > maxTotalRunes && len(lines) > 0 {
			break
		}
		lines = append(lines, entry)
		totalRunes += rLen
		if len(lines) >= maxItems {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n【操作员强制指令（最高优先级，覆盖默认策略与工具描述，禁止违背）】\n" +
		strings.Join(lines, "\n")
}

func operatorDirectivesBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	hints, err := ts.ListByKind(db.KindHint, 50)
	if err != nil || len(hints) == 0 {
		return ""
	}
	return ExtractOperatorDirectives(hints)
}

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
// vulnerability class (CORS, CAPTCHA bypass, public demo lobby, hidden-input
// reflected XSS, missing HSTS/security headers, clickjacking, standalone open
// redirect, OPTIONS/TRACE/banner noise, Self-XSS, login/logout CSRF) that was
// NOT explicitly requested by the operator in the task goal.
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

	if reIntentCaptcha.MatchString(combined) && !reIntentCaptcha.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（图形验证码弱哈希/人机校验绕过/防刷自动化注册）：纯验证码缺陷无越界数据或执行权危害，如需借此注册账号请直接注册并用 record_fact 记录，不要当独立漏洞挖掘", true
	}
	if reIntentDemoPublic.MatchString(combined) && !reIntentDemoPublic.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（公开 Demo/试玩站常规试玩大厅或游戏目录接口）：演示站本就面向匿名试玩，请转向生产/后台/注入/RCE/真实跨租户越权面", true
	}
	if reIntentHiddenInputXSS.MatchString(combined) && !reIntentHiddenInputXSS.MatchString(goal) && !hasHighImpact {
		return "已拦截低价值意图（hidden input 属性反射 XSS）：<input type=\"hidden\"> 无法自动触发常规事件处理器，请转向可实际跨用户执行的 Stored/DOM XSS 或服务端高危漏洞", true
	}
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
	if isStrictBreachMission(goal) && reIntentStaticLauncherOnly.MatchString(combined) && !reFindingShellCapable.MatchString(combined) {
		return "已拦截偏离打穿目标的意图（静态游戏启动器客户端 XSS/反射）：当前为服务端打穿/拿 Shell 任务，请聚焦管理后台、上传、注入、RCE、SSRF 或真实凭据接管", true
	}
	return "", false
}

func isStrictBreachMission(taskContext string) bool {
	if strings.TrimSpace(taskContext) == "" {
		return false
	}
	return reShellOnlyGoal.MatchString(taskContext) || DetectEngagementMode(taskContext) == EngagementModeBreach
}

// CheckExcludedLowValueFinding enforces hard quality gating at report_finding
// time so low-value/anti-bot/demo-site noise and off-mission peripheral findings
// cannot pollute the findings table even if discovered opportunistically during
// a valid intent.
func CheckExcludedLowValueFinding(vulnClass, name, summary, evidence, taskContext string) (string, bool) {
	head := strings.TrimSpace(vulnClass + "\n" + name + "\n" + summary)
	if head == "" {
		return "", false
	}
	full := head + "\n" + strings.TrimSpace(evidence)
	ctxClean := reIntentNoCORSOnly.ReplaceAllString(strings.TrimSpace(taskContext), "")
	headClean := reIntentNoCORSOnly.ReplaceAllString(head, "")

	if reIntentCORS.MatchString(headClean) && !reIntentCORS.MatchString(ctxClean) {
		return "已拦截垃圾漏洞上报（CORS）：按规则 CORS 永久不报，请改用 record_fact 记录观察并转向高价值漏洞", true
	}

	hasHighImpact := reIntentHighImpactChain.MatchString(head)
	if reIntentCaptcha.MatchString(head) && !reIntentCaptcha.MatchString(ctxClean) && !reFindingShellCapable.MatchString(head) {
		return "已拦截低价值垃圾洞上报（图形验证码弱哈希/未校验/可自动化注册）：纯人机校验/防刷缺陷无真实越界危害，禁止调用 report_finding 污染漏洞库；如需用作后续注册跳板请改用 record_fact 记录", true
	}
	if reIntentDemoPublic.MatchString(head) && !reIntentDemoPublic.MatchString(ctxClean) && !reFindingShellCapable.MatchString(head) {
		return "已拦截低价值垃圾洞上报（公开 Demo 演示站试玩目录/试玩启动接口）：演示站本身面向匿名试玩，不属于有效安全漏洞；请改用 record_fact 记录观察并转向生产或高危攻击面", true
	}
	if reIntentHiddenInputXSS.MatchString(full) && !reIntentHiddenInputXSS.MatchString(ctxClean) && !strings.Contains(strings.ToLower(full), "alert(") && !strings.Contains(strings.ToLower(full), "cookie") {
		return "已拦截低价值垃圾洞上报（hidden input 属性反射 XSS）：无真实可执行弹窗/窃取实证的隐藏字段反射禁止报为漏洞，请改用 record_fact 记录线索", true
	}
	if reIntentMissingHeaders.MatchString(head) && !reIntentMissingHeaders.MatchString(ctxClean) && !hasHighImpact {
		return "已拦截低价值垃圾洞上报（安全响应头/HSTS/Cookie属性缺失）：请改用 record_fact 记录并聚焦高价值服务端/业务漏洞", true
	}
	if reIntentClickjacking.MatchString(head) && !reIntentClickjacking.MatchString(ctxClean) && !hasHighImpact {
		return "已拦截低价值垃圾洞上报（点击劫持/Clickjacking）：请改用 record_fact 记录并聚焦高价值漏洞", true
	}
	if reIntentOpenRedirect.MatchString(head) && !reIntentOpenRedirect.MatchString(ctxClean) && !hasHighImpact {
		return "已拦截低价值垃圾洞上报（孤立开放重定向）：无 OAuth/SSRF 利用链的开放重定向禁止单独上报，请改用 record_fact 记录", true
	}
	if reIntentMethodBanner.MatchString(head) && !reIntentMethodBanner.MatchString(ctxClean) && !hasHighImpact {
		return "已拦截低价值垃圾洞上报（OPTIONS/TRACE/Banner/版本号）：请改用 record_fact 记录", true
	}
	if reIntentSelfXSS.MatchString(head) && !reIntentSelfXSS.MatchString(ctxClean) && !hasHighImpact {
		return "已拦截低价值垃圾洞上报（Self-XSS）：请改用 record_fact 记录", true
	}
	if reIntentTrivialCSRF.MatchString(head) && !reIntentTrivialCSRF.MatchString(ctxClean) && !hasHighImpact {
		return "已拦截低价值垃圾洞上报（登录/注销 CSRF）：请改用 record_fact 记录", true
	}
	if reFindingSourceMap.MatchString(head) && !reFindingSourceMap.MatchString(ctxClean) && !reFindingVerifiedServerSecret.MatchString(full) {
		return "已拦截低价值垃圾洞上报（孤立前端 .js.map SourceMap 暴露）：仅前端源码映射文件返回 200 不构成高危或独立漏洞。请先从中挖掘真实服务端密钥、未授权后端接口或业务越权，否则只用 record_fact 记录分析线索", true
	}
	if reFindingWAFBypass.MatchString(head) && reFindingStillUnauthorized.MatchString(full) && !reFindingActualUnauthImpact.MatchString(full) && !reFindingShellCapable.MatchString(head) {
		return "已拦截低价值垃圾洞上报（空 WAF 绕过 / 后端仍 401/403）：仅绕过前置 WAF 但后端未返回未授权业务数据或写操作，属于中间跳板而非最终漏洞。请改用 record_fact 记录并继续测试绕过后的真实后端漏洞", true
	}
	if reFindingPublicAssetBrowser.MatchString(head) && !reFindingVerifiedServerSecret.MatchString(full) {
		return "已拦截低价值垃圾洞上报（公开游戏素材/静态文件浏览器）：公开美术/宣传资源目录不含敏感用户数据或服务端凭据，请改用 record_fact 记录并转向高价值后端攻击面", true
	}
	if reFindingCommentHoneypotCred.MatchString(full) && !reFindingVerifiedLogin.MatchString(full) {
		return "已拦截未验证高风险假洞上报（HTML 注释/隐藏 div 中的疑似凭据或前端蜜罐）：未实测使用该凭据成功登录后台拿到真实会话前禁止调 report_finding。请先完成真实登录验证，若登录失败或为蜜罐请改用 record_fact/record_reflection 记录", true
	}
	if reFindingStaticLauncherXSS.MatchString(head) && !reFindingStaticLauncherXSS.MatchString(ctxClean) && (isStrictBreachMission(taskContext) || !reFindingVerifiedLogin.MatchString(full)) {
		return "已拦截低价值垃圾洞上报（无主站登录态的静态游戏启动器/CDN 外壳 DOM XSS）：独立静态启动器壳无法窃取主站核心会话或取得服务端权限，请改用 record_fact 记录并聚焦服务端或核心业务高价值漏洞", true
	}
	if reFindingOpenAPIDocOnly.MatchString(head) && !reFindingOpenAPIDocOnly.MatchString(ctxClean) && !reFindingVerifiedServerSecret.MatchString(full) && !reFindingActualUnauthImpact.MatchString(full) {
		return "已拦截低价值垃圾洞上报（公开 OpenAPI/Swagger 接口文档可读）：仅接口文档返回 200 不构成高价值漏洞，请先基于文档实测未授权敏感读写/越权/注入后再报，文档线索改用 record_fact 记录", true
	}

	// Mission-alignment gate: when task goal or operator hints explicitly set a
	// Breach / Shell / RCE / server-penetration mission, keep peripheral non-shell
	// findings (e.g. launcher XSS, minor info leaks, broadcast tokens) out of the
	// findings table.
	if isStrictBreachMission(taskContext) && !reFindingShellCapable.MatchString(full) {
		return "已拦截偏离任务目标的外围漏洞上报：当前任务目标/操作员指令明确聚焦「打穿 / 拿 Shell / RCE / 服务端突破」，该发现不具备命令执行、上传写盘、注入、内网 SSRF 或核心后台/凭据接管能力。请改用 record_fact 留作中间跳板线索，不要调 report_finding 刷屏", true
	}
	return "", false
}

func extractHostsFromText(text string) map[string]bool {
	out := map[string]bool{}
	for _, rawURL := range reExtractURL.FindAllString(text, 16) {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			out[strings.ToLower(u.Hostname())] = true
		}
	}
	for _, m := range reExtractDom.FindAllStringSubmatch(text, 16) {
		if len(m) > 1 {
			h := strings.ToLower(strings.TrimSpace(m[1]))
			if h != "" && !strings.HasSuffix(h, ".aspx") && !strings.HasSuffix(h, ".php") && !strings.HasSuffix(h, ".js") {
				out[h] = true
			}
		}
	}
	return out
}

func extractPathTokens(text string) map[string]bool {
	out := map[string]bool{}
	for _, rawURL := range reExtractURL.FindAllString(text, 12) {
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		p := strings.ToLower(strings.Trim(u.Path, "/"))
		if p == "" {
			continue
		}
		// Normalize numeric/hex ID segments so /items/123 and /items/456 match.
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			if len(seg) >= 1 && isNumericOrHexID(seg) {
				segs[i] = "{id}"
			}
		}
		norm := "/" + strings.Join(segs, "/")
		if len(norm) >= 4 {
			out[norm] = true
		}
	}
	return out
}

func isNumericOrHexID(s string) bool {
	if s == "" {
		return false
	}
	allDigits := true
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(s) >= 8 {
		hexish := true
		for _, r := range s {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || r == '-' || r == '_') {
				hexish = false
				break
			}
		}
		return hexish
	}
	return false
}

func canonicalFindingComponent(text string) string {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "verifyapisign") || strings.Contains(low, "wrong signature") || strings.Contains(low, "site_key") && strings.Contains(low, "check_player"):
		return "verify_api_sign"
	case strings.Contains(low, "laravel-websockets") || strings.Contains(low, "pusher") && strings.Contains(low, "websockets"):
		return "laravel_websockets"
	case strings.Contains(low, "_ignition") || strings.Contains(low, "ignition"):
		return "laravel_ignition"
	case strings.Contains(low, "/captcha") || strings.Contains(low, "verify.aspx") || reIntentCaptcha.MatchString(text):
		return "captcha"
	case strings.Contains(low, "/login/thirdparty"):
		return "thirdparty_login"
	case strings.Contains(low, "zduserprofitsum") || strings.Contains(low, "roommasterprofitsum"):
		return "gw_report_idor"
	case strings.Contains(low, "getgames"):
		return "lobby_getgames"
	case strings.Contains(low, "uploadfiles"):
		return "uploadfiles"
	default:
		return ""
	}
}

func charBigrams(s string) map[string]bool {
	out := map[string]bool{}
	var clean []rune
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r >= 0x4e00 {
			clean = append(clean, r)
		}
	}
	for i := 0; i+1 < len(clean); i++ {
		out[string(clean[i:i+2])] = true
	}
	return out
}

func bigramJaccard(a, b string) float64 {
	ga := charBigrams(a)
	gb := charBigrams(b)
	if len(ga) < 8 || len(gb) < 8 {
		return 0
	}
	inter := 0
	for k := range ga {
		if gb[k] {
			inter++
		}
	}
	union := len(ga) + len(gb) - inter
	if union <= 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func setsOverlap(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

// FindDuplicateTaskFinding detects cross-worker / differently-phrased duplicate
// findings on the same host & component/endpoint inside a single task so 3+
// concurrent workers cannot spam 2–8 copies of the exact same vulnerability.
// Exact same-intent retries with matching signature are skipped here so the DB's
// built-in IdempotentHit/CorrelationHit contract remains untouched.
func FindDuplicateTaskFinding(existing []*db.Node, currentIntentID int64, vulnClass, name, summary, evidence, endpoint string) (int64, string, bool) {
	if len(existing) == 0 {
		return 0, "", false
	}
	curText := strings.TrimSpace(name + "\n" + summary + "\n" + endpoint + "\n" + evidence)
	curTitle := strings.TrimSpace(name + " " + summary)
	curHosts := extractHostsFromText(curText)
	curPaths := extractPathTokens(curText)
	curComp := canonicalFindingComponent(curText)
	curClass := strings.ToLower(strings.TrimSpace(vulnClass))

	for _, n := range existing {
		if n == nil || strings.EqualFold(n.State, "dismissed") || strings.EqualFold(n.State, "superseded") {
			continue
		}
		var p struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Evidence  string `json:"evidence"`
			Endpoint  string `json:"endpoint"`
			IntentID  int64  `json:"intent_id"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		// Let exact same-intent + same-endpoint + same-class retries pass through to
		// RecordFinding's built-in IdempotentHit handler.
		if currentIntentID > 0 && p.IntentID == currentIntentID &&
			strings.EqualFold(strings.TrimSpace(p.VulnClass), curClass) &&
			strings.TrimSpace(endpoint) != "" && strings.EqualFold(strings.TrimSpace(p.Endpoint), strings.TrimSpace(endpoint)) {
			continue
		}
		exText := strings.TrimSpace(p.Name + "\n" + p.Summary + "\n" + p.Endpoint + "\n" + p.Evidence)
		exTitle := strings.TrimSpace(p.Name + " " + p.Summary)
		exHosts := extractHostsFromText(exText)
		if !setsOverlap(curHosts, exHosts) {
			continue
		}
		exComp := canonicalFindingComponent(exText)
		exPaths := extractPathTokens(exText)
		label := strings.TrimSpace(p.Name)
		if label == "" {
			label = firstLine(strings.TrimSpace(p.Summary), 80)
		}
		// 1. Same host + same known component root cause (e.g. VerifyApiSign, laravel-websockets, Ignition).
		if curComp != "" && curComp == exComp {
			return n.ID, label, true
		}
		// 2. Same host + same normalized endpoint path + compatible class or moderate title overlap.
		if setsOverlap(curPaths, exPaths) && (strings.EqualFold(strings.TrimSpace(p.VulnClass), curClass) || bigramJaccard(curTitle, exTitle) >= 0.35) {
			return n.ID, label, true
		}
		// 3. Same host + high title/summary similarity (>= 0.55 Jaccard).
		if bigramJaccard(curTitle, exTitle) >= 0.55 {
			return n.ID, label, true
		}
	}
	return 0, "", false
}
