package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"xbai/llm"
	"xbai/session"
)

// FindingJudgeInput holds the candidate vulnerability report submitted via
// report_finding plus the mission context so the 1-turn LLM Value Judge can
// evaluate real security impact, proof completeness, and mission alignment.
type FindingJudgeInput struct {
	TaskGoal        string
	TaskDescription string
	EngagementMode  string // "breach" | "src" | ""
	VulnClass       string
	Name            string
	Severity        string
	Summary         string
	Evidence        string
	Endpoint        string
}

// FindingJudgeVerdict is the structured decision returned by the 1-turn LLM
// Finding Value Judge.
type FindingJudgeVerdict struct {
	Verdict          string `json:"verdict"`           // "high_value" | "junk" | "needs_proof"
	Score            int    `json:"score"`             // 0..100
	AdjustedSeverity string `json:"adjusted_severity"` // optional: critical | high | medium | low
	Reason           string `json:"reason"`
	MissingProof     string `json:"missing_proof,omitempty"`
}

// FindingJudgeFunc evaluates a candidate finding before it is persisted to the
// findings table. Returning (nil, nil) means bypass / fail-open.
type FindingJudgeFunc func(ctx context.Context, in FindingJudgeInput) (*FindingJudgeVerdict, error)

const findingJudgeTimeout = 20 * time.Second

const findingJudgeSystemPrompt = `你是资深的漏洞质量裁判（Finding Triage & Value Judge）。你的唯一职责是在候选漏洞写入漏洞库之前，客观、严格地判定它是「高质量真实漏洞」还是「垃圾/低价值/证据不足的伪漏洞」。

【核心判定标准】
1. 必须直接判为 "junk"（垃圾/低价值，score 0–35）的情况：
   - 纯配置与扫描噪声：CORS 错配、缺失安全响应头（HSTS/CSP/XFO/Cookie属性）、点击劫持、OPTIONS/TRACE、Server Banner/版本号推断、未触发验证的 CVE 版本匹配。
   - 公开/预期行为：公开 Swagger/OpenAPI 文档返回 200（未打出真实未授权敏感业务读写）、公开 Demo/试玩大厅接口、公开游戏美术/宣传素材文件浏览器、公开静态配置或前端 bundle 中的测试/dev 参数。
   - 孤立前端源码映射：仅前端 .js.map / webpack source map 返回 200，未从中提取出真实服务端密钥（AK/SK、数据库口令、签名密钥等）或未打出真实后端漏洞。
   - 空 WAF 绕过：仅绕过前置 WAF/CDN 到达后端，但后端仍返回 401/403 Unauthorized 且没有任何未授权数据泄露或写入效果。
   - 弱人机/防刷类：图形验证码弱哈希、可离线爆破、未校验验证码、可自动化注册、轻微无限流。
   - 无主站会话危害的静态壳 XSS：独立 CDN/S3 静态游戏启动器外壳（exit_url/lobby_url）反射/DOM XSS、Self-XSS、<input type="hidden"> 属性反射。
   - 偏离打穿任务目标的外围杂项：当任务明确要求「打穿 / 拿 Shell / RCE / 服务端权限 / 内网」时，非服务端突破类的前端杂项、音视频广播 token、低危信息泄露一律判 "junk"（引导改记 record_fact）。

2. 必须判为 "needs_proof"（线索有潜力但缺少关键实证，score 36–59）的情况：
   - 在 HTML 注释、隐藏 div（如 left-[-9891px]、TODO remove before prod）或前端 JS 中看到疑似账号密码/后台口令，但【尚未实测登录成功拿到真实后台会话】（极易是蜜罐或废弃占位符）。
   - 声称存在 SQLi/RCE/SSRF/IDOR/越权/未授权修改，但证据里只有报错、HTTP 200 状态码或猜测，没有实测前后对比、真实敏感数据回显、或命令执行输出。

3. 判为 "high_value"（真实高质量漏洞，score 60–100）的情况：
   - 已实测复现且证据确凿的：RCE/命令执行/Webshell、任意文件上传写盘、SQLi/SSTI/反序列化/XXE、实证内网/元数据 SSRF、任意文件读/.env/真实服务端密钥或云 AK/SK 泄露、已实测登录接管的管理后台、跨用户/跨租户真实敏感数据读写（IDOR/越权）、资金/订单/核心状态机逻辑缺陷、真实可跨用户窃取主站核心会话的 Stored/DOM XSS（非打穿任务）。
   - 如提交的 severity 明显虚高（例如中危标成 high/critical），请在 adjusted_severity 中给出客观修正值；合理则留空或填原值。

【输出格式（严格只输出一个 JSON 对象，不要任何 Markdown 代码块以外的多余文字）】
{"verdict":"high_value|junk|needs_proof","score":0,"adjusted_severity":"","reason":"一句话精准说明判定依据","missing_proof":"仅 needs_proof 时填写需要补哪一步实证，其余留空"}`

// NewLLMFindingJudge builds a single-turn, tool-free LLM Finding Value Judge.
// It fails open on provider outage, timeout, or unparseable output so a judge
// hiccup never drops a genuine high-value vulnerability.
func NewLLMFindingJudge(resolve func(ctx context.Context) (llm.RequestProvider, string, bool)) FindingJudgeFunc {
	return func(ctx context.Context, in FindingJudgeInput) (*FindingJudgeVerdict, error) {
		if resolve == nil {
			return nil, nil
		}
		if cfg, err := session.RuntimeConfiguration(ctx); err == nil && cfg != nil && !cfg.FindingJudgeEnabled() {
			return nil, nil
		}
		prov, model, ok := resolve(ctx)
		if !ok || prov == nil {
			return nil, nil
		}

		userPrompt := buildFindingJudgeUserPrompt(in)
		jctx, cancel := context.WithTimeout(ctx, findingJudgeTimeout)
		defer cancel()

		temp := 0.0
		req := llm.CompletionRequest{
			System:      []string{findingJudgeSystemPrompt},
			Messages:    []llm.ChatMessage{llm.UserText(userPrompt)},
			MaxTokens:   512,
			Temperature: &temp,
			Model:       strings.TrimSpace(model),
		}
		msg, _, _, err := prov.Complete(jctx, req)
		if err != nil {
			log.Printf("[finding-judge] fail-open on provider error (name=%q): %v", truncateJudgeText(in.Name, 80), err)
			return nil, nil
		}
		verdict, perr := parseFindingJudgeVerdict(msg.Text())
		if perr != nil {
			log.Printf("[finding-judge] fail-open on parse error (name=%q): %v", truncateJudgeText(in.Name, 80), perr)
			return nil, nil
		}
		return verdict, nil
	}
}

func buildFindingJudgeUserPrompt(in FindingJudgeInput) string {
	var b strings.Builder
	mode := strings.TrimSpace(in.EngagementMode)
	if mode == "" {
		mode = EngagementModeFromTask(in.TaskDescription, in.TaskGoal)
	}
	if mode == "" {
		mode = "general"
	}
	fmt.Fprintf(&b, "【任务模式】%s\n", mode)
	if g := truncateJudgeText(in.TaskGoal, 600); g != "" {
		fmt.Fprintf(&b, "【任务目标】%s\n", g)
	}
	if d := truncateJudgeText(in.TaskDescription, 400); d != "" && d != strings.TrimSpace(in.TaskGoal) {
		fmt.Fprintf(&b, "【任务说明】%s\n", d)
	}
	fmt.Fprintf(&b, "\n【候选漏洞上报内容】\n")
	fmt.Fprintf(&b, "- vulnclass: %s\n", strings.TrimSpace(in.VulnClass))
	fmt.Fprintf(&b, "- severity: %s\n", strings.TrimSpace(in.Severity))
	fmt.Fprintf(&b, "- name: %s\n", truncateJudgeText(in.Name, 240))
	if ep := strings.TrimSpace(in.Endpoint); ep != "" {
		fmt.Fprintf(&b, "- endpoint: %s\n", truncateJudgeText(ep, 240))
	}
	fmt.Fprintf(&b, "- summary: %s\n", truncateJudgeText(in.Summary, 1600))
	if ev := truncateJudgeText(in.Evidence, 2400); ev != "" {
		fmt.Fprintf(&b, "- evidence:\n%s\n", ev)
	} else {
		b.WriteString("- evidence: (空)\n")
	}
	b.WriteString("\n请严格按系统规则输出单个 JSON 判定结果。")
	return b.String()
}

func parseFindingJudgeVerdict(raw string) (*FindingJudgeVerdict, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty judge response")
	}
	// Strip optional markdown code fences.
	if idx := strings.Index(s, "{"); idx >= 0 {
		if end := strings.LastIndex(s, "}"); end > idx {
			s = s[idx : end+1]
		}
	}
	var v FindingJudgeVerdict
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, fmt.Errorf("invalid judge json: %w", err)
	}
	v.Verdict = strings.ToLower(strings.TrimSpace(v.Verdict))
	switch v.Verdict {
	case "high_value", "valid", "keep", "pass", "accept":
		v.Verdict = "high_value"
	case "junk", "low_value", "noise", "reject", "false_positive":
		v.Verdict = "junk"
	case "needs_proof", "unverified", "insufficient_evidence":
		v.Verdict = "needs_proof"
	default:
		return nil, fmt.Errorf("unknown judge verdict %q", v.Verdict)
	}
	if v.Score < 0 {
		v.Score = 0
	}
	if v.Score > 100 {
		v.Score = 100
	}
	v.AdjustedSeverity = normalizeJudgeSeverity(v.AdjustedSeverity)
	v.Reason = strings.TrimSpace(v.Reason)
	v.MissingProof = strings.TrimSpace(v.MissingProof)
	return &v, nil
}

func normalizeJudgeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func judgeSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func truncateJudgeText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "...(truncated)"
}
