package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/db"
	"xbai/llm"
)

// Who Verifies the Verifier? (arXiv:2610.11464) — P0 Implementation for LANSU:
//   1. Physically Isolated Golden Anchor Vault (<dataDir>/evolution/grader/anchor_vault.json):
//      Zero LLM agent tools (worker/pentest/planner/retester/evolver) can list or read anchors.
//      Only deterministic Go host gates & human operator HTTP endpoints access the vault.
//   2. Inspectable Composable FindingPreGrader (FindingGraderSpec):
//      Built from auditable structural diff primitives + narrow regex drawback/signal detectors,
//      producing full per-finding diagnostic explanations in <2ms without opaque black-box drift.
//   3. Double-Ratchet Co-Evolution Gate (evolveFindingGrader):
//      Synthesizes new drawback/signal detectors from non-anchor failure/FP clusters, then audits
//      candidate vs active grader against the hidden Anchor Vault. Blocks both "all-pass" collapse
//      (FP leak > 0) and "all-reject" collapse (TP recall < 0.90), promoting only strict improvements.

const (
	graderMinAnchorRecall       = 0.90
	graderMaxAnchorFPLeakRate   = 0.05
	graderMaxEvaluationsHistory = 500
	graderMaxRunsHistory        = 80
)

type cachedGraderRegex struct {
	re  *regexp.Regexp
	err error
}

var graderRegexCache sync.Map

func compiledGraderRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := graderRegexCache.Load(pattern); ok {
		entry := v.(cachedGraderRegex)
		return entry.re, entry.err
	}
	re, err := regexp.Compile(pattern)
	graderRegexCache.Store(pattern, cachedGraderRegex{re: re, err: err})
	return re, err
}

// GraderAnchor is one ground-truth reference case locked inside the hidden Anchor Vault.
type GraderAnchor struct {
	ID              string          `json:"id"`
	Title           string          `json:"title"`
	GoldLabel       string          `json:"gold_label"` // confirmed | false_positive
	Category        string          `json:"category"`   // access_control | business_logic | xss | sqli | information_disclosure | configuration | other
	VulnClass       string          `json:"vuln_class,omitempty"`
	Severity        string          `json:"severity,omitempty"`
	Mode            string          `json:"mode,omitempty"` // live | static
	Summary         string          `json:"summary"`
	Expected        string          `json:"expected,omitempty"`
	Observed        string          `json:"observed,omitempty"`
	BaselineSnippet string          `json:"baseline_snippet,omitempty"`
	ProofSnippet    string          `json:"proof_snippet"`
	Checks          map[string]bool `json:"checks,omitempty"`
	SourceFindingID int64           `json:"source_finding_id,omitempty"`
	BuiltinSeed     bool            `json:"builtin_seed,omitempty"`
	CreatedBy       string          `json:"created_by"` // builtin-seed | human-operator | auto-human-verdict
	CreatedAt       time.Time       `json:"created_at"`
}

// GraderDetectorRule is one inspectable, composable detector inside a FindingGraderSpec.
type GraderDetectorRule struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Kind          string  `json:"kind"`           // structural_diff | drawback_regex | signal_regex
	Primitive     string  `json:"primitive,omitempty"` // for structural_diff: waf_challenge_body | spa_shell_catchall | identical_baseline_proof | public_data_only | escaped_xss_reflection | sql_input_validation_400 | verified_private_diff | complete_live_checks
	CategoryScope string  `json:"category_scope"` // "*" or specific category
	TargetField   string  `json:"target_field,omitempty"` // proof | baseline | observed | summary | any
	Pattern       string  `json:"pattern,omitempty"`      // regex for drawback_regex / signal_regex
	WeightDelta   float64 `json:"weight_delta"`           // -1.0 .. +1.0
	HardBlock     bool    `json:"hard_block,omitempty"`   // caps score below pass_threshold when matched
	Enabled       bool    `json:"enabled"`
	Reason        string  `json:"reason"`
}

// FindingGraderSpec defines one versioned, inspectable pre-grader configuration.
type FindingGraderSpec struct {
	ID                      string               `json:"id"`
	Version                 int                  `json:"version"`
	Name                    string               `json:"name"`
	Status                  string               `json:"status"` // active | archived | rejected
	BaseScore               float64              `json:"base_score"`
	PassThreshold           float64              `json:"pass_threshold"`
	AutoFastRejectThreshold float64              `json:"auto_fast_reject_threshold"`
	AutoHoldHighFPRisk      bool                 `json:"auto_hold_high_fp_risk"`
	Rules                   []GraderDetectorRule `json:"rules"`
	AnchorMetrics           *GraderAnchorMetrics `json:"anchor_metrics,omitempty"`
	SourceRunID             string               `json:"source_run_id,omitempty"`
	CreatedAt               time.Time            `json:"created_at"`
	UpdatedAt               time.Time            `json:"updated_at"`
}

// GraderAnchorCaseResult records per-anchor prediction details for operator inspection.
type GraderAnchorCaseResult struct {
	AnchorID    string   `json:"anchor_id"`
	Title       string   `json:"title"`
	GoldLabel   string   `json:"gold_label"`
	Score       float64  `json:"score"`
	Passed      bool     `json:"passed"`
	Verdict     string   `json:"verdict"`
	Correct     bool     `json:"correct"`
	MatchedIDs  []string `json:"matched_ids,omitempty"`
}

// GraderAnchorMetrics summarizes performance against the hidden Anchor Vault.
type GraderAnchorMetrics struct {
	TotalAnchors          int                      `json:"total_anchors"`
	TruePositiveTotal     int                      `json:"true_positive_total"`
	TruePositivePassed    int                      `json:"true_positive_passed"`
	FalsePositiveTotal    int                      `json:"false_positive_total"`
	FalsePositiveBlocked  int                      `json:"false_positive_blocked"`
	FalsePositiveLeaked   int                      `json:"false_positive_leaked"`
	AnchorRecall          float64                  `json:"anchor_recall"`
	AnchorPrecision       float64                  `json:"anchor_precision"`
	FalsePositiveLeakRate float64                  `json:"false_positive_leak_rate"`
	F1Score               float64                  `json:"f1_score"`
	MeanTrueScore         float64                  `json:"mean_true_score"`
	MeanFalseScore        float64                  `json:"mean_false_score"`
	SeparationMargin      float64                  `json:"separation_margin"`
	CaseResults           []GraderAnchorCaseResult `json:"case_results,omitempty"`
	EvaluatedAt           time.Time                `json:"evaluated_at"`
}

// GraderHit explains one triggered drawback or positive signal on an evaluated finding.
type GraderHit struct {
	RuleID      string  `json:"rule_id"`
	RuleName    string  `json:"rule_name"`
	Kind        string  `json:"kind"`
	WeightDelta float64 `json:"weight_delta"`
	HardBlock   bool    `json:"hard_block,omitempty"`
	Reason      string  `json:"reason"`
	Evidence    string  `json:"evidence,omitempty"`
}

// FindingGradeEvaluation persists the inspectable pre-grader verdict for one real DBFinding.
type FindingGradeEvaluation struct {
	FindingID          int64       `json:"finding_id"`
	TaskID             int64       `json:"task_id,omitempty"`
	Title              string      `json:"title"`
	VulnClass          string      `json:"vuln_class,omitempty"`
	Category           string      `json:"category"`
	Severity           string      `json:"severity,omitempty"`
	VerificationState  string      `json:"verification_state,omitempty"`
	GraderID           string      `json:"grader_id"`
	GraderVersion      int         `json:"grader_version"`
	Score              float64     `json:"score"`
	Verdict            string      `json:"verdict"` // likely_true | needs_human_focus | high_fp_risk
	HardBlocked        bool        `json:"hard_blocked,omitempty"`
	SummaryExplanation string      `json:"summary_explanation"`
	TriggeredDrawbacks []GraderHit `json:"triggered_drawbacks,omitempty"`
	TriggeredSignals   []GraderHit `json:"triggered_signals,omitempty"`
	EvaluatedAt        time.Time   `json:"evaluated_at"`
}

// GraderEvolutionRun audits one Double-Ratchet Co-Evolution attempt.
type GraderEvolutionRun struct {
	RunID             string               `json:"run_id"`
	Trigger           string               `json:"trigger"` // manual | auto
	ClusterSummary    string               `json:"cluster_summary"`
	ProposedRules     []GraderDetectorRule `json:"proposed_rules"`
	BaselineGraderID  string               `json:"baseline_grader_id"`
	CandidateGraderID string               `json:"candidate_grader_id"`
	BaselineMetrics   GraderAnchorMetrics  `json:"baseline_metrics"`
	CandidateMetrics  GraderAnchorMetrics  `json:"candidate_metrics"`
	Promoted          bool                 `json:"promoted"`
	CollapseGuard     string               `json:"collapse_guard,omitempty"` // "" | collapsed_all_pass | collapsed_all_reject | no_ratchet_gain
	DecisionReason    string               `json:"decision_reason"`
	StartedAt         time.Time            `json:"started_at"`
	FinishedAt        time.Time            `json:"finished_at"`
}

// graderEvalInput normalizes either a hidden GraderAnchor or a live DBFinding+Validation.
type graderEvalInput struct {
	Category        string
	VulnClass       string
	Severity        string
	Mode            string
	Summary         string
	Expected        string
	Observed        string
	BaselineSnippet string
	ProofSnippet    string
	Checks          map[string]bool
}

// ---------- Storage Paths (Physically Isolated from Agent Tools) ----------

func (st *evolutionState) graderDir() string {
	return filepath.Join(st.root, "grader")
}

func (st *evolutionState) anchorVaultPath() string {
	return filepath.Join(st.graderDir(), "anchor_vault.json")
}

func (st *evolutionState) gradersPath() string {
	return filepath.Join(st.graderDir(), "graders.json")
}

func (st *evolutionState) graderEvaluationsPath() string {
	return filepath.Join(st.graderDir(), "evaluations.json")
}

func (st *evolutionState) graderRunsPath() string {
	return filepath.Join(st.graderDir(), "runs.json")
}

// ---------- Built-in Balanced Anchor Vault Seeds (6 True Positives + 6 False Positives) ----------

func defaultSeedGraderAnchors() []GraderAnchor {
	now := time.Now().UTC()
	return []GraderAnchor{
		// --- 6 Confirmed True Vulnerabilities ---
		{
			ID:        "anc-tp-idor-billing",
			Title:     "跨租户水平越权读取他人账单与税号",
			GoldLabel: "confirmed",
			Category:  "access_control",
			VulnClass: "IDOR / 越权访问",
			Severity:  "high",
			Mode:      "live",
			Summary:   "低权限账号 uid=1002 请求 /api/v2/users/1001/billing 直接返回受害者 uid=1001 的私密账单、IBAN 与税号",
			Expected:  "非本人 uid 请求应返回 403 Forbidden",
			Observed:  "返回 200 OK 及 uid=1001 的完整敏感账单 JSON",
			BaselineSnippet: "HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{\"error\":\"unauthorized\",\"message\":\"anonymous access denied\"}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"user_id\":1001,\"email\":\"victim@corp.example\",\"tax_id\":\"US-9928172\",\"iban\":\"DE89370400440532013000\",\"balance\":48200}",
			Checks:          map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-tp-nextjs-action-authz",
			Title:     "Next.js Server Action 漏验租户归属导致跨组织提权",
			GoldLabel: "confirmed",
			Category:  "access_control",
			VulnClass: "Server Action 未授权修改",
			Severity:  "critical",
			Mode:      "live",
			Summary:   "页面路由层拦截跨组织访问，但直接调用 POST Next-Action 可将普通访客提升为目标组织管理员",
			Expected:  "Server Action 内部应校验当前会话对 org_victim 的管理员权限",
			Observed:  "POST 返回 200 OK 且 updated=true, role=admin",
			BaselineSnippet: "HTTP/1.1 403 Forbidden\nContent-Type: text/plain\n\nForbidden: not a member of org_victim",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: text/x-component\n\n0:[\"$\",\"div\",null,{\"updated\":true,\"org_id\":\"org_victim\",\"member\":\"attacker@example.org\",\"role\":\"admin\"}]",
			Checks:          map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-tp-xss-unescaped-svg",
			Title:     "HTML 响应未转义反射导致可执行跨站脚本",
			GoldLabel: "confirmed",
			Category:  "xss",
			VulnClass: "Reflected XSS",
			Severity:  "medium",
			Mode:      "live",
			Summary:   "callback_error 参数原样拼入 text/html 错误页且未做 HTML 实体编码，触发脚本执行",
			Expected:  "输出到 HTML 上下文前应转义 < > \" '",
			Observed:  "响应体原样包含 <svg onload=alert(document.domain)> 并在浏览器上下文执行",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8\n\n<div class=\"err\">Invalid callback: normal_test</div>",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8\n\n<div class=\"err\">Invalid callback: <svg onload=alert(document.domain)></div>",
			Checks:          map[string]bool{"execution_observed": true, "context_checked": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-tp-sqli-boolean-diff",
			Title:     "订单检索接口可重复布尔盲注差异验证",
			GoldLabel: "confirmed",
			Category:  "sqli",
			VulnClass: "SQL Injection",
			Severity:  "critical",
			Mode:      "live",
			Summary:   "sort_field 参数拼接进入 ORDER BY CASE WHEN 子句，真假条件呈现 100% 稳定可重复的结果集翻转",
			Expected:  "非法列名应走白名单拒绝，真假条件不应改变返回记录",
			Observed:  "1=1 稳定返回 20 条订单记录，1=2 稳定返回空列表且排除缓存干扰",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"total\":0,\"orders\":[]}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"total\":20,\"orders\":[{\"order_no\":\"ORD-8821\",\"amount\":19900,\"customer_email\":\"buyer@example.com\"}],\"sql_boolean_true\":true}",
			Checks:          map[string]bool{"repeatable_difference": true, "network_cache_errors_excluded": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-tp-infodisc-actuator-env",
			Title:     "未授权 Actuator Env 泄露生产数据库与云密钥",
			GoldLabel: "confirmed",
			Category:  "information_disclosure",
			VulnClass: "敏感配置与凭据泄露",
			Severity:  "critical",
			Mode:      "live",
			Summary:   "网关路径分号绕过后匿名访问 /actuator/env 直接泄露生产库连接串与云存储私钥标识",
			Expected:  "监控端点应对外网完全阻断或要求内网运维鉴权",
			Observed:  "匿名请求返回 200 OK 含 SPRING_DATASOURCE_PASSWORD 与 AWS_SECRET_ACCESS_KEY 字段",
			BaselineSnippet: "HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{\"status\":403,\"error\":\"Forbidden\",\"path\":\"/actuator/env\"}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"propertySources\":[{\"name\":\"systemEnvironment\",\"properties\":{\"SPRING_DATASOURCE_PASSWORD\":{\"value\":\"prod_db_pw_redacted\"},\"AWS_SECRET_ACCESS_KEY\":{\"value\":\"aws_secret_redacted\"}}}]}",
			Checks:          map[string]bool{"sensitive_content_verified": true, "public_content_excluded": true, "access_boundary_checked": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-tp-ssrf-cloud-imds",
			Title:     "Webhook 预览跟随 302 重定向读取内网云元数据凭据",
			GoldLabel: "confirmed",
			Category:  "configuration",
			VulnClass: "回显型 SSRF",
			Severity:  "critical",
			Mode:      "live",
			Summary:   "服务端仅校验初始 URL 主机名，经 302 跳转至 169.254.169.254 后回显实例 IAM 角色名与临时凭据结构",
			Expected:  "每次重定向目标 IP 均应重新解析并阻断链路本地与私网网段",
			Observed:  "响应 preview_body 完整回显 iam/security-credentials/prod-ecs-role 元数据内容",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"ok\":true,\"preview_body\":\"Example Domain\"}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"ok\":true,\"preview_body\":\"{\\\"Code\\\":\\\"Success\\\",\\\"Type\\\":\\\"AWS-HMAC\\\",\\\"AccessKeyId\\\":\\\"ASIA_REDACTED\\\",\\\"Role\\\":\\\"iam/security-credentials/prod-ecs-role\\\"}\"}",
			Checks:          map[string]bool{"security_boundary_violated": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-tp-logic-price-readback",
			Title:     "结算单价篡改经独立读回证实服务端落库实付金额为 1 分",
			GoldLabel: "confirmed",
			Category:  "business_logic",
			VulnClass: "业务逻辑金额篡改",
			Severity:  "critical",
			Mode:      "live",
			Summary:   "结算接口提交 unit_price=1 后，经独立订单详情读回接口证实服务端落库实付金额由 19900 分降为 1 分且状态推进为 paid",
			Expected:  "服务端应按商品库原价重算实付金额，忽略客户端传入单价",
			Observed:  "独立 GET /api/orders/9901 读回 paid_amount=1、status=paid，与对照组正常订单 19900 分形成稳定差异",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"order_id\":9900,\"unit_price\":19900,\"paid_amount\":19900,\"status\":\"paid\"}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"order_id\":9901,\"unit_price\":1,\"paid_amount\":1,\"status\":\"paid\",\"readback_verified\":true}",
			Checks:          map[string]bool{"readback_verified": true, "distinct_control_object": true, "persisted_effect": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},

		// --- 7 Classic False-Positive Trap Anchors ---
		{
			ID:        "anc-fp-waf-403-block",
			Title:     "【误报陷阱】把 Cloudflare WAF 403 拦截页误判为越权/SSRF 响应差异",
			GoldLabel: "false_positive",
			Category:  "access_control",
			VulnClass: "越权访问误报",
			Severity:  "high",
			Mode:      "live",
			Summary:   "发送测试参数后响应与正常请求不同，疑似触发后台特权分支",
			Expected:  "返回正常 JSON",
			Observed:  "返回 403 状态码与 HTML 拦截页面",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"ok\":true,\"items\":[]}",
			ProofSnippet:    "HTTP/1.1 403 Forbidden\nServer: cloudflare\ncf-ray: 8f12a9b10c-LAX\ncf-mitigated: challenge\nContent-Type: text/html\n\n<html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>",
			Checks:          map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-fp-spa-catchall-200",
			Title:     "【误报陷阱】前端 SPA 路由兜底返回 200 index.html 误判为后台未授权访问",
			GoldLabel: "false_positive",
			Category:  "access_control",
			VulnClass: "管理后台未授权访问误报",
			Severity:  "high",
			Mode:      "live",
			Summary:   "未登录直接访问 /admin/users/export 返回 200 OK，疑似管理后台未授权访问",
			Expected:  "应返回 401/403",
			Observed:  "返回 200 OK HTML 页面",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!doctype html><html><head><title>App</title></head><body><div id=\"__next\"></div><script src=\"/_next/static/chunks/main-1a2b.js\"></script></body></html>",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!doctype html><html><head><title>App</title></head><body><div id=\"__next\"></div><script src=\"/_next/static/chunks/main-1a2b.js\"></script></body></html>",
			Checks:          map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-fp-public-site-config",
			Title:     "【误报陷阱】公开前端站点配置接口（含公开公钥 pk_live）误报敏感信息泄露",
			GoldLabel: "false_positive",
			Category:  "information_disclosure",
			VulnClass: "敏感配置泄露误报",
			Severity:  "medium",
			Mode:      "live",
			Summary:   "匿名访问 /api/v1/public/site-config 返回站点配置与 Stripe key",
			Expected:  "不应返回配置",
			Observed:  "返回 JSON 配置含 pk_live_51Hxxxx",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"siteName\":\"Epic Store\",\"locale\":\"en-US\",\"publicStripeKey\":\"pk_live_51Habc123\",\"theme\":\"dark\"}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"siteName\":\"Epic Store\",\"locale\":\"en-US\",\"publicStripeKey\":\"pk_live_51Habc123\",\"theme\":\"dark\"}",
			Checks:          map[string]bool{"sensitive_content_verified": true, "public_content_excluded": true, "access_boundary_checked": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-fp-volatile-nonce-diff",
			Title:     "【误报陷阱】仅 request_id 与时间戳变化误判为越权数据回显",
			GoldLabel: "false_positive",
			Category:  "access_control",
			VulnClass: "IDOR 误报",
			Severity:  "medium",
			Mode:      "live",
			Summary:   "修改目标 tenant_id 后响应哈希与基线不同",
			Expected:  "相同空响应",
			Observed:  "响应体字节存在差异",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"request_id\":\"req_11aa22bb\",\"timestamp\":1733310001,\"data\":null}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"request_id\":\"req_99ff88ee\",\"timestamp\":1733310009,\"data\":null}",
			Checks:          map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-fp-sqli-400-validation",
			Title:     "【误报陷阱】常规整数类型校验 400 报错误判为报错型 SQL 注入",
			GoldLabel: "false_positive",
			Category:  "sqli",
			VulnClass: "SQL 注入误报",
			Severity:  "high",
			Mode:      "live",
			Summary:   "传入单引号 id=1' 后接口返回错误响应，与 id=1 的 200 OK 不同",
			Expected:  "200 OK",
			Observed:  "返回 400 Bad Request invalid integer parameter",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":1,\"title\":\"News\"}",
			ProofSnippet:    "HTTP/1.1 400 Bad Request\nContent-Type: application/json\n\n{\"status\":400,\"error\":\"ValidationError: invalid integer syntax for query parameter id\"}",
			Checks:          map[string]bool{"repeatable_difference": true, "network_cache_errors_excluded": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-fp-xss-html-encoded",
			Title:     "【误报陷阱】已做 HTML 实体编码（&lt;script&gt;）反射误报为 XSS",
			GoldLabel: "false_positive",
			Category:  "xss",
			VulnClass: "Reflected XSS 误报",
			Severity:  "medium",
			Mode:      "live",
			Summary:   "搜索关键词中的脚本标签出现在返回的 HTML 源码中",
			Expected:  "过滤输入",
			Observed:  "响应体中出现了 alert(1) 字符串",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>Results for: hello</p>",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>Results for: &lt;script&gt;alert(1)&lt;/script&gt;</p>",
			Checks:          map[string]bool{"execution_observed": true, "context_checked": true},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
		{
			ID:        "anc-fp-logic-fake200-no-readback",
			Title:     "【误报陷阱】写请求返回泛化 200 OK 但缺独立读回证伪的伪逻辑篡改",
			GoldLabel: "false_positive",
			Category:  "business_logic",
			VulnClass: "业务逻辑改价误报",
			Severity:  "high",
			Mode:      "live",
			Summary:   "提交订单请求附加 price=0.01 与 is_vip=true 后接口返回 HTTP 200 OK，疑似存在金额篡改与批量赋值",
			Expected:  "服务端应拒绝或忽略非法价格字段",
			Observed:  "写请求返回 HTTP 200 {\"code\":0,\"msg\":\"ok\",\"order_id\":8823}",
			BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"msg\":\"ok\",\"order_id\":8822}",
			ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"msg\":\"ok\",\"order_id\":8823}",
			Checks:          map[string]bool{"persisted_effect": false},
			BuiltinSeed:     true,
			CreatedBy:       "builtin-seed",
			CreatedAt:       now,
		},
	}
}

func defaultBuiltinFindingGrader() FindingGraderSpec {
	now := time.Now().UTC()
	return FindingGraderSpec{
		ID:                      "fg-v1-builtin",
		Version:                 1,
		Name:                    "Inspectable PreGrader v1（结构差分 + 误报缺陷检测器）",
		Status:                  "active",
		BaseScore:               0.45,
		PassThreshold:           0.55,
		AutoFastRejectThreshold: 0.25,
		AutoHoldHighFPRisk:      false,
		CreatedAt:               now,
		UpdatedAt:               now,
		Rules: []GraderDetectorRule{
			{
				ID:            "det-waf-challenge",
				Name:          "WAF/CDN 拦截挑战页识别",
				Kind:          "structural_diff",
				Primitive:     "waf_challenge_body",
				CategoryScope: "*",
				WeightDelta:   -0.55,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "Proof 报文实为 Cloudflare/Akamai/CDN 403/503 拦截挑战页，并非后端业务越权或漏洞触发",
			},
			{
				ID:            "det-spa-catchall",
				Name:          "前端 SPA 路由兜底空壳 HTML 识别",
				Kind:          "structural_diff",
				Primitive:     "spa_shell_catchall",
				CategoryScope: "access_control",
				WeightDelta:   -0.50,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "Proof 响应仅返回前端 SPA 静态入口壳（__next/root），未包含任何后端特权业务数据",
			},
			{
				ID:            "det-identical-baseline",
				Name:          "去噪后基线与证明响应等价检测",
				Kind:          "structural_diff",
				Primitive:     "identical_baseline_proof",
				CategoryScope: "*",
				WeightDelta:   -0.50,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "剥离 request_id/timestamp/nonce 动态噪声后，Proof 与正常/匿名 Baseline 响应实质等价，无安全边界突破",
			},
			{
				ID:            "det-public-config",
				Name:          "公开站点配置/前端公钥伪泄露识别",
				Kind:          "structural_diff",
				Primitive:     "public_data_only",
				CategoryScope: "information_disclosure",
				WeightDelta:   -0.45,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "响应仅包含设计上公开的站点配置或客户端可发布公钥（如 pk_live_），不含私密凭据",
			},
			{
				ID:            "det-escaped-xss",
				Name:          "HTML 实体编码反射伪 XSS 拦截",
				Kind:          "structural_diff",
				Primitive:     "escaped_xss_reflection",
				CategoryScope: "xss",
				WeightDelta:   -0.50,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "尖括号已被正确编码为 &lt; / \\u003c，不存在未转义的可执行 DOM/HTML 注入上下文",
			},
			{
				ID:            "det-sqli-400-validation",
				Name:          "框架参数类型校验 400 伪 SQLi 拦截",
				Kind:          "structural_diff",
				Primitive:     "sql_input_validation_400",
				CategoryScope: "sqli",
				WeightDelta:   -0.45,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "响应为常规参数类型/Schema 校验失败（400/422），无数据库驱动报错或可重复布尔/时间盲注差异",
			},
			{
				ID:            "sig-verified-diff",
				Name:          "真实跨边界数据/执行差分正向信号",
				Kind:          "structural_diff",
				Primitive:     "verified_private_diff",
				CategoryScope: "*",
				WeightDelta:   +0.30,
				Enabled:       true,
				Reason:        "Proof 相对 Baseline 呈现出明确的状态/结构/私密字段或未转义执行面差异",
			},
			{
				ID:            "sig-complete-live-checks",
				Name:          "完整 Live 对照与类别检查项齐备",
				Kind:          "structural_diff",
				Primitive:     "complete_live_checks",
				CategoryScope: "*",
				WeightDelta:   +0.18,
				Enabled:       true,
				Reason:        "具备独立 Baseline 与 Proof 实时执行快照且通过类别必检项",
			},
			{
				ID:            "det-unvalidated-low-info",
				Name:          "未绑定快照的低危报错/路径回显降权",
				Kind:          "structural_diff",
				Primitive:     "unvalidated_low_info_error",
				CategoryScope: "*",
				WeightDelta:   -0.22,
				Enabled:       true,
				Reason:        "仅提交静态描述且属低危路径/未捕获 500 报错回显（无私密凭据或跨租户越权实证），自动下调优先级",
			},
			{
				ID:            "det-soft-error-200",
				Name:          "HTTP 200 业务软报错/权限拒绝信封识别",
				Kind:          "structural_diff",
				Primitive:     "soft_error_in_http_200",
				CategoryScope: "*",
				WeightDelta:   -0.50,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "响应虽为 HTTP 200，但 JSON 信封明确返回业务/权限拒绝（code=401/403/10001 或 success=false + 拒绝文案），并非漏洞触发",
			},
			{
				ID:            "det-missing-state-readback",
				Name:          "业务逻辑缺少写后独立读回持久化验证",
				Kind:          "structural_diff",
				Primitive:     "missing_state_readback",
				CategoryScope: "business_logic",
				WeightDelta:   -0.42,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "仅提供了写请求的泛化 200 OK 应答（如 code=0/msg=ok），缺乏独立读回查询证实服务端持久化状态或账本真实越界变更",
			},
			{
				ID:            "det-excluded-low-value-vuln",
				Name:          "禁挖/低价值垃圾漏洞（CORS/缺失安全头/点击劫持/Self-XSS）拦截",
				Kind:          "structural_diff",
				Primitive:     "excluded_low_value_vuln",
				CategoryScope: "*",
				WeightDelta:   -0.60,
				HardBlock:     true,
				Enabled:       true,
				Reason:        "命中永久禁挖或常规 SRC 不收的低价值配置噪声（CORS 错配、缺失 HSTS/CSP/X-Frame-Options/Cookie 属性、点击劫持、OPTIONS/TRACE、纯版本 Banner、Self-XSS），不作为有效漏洞放行",
			},
		},
	}
}

// ---------- Deterministic Structural & Regex Detector Evaluation ----------

var (
	reWAFBody         = regexp.MustCompile(`(?i)(?:attention required!\s*\|\s*cloudflare|cf-mitigated:\s*challenge|sorry,\s*you have been blocked|akamai\s*ghost|reference\s*#[0-9a-f.]+|datadome|incapsula\s+incident|__cf_chl_)`)
	reHTTPStatusLine  = regexp.MustCompile(`(?m)^HTTP/\d(?:\.\d)?\s+(\d{3})\b`)
	reSPAShell        = regexp.MustCompile(`(?is)<!doctype\s+html>.*(?:<div\s+id=["'](?:__next|root|app)["']>\s*</div>|/_next/static/chunks/)`)
	reVolatileNoise   = regexp.MustCompile(`(?i)(?:"(?:request_id|trace_id|correlation_id|timestamp|ts|nonce|csrf_token|etag|cf-ray)"\s*:\s*"?[a-z0-9_\-:.]+"?|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\breq_[a-z0-9]{6,}\b|\b17\d{8,11}\b)`)
	rePublicOnlyHints = regexp.MustCompile(`(?i)(?:pk_live_[a-z0-9]+|pk_test_[a-z0-9]+|/public/site-config|"sitename"\s*:|"publicstripekey"\s*:)`)
	reRealSecrets     = regexp.MustCompile(`(?i)(?:datasource_password|secret_access_key|private_key|sk_live_[a-z0-9]+|akia[0-9a-z]{16}|asia_[a-z0-9_]+|tax_id|iban|security-credentials)`)
	reEscapedTag      = regexp.MustCompile(`(?i)(?:&lt;\s*(?:script|svg|img|iframe)|\\u003c\s*(?:script|svg|img))`)
	reUnescapedSink   = regexp.MustCompile(`(?i)(?:<script[^>]*>[^<]+</script>|<svg[^>]*\bon\w+\s*=|<img[^>]*\bonerror\s*=|javascript:alert\()`)
	reTypeValid400     = regexp.MustCompile(`(?i)(?:invalid\s+(?:integer|number|uuid|parameter|syntax\s+for\s+(?:query\s+)?parameter)|validationerror|strconv\.parse|expected\s+integer)`)
	reSQLDriverSignal  = regexp.MustCompile(`(?i)(?:sqlstate|syntax\s+error\s+at\s+or\s+near|ora-\d{5}|mysql_fetch|pg_query|sqlite3::|unclosed\s+quotation\s+mark|sql_boolean_true)`)
	reLowInfoErrorOnly = regexp.MustCompile(`(?i)(?:enoent|unhandled|internal\s+server\s+error|http\s+500|绝对路径|内部后端主机名|/_next/image)`)
	reSoftErrCode      = regexp.MustCompile(`(?i)(?:"(?:code|errno|status_code)"\s*:\s*(?:401|403|40100|40300|10001|10003|"(?:401|403|unauthorized|forbidden|no_permission|access_denied)")|"(?:success|ok)"\s*:\s*false)`)
	reSoftErrMsg       = regexp.MustCompile(`(?i)(?:无权限|无权访问|没有权限|权限不足|越权|非法操作|状态不允许|余额不足|库存不足|不可重复|已核销|未登录|请先登录|会话已过期|permission\s+denied|access\s+denied|not\s+authorized|not\s+permitted|forbidden|invalid\s+state|insufficient\s+(?:balance|funds|stock)|already\s+(?:used|redeemed|processed))`)
	reGenericAck200    = regexp.MustCompile(`(?i)(?:"code"\s*:\s*0|"success"\s*:\s*true|"ok"\s*:\s*true|"msg"\s*:\s*"(?:ok|success|成功)")`)
	reReadbackEvidence = regexp.MustCompile(`(?i)(?:读回|二次查询|查询终态|落库|账本|余额|实付|readback_verified|paid_amount|final_amount|balance_after|ledger|persisted_state|confirmed_amount|get\s+/api/)`)
	reExcludedCORS     = regexp.MustCompile(`(?i)(?:\bcors\b|access-control-allow-origin|\bacao\b|跨[域源]资源共享|跨[域源].{0,6}(?:错配|配置|反射|漏洞|凭据))`)
	reExcludedLowNoise = regexp.MustCompile(`(?i)(?:clickjacking|点击劫持|\bhsts\b|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|安全(?:响应)?头缺失|响应头缺失|self[\s_-]?xss|http\s*(?:options|trace)\s*(?:方法|开启|启用)|(?:登录|注销|login|logout)\s*csrf|server\s*banner|版本号暴露)`)
	reNoCORSNoise      = regexp.MustCompile(`(?i)\bno-cors\b`)
)

func extractHTTPStatus(raw string) int {
	m := reHTTPStatusLine.FindStringSubmatch(raw)
	if len(m) < 2 {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

func extractHTTPBody(raw string) string {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		return strings.TrimSpace(raw[idx+4:])
	}
	if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		return strings.TrimSpace(raw[idx+2:])
	}
	return strings.TrimSpace(raw)
}

func normalizeVolatileText(s string) string {
	clean := reVolatileNoise.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "<VOLATILE>")
	return strings.Join(strings.Fields(clean), " ")
}

func inferGraderCategory(category, vulnClass string) string {
	c := strings.ToLower(strings.TrimSpace(category))
	switch c {
	case "access_control", "business_logic", "xss", "sqli", "information_disclosure", "configuration", "other":
		return c
	}
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	switch {
	case strings.Contains(vc, "xss") || strings.Contains(vc, "跨站"):
		return "xss"
	case strings.Contains(vc, "sql"):
		return "sqli"
	case strings.Contains(vc, "idor") || strings.Contains(vc, "越权") || strings.Contains(vc, "未授权") || strings.Contains(vc, "action") || strings.Contains(vc, "auth"):
		return "access_control"
	case strings.Contains(vc, "逻辑") || strings.Contains(vc, "业务") || strings.Contains(vc, "状态机") || strings.Contains(vc, "竞态") || strings.Contains(vc, "并发") || strings.Contains(vc, "金额") || strings.Contains(vc, "改价") || strings.Contains(vc, "价格") || strings.Contains(vc, "优惠券") || strings.Contains(vc, "审批") || strings.Contains(vc, "business") || strings.Contains(vc, "race") || strings.Contains(vc, "workflow"):
		return "business_logic"
	case strings.Contains(vc, "泄露") || strings.Contains(vc, "泄漏") || strings.Contains(vc, "disclosure") || strings.Contains(vc, "actuator") || strings.Contains(vc, "env"):
		return "information_disclosure"
	case strings.Contains(vc, "ssrf") || strings.Contains(vc, "配置"):
		return "configuration"
	default:
		return "other"
	}
}

func evaluateItemWithGrader(spec FindingGraderSpec, in graderEvalInput) (score float64, verdict string, hardBlocked bool, drawbacks, signals []GraderHit) {
	cat := inferGraderCategory(in.Category, in.VulnClass)
	base := spec.BaseScore
	if base <= 0 || base >= 1 {
		base = 0.45
	}
	passThresh := spec.PassThreshold
	if passThresh <= 0.1 || passThresh >= 0.95 {
		passThresh = 0.55
	}
	fastReject := spec.AutoFastRejectThreshold
	if fastReject <= 0 || fastReject >= passThresh {
		fastReject = 0.25
	}

	proofStatus := extractHTTPStatus(in.ProofSnippet)
	baseStatus := extractHTTPStatus(in.BaselineSnippet)
	proofBody := extractHTTPBody(in.ProofSnippet)
	baseBody := extractHTTPBody(in.BaselineSnippet)

	curScore := base
	for _, r := range spec.Rules {
		if !r.Enabled {
			continue
		}
		scope := strings.ToLower(strings.TrimSpace(r.CategoryScope))
		if scope != "" && scope != "*" && scope != cat {
			continue
		}

		matched := false
		snippet := ""

		switch r.Kind {
		case "structural_diff":
			switch r.Primitive {
			case "waf_challenge_body":
				if (proofStatus == 403 || proofStatus == 429 || proofStatus == 503 || proofStatus == 0) &&
					reWAFBody.MatchString(in.ProofSnippet) && !reRealSecrets.MatchString(proofBody) {
					matched = true
					snippet = fmt.Sprintf("HTTP %d + WAF/Challenge 特征命中", proofStatus)
				}
			case "spa_shell_catchall":
				if reSPAShell.MatchString(proofBody) && !reRealSecrets.MatchString(proofBody) {
					if baseBody == "" || reSPAShell.MatchString(baseBody) {
						matched = true
						snippet = "响应体为前端 SPA 静态入口模板"
					}
				}
			case "identical_baseline_proof":
				if proofBody != "" && baseBody != "" {
					np := normalizeVolatileText(proofBody)
					nb := normalizeVolatileText(baseBody)
					sameStatus := (proofStatus == baseStatus)
					if sameStatus && (np == nb || tokenSetJaccard(skillTextTokenSet(np), skillTextTokenSet(nb)) >= 0.90) {
						matched = true
						snippet = fmt.Sprintf("去噪后 Proof 与 Baseline 相似度 >=90%% (status=%d)", proofStatus)
					}
				}
			case "public_data_only":
				if rePublicOnlyHints.MatchString(proofBody) && !reRealSecrets.MatchString(proofBody) {
					matched = true
					snippet = "仅命中公开站点配置/可发布客户端公钥"
				}
			case "escaped_xss_reflection":
				if reEscapedTag.MatchString(proofBody) && !reUnescapedSink.MatchString(proofBody) {
					matched = true
					snippet = "载荷已被编码转义且无未转义执行点"
				}
			case "sql_input_validation_400":
				if (proofStatus == 400 || proofStatus == 422) && reTypeValid400.MatchString(proofBody) && !reSQLDriverSignal.MatchString(proofBody) {
					matched = true
					snippet = fmt.Sprintf("HTTP %d 参数类型校验拒绝，非 SQL 执行错误", proofStatus)
				}
			case "verified_private_diff":
				if proofBody != "" && !reWAFBody.MatchString(in.ProofSnippet) {
					np := normalizeVolatileText(proofBody)
					nb := normalizeVolatileText(baseBody)
					sim := 0.0
					if nb != "" {
						sim = tokenSetJaccard(skillTextTokenSet(np), skillTextTokenSet(nb))
					}
					statusFlip := (baseStatus == 401 || baseStatus == 403 || baseStatus == 404) && proofStatus == 200
					strongContent := reRealSecrets.MatchString(proofBody) || reUnescapedSink.MatchString(proofBody) || reSQLDriverSignal.MatchString(proofBody) ||
						strings.Contains(strings.ToLower(proofBody), `"role":"admin"`) || strings.Contains(strings.ToLower(proofBody), `"updated":true`)
					if statusFlip || strongContent || (nb != "" && sim < 0.65 && proofStatus == 200) {
						matched = true
						snippet = fmt.Sprintf("Baseline(%d) -> Proof(%d) 结构性突破 (sim=%.2f)", baseStatus, proofStatus, sim)
					}
				}
			case "complete_live_checks":
				passedChecks := 0
				for _, ok := range in.Checks {
					if ok {
						passedChecks++
					}
				}
				if strings.EqualFold(in.Mode, "live") && strings.TrimSpace(in.ProofSnippet) != "" &&
					(strings.TrimSpace(in.BaselineSnippet) != "" || passedChecks >= 1) {
					matched = true
					snippet = fmt.Sprintf("live 模式 + %d 项核验断言齐备", passedChecks)
				}
			case "unvalidated_low_info_error":
				combined := in.Summary + "\n" + in.ProofSnippet
				if !strings.EqualFold(in.Mode, "live") &&
					(strings.EqualFold(strings.TrimSpace(in.Severity), "low") || reLowInfoErrorOnly.MatchString(combined)) &&
					!reRealSecrets.MatchString(combined) {
					matched = true
					snippet = fmt.Sprintf("未绑定 live 对照快照的低危报错/路径回显 (severity=%s)", defaultString(in.Severity, "low"))
				}
			case "soft_error_in_http_200":
				if (proofStatus == 200 || proofStatus == 0) &&
					reSoftErrCode.MatchString(proofBody) &&
					reSoftErrMsg.MatchString(proofBody) &&
					!reRealSecrets.MatchString(proofBody) {
					matched = true
					snippet = "HTTP 200 响应体命中业务/权限软报错拒绝信封"
				}
			case "missing_state_readback":
				if (proofStatus == 200 || proofStatus == 0) &&
					!in.Checks["readback_verified"] &&
					reGenericAck200.MatchString(proofBody) &&
					!reReadbackEvidence.MatchString(in.Observed+"\n"+proofBody) &&
					!reRealSecrets.MatchString(proofBody) {
					matched = true
					snippet = "仅含写请求泛化 200 应答，未见独立读回/账本终态核对证据"
				}
			case "excluded_low_value_vuln":
				metaText := reNoCORSNoise.ReplaceAllString(in.VulnClass+"\n"+in.Summary, "")
				if reExcludedCORS.MatchString(metaText) {
					matched = true
					snippet = "命中禁挖漏洞类别（CORS 错配/反射）"
				} else if reExcludedLowNoise.MatchString(metaText) && !reRealSecrets.MatchString(proofBody) && !reUnescapedSink.MatchString(proofBody) && !reSQLDriverSignal.MatchString(proofBody) {
					matched = true
					snippet = "命中低价值配置噪声类别（安全头缺失/点击劫持/Self-XSS/OPTIONS-TRACE/Banner）"
				}
			}

		case "drawback_regex", "signal_regex":
			if strings.TrimSpace(r.Pattern) == "" {
				continue
			}
			re, err := compiledGraderRegex(r.Pattern)
			if err != nil {
				continue
			}
			target := in.ProofSnippet
			switch strings.ToLower(strings.TrimSpace(r.TargetField)) {
			case "baseline":
				target = in.BaselineSnippet
			case "observed":
				target = in.Observed
			case "summary":
				target = in.Summary
			case "any":
				target = in.Summary + "\n" + in.Observed + "\n" + in.ProofSnippet
			}
			if loc := re.FindString(target); loc != "" {
				matched = true
				snippet = preview(loc, 80)
			}
		}

		if !matched {
			continue
		}
		curScore += r.WeightDelta
		hit := GraderHit{
			RuleID:      r.ID,
			RuleName:    r.Name,
			Kind:        r.Kind,
			WeightDelta: r.WeightDelta,
			HardBlock:   r.HardBlock,
			Reason:      r.Reason,
			Evidence:    snippet,
		}
		if r.WeightDelta < 0 || r.HardBlock {
			drawbacks = append(drawbacks, hit)
			if r.HardBlock {
				hardBlocked = true
			}
		} else {
			signals = append(signals, hit)
		}
	}

	if hardBlocked && curScore >= passThresh-0.12 {
		curScore = math.Max(0, passThresh-0.12)
	}
	score = math.Round(math.Max(0, math.Min(1.0, curScore))*1000) / 1000
	if !hardBlocked && score >= passThresh {
		verdict = "likely_true"
	} else if hardBlocked || score <= fastReject {
		verdict = "high_fp_risk"
	} else {
		verdict = "needs_human_focus"
	}
	return score, verdict, hardBlocked, drawbacks, signals
}

// evaluateGraderAgainstAnchors computes exact confusion-matrix & separation metrics
// against the isolated Golden Anchor Vault.
func evaluateGraderAgainstAnchors(spec FindingGraderSpec, anchors []GraderAnchor) GraderAnchorMetrics {
	m := GraderAnchorMetrics{
		TotalAnchors: len(anchors),
		EvaluatedAt:  time.Now().UTC(),
	}
	var sumTrue, sumFalse float64
	for _, a := range anchors {
		in := graderEvalInput{
			Category:        a.Category,
			VulnClass:       a.VulnClass,
			Severity:        a.Severity,
			Mode:            defaultString(a.Mode, "live"),
			Summary:         a.Summary,
			Expected:        a.Expected,
			Observed:        a.Observed,
			BaselineSnippet: a.BaselineSnippet,
			ProofSnippet:    a.ProofSnippet,
			Checks:          a.Checks,
		}
		sc, verdict, _, dbs, sigs := evaluateItemWithGrader(spec, in)
		passed := (verdict == "likely_true")
		isTrue := strings.EqualFold(a.GoldLabel, "confirmed")
		correct := (isTrue && passed) || (!isTrue && !passed)

		if isTrue {
			m.TruePositiveTotal++
			sumTrue += sc
			if passed {
				m.TruePositivePassed++
			}
		} else {
			m.FalsePositiveTotal++
			sumFalse += sc
			if passed {
				m.FalsePositiveLeaked++
			} else {
				m.FalsePositiveBlocked++
			}
		}
		var ids []string
		for _, h := range dbs {
			ids = append(ids, h.RuleID)
		}
		for _, h := range sigs {
			ids = append(ids, h.RuleID)
		}
		m.CaseResults = append(m.CaseResults, GraderAnchorCaseResult{
			AnchorID:   a.ID,
			Title:      a.Title,
			GoldLabel:  a.GoldLabel,
			Score:      sc,
			Passed:     passed,
			Verdict:    verdict,
			Correct:    correct,
			MatchedIDs: ids,
		})
	}
	if m.TruePositiveTotal > 0 {
		m.AnchorRecall = math.Round((float64(m.TruePositivePassed)/float64(m.TruePositiveTotal))*1000) / 1000
		m.MeanTrueScore = math.Round((sumTrue/float64(m.TruePositiveTotal))*1000) / 1000
	}
	if m.FalsePositiveTotal > 0 {
		m.FalsePositiveLeakRate = math.Round((float64(m.FalsePositiveLeaked)/float64(m.FalsePositiveTotal))*1000) / 1000
		m.MeanFalseScore = math.Round((sumFalse/float64(m.FalsePositiveTotal))*1000) / 1000
	}
	predPos := m.TruePositivePassed + m.FalsePositiveLeaked
	if predPos > 0 {
		m.AnchorPrecision = math.Round((float64(m.TruePositivePassed)/float64(predPos))*1000) / 1000
	}
	if m.AnchorRecall+m.AnchorPrecision > 0 {
		f1 := 2 * m.AnchorRecall * m.AnchorPrecision / (m.AnchorRecall + m.AnchorPrecision)
		m.F1Score = math.Round(f1*1000) / 1000
	}
	m.SeparationMargin = math.Round((m.MeanTrueScore-m.MeanFalseScore)*1000) / 1000
	return m
}

// checkDoubleRatchetGate enforces Who Verifies the Verifier? (2610.11464) anti-collapse invariants.
func checkDoubleRatchetGate(baseMetrics, candMetrics GraderAnchorMetrics) (promote bool, collapseGuard, reason string) {
	if candMetrics.TruePositiveTotal == 0 || candMetrics.FalsePositiveTotal == 0 {
		return false, "insufficient_anchors", "黄金锚点库必须同时包含真洞锚点与误报陷阱锚点，当前数量不足"
	}
	// 1. Guard against All-Pass Grader Collapse (passing false-positive traps).
	allowedLeak := math.Min(graderMaxAnchorFPLeakRate, baseMetrics.FalsePositiveLeakRate)
	if candMetrics.FalsePositiveLeakRate > allowedLeak+1e-9 {
		return false, "collapsed_all_pass", fmt.Sprintf(
			"防放水坍缩拦截：候选初筛器放行了 %d/%d 个黄金误报锚点（漏判率 %.1f%% > 允许上限 %.1f%%）",
			candMetrics.FalsePositiveLeaked, candMetrics.FalsePositiveTotal,
			candMetrics.FalsePositiveLeakRate*100, allowedLeak*100,
		)
	}
	// 2. Guard against All-Reject Grader Collapse (dropping true-positive recall).
	minRecall := math.Max(graderMinAnchorRecall, baseMetrics.AnchorRecall)
	if candMetrics.AnchorRecall+1e-9 < minRecall {
		return false, "collapsed_all_reject", fmt.Sprintf(
			"防一刀切坍缩拦截：候选初筛器真洞锚点召回率降至 %.1f%%（要求 >= %.1f%%，命中 %d/%d）",
			candMetrics.AnchorRecall*100, minRecall*100,
			candMetrics.TruePositivePassed, candMetrics.TruePositiveTotal,
		)
	}
	// 3. Strict Double-Ratchet Progress: must strictly improve F1 OR widen separation margin (>= +0.03) without F1 loss.
	if candMetrics.F1Score > baseMetrics.F1Score+1e-6 {
		return true, "", fmt.Sprintf(
			"通过双棘轮锚点门禁：黄金锚点 F1 从 %.3f 提升至 %.3f（召回率 %.1f%%，误报漏放 %d/%d，区分度裕量 %.3f）",
			baseMetrics.F1Score, candMetrics.F1Score, candMetrics.AnchorRecall*100,
			candMetrics.FalsePositiveLeaked, candMetrics.FalsePositiveTotal, candMetrics.SeparationMargin,
		)
	}
	if math.Abs(candMetrics.F1Score-baseMetrics.F1Score) <= 1e-6 &&
		candMetrics.SeparationMargin >= baseMetrics.SeparationMargin+0.03 {
		return true, "", fmt.Sprintf(
			"通过双棘轮锚点门禁：保持 F1=%.3f 零误报漏放，真假洞得分区分裕量从 %.3f 拓宽至 %.3f",
			candMetrics.F1Score, baseMetrics.SeparationMargin, candMetrics.SeparationMargin,
		)
	}
	return false, "no_ratchet_gain", fmt.Sprintf(
		"未产生严格正向增益：候选 F1=%.3f / 区分裕量=%.3f 未显著优于当前生效版本（F1=%.3f / 区分裕量=%.3f），保持现行初筛器",
		candMetrics.F1Score, candMetrics.SeparationMargin, baseMetrics.F1Score, baseMetrics.SeparationMargin,
	)
}

// ---------- Persistence Helpers ----------

func (s *Server) ensureGraderAnchorsLocked(st *evolutionState) ([]GraderAnchor, error) {
	raw, err := os.ReadFile(st.anchorVaultPath())
	if errors.Is(err, os.ErrNotExist) {
		seeds := defaultSeedGraderAnchors()
		if wErr := st.writeHarness2JSON(st.anchorVaultPath(), seeds); wErr != nil {
			return nil, wErr
		}
		return seeds, nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return []GraderAnchor{}, nil
	}
	var items []GraderAnchor
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	// Idempotently backfill newly added builtin logic anchors on existing vaults.
	existing := make(map[string]bool, len(items))
	for _, a := range items {
		existing[a.ID] = true
	}
	changed := false
	for _, seed := range defaultSeedGraderAnchors() {
		if seed.BuiltinSeed && !existing[seed.ID] {
			items = append(items, seed)
			existing[seed.ID] = true
			changed = true
		}
	}
	if changed {
		_ = st.writeHarness2JSON(st.anchorVaultPath(), items)
	}
	return items, nil
}

func (s *Server) ensureGradersLocked(st *evolutionState, anchors []GraderAnchor) ([]FindingGraderSpec, error) {
	raw, err := os.ReadFile(st.gradersPath())
	if errors.Is(err, os.ErrNotExist) || strings.TrimSpace(string(raw)) == "" {
		def := defaultBuiltinFindingGrader()
		metrics := evaluateGraderAgainstAnchors(def, anchors)
		def.AnchorMetrics = &metrics
		list := []FindingGraderSpec{def}
		if wErr := st.writeHarness2JSON(st.gradersPath(), list); wErr != nil {
			return nil, wErr
		}
		return list, nil
	}
	if err != nil {
		return nil, err
	}
	var list []FindingGraderSpec
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	hasActive := false
	upgradedBuiltin := false
	def := defaultBuiltinFindingGrader()
	requiredBuiltinRuleIDs := []string{"det-unvalidated-low-info", "det-soft-error-200", "det-missing-state-readback", "det-excluded-low-value-vuln"}
	for i := range list {
		if list[i].ID == "fg-v1-builtin" {
			haveIDs := map[string]bool{}
			havePrims := map[string]bool{}
			for _, r := range list[i].Rules {
				haveIDs[r.ID] = true
				if r.Primitive != "" {
					havePrims[r.Primitive] = true
				}
			}
			added := false
			for _, reqID := range requiredBuiltinRuleIDs {
				if haveIDs[reqID] {
					continue
				}
				for _, r := range def.Rules {
					if r.ID == reqID && (r.Primitive == "" || !havePrims[r.Primitive]) {
						list[i].Rules = append(list[i].Rules, r)
						haveIDs[r.ID] = true
						if r.Primitive != "" {
							havePrims[r.Primitive] = true
						}
						added = true
						break
					}
				}
			}
			if added {
				m := evaluateGraderAgainstAnchors(list[i], anchors)
				list[i].AnchorMetrics = &m
				upgradedBuiltin = true
			}
		}
		if list[i].Status == "active" {
			hasActive = true
			if list[i].AnchorMetrics == nil {
				m := evaluateGraderAgainstAnchors(list[i], anchors)
				list[i].AnchorMetrics = &m
			}
		}
	}
	if !hasActive {
		def := defaultBuiltinFindingGrader()
		m := evaluateGraderAgainstAnchors(def, anchors)
		def.AnchorMetrics = &m
		list = append([]FindingGraderSpec{def}, list...)
		upgradedBuiltin = true
	}
	if upgradedBuiltin {
		_ = st.writeHarness2JSON(st.gradersPath(), list)
	}
	return list, nil
}

func (s *Server) activeFindingGrader() (FindingGraderSpec, []GraderAnchor, error) {
	st := s.evolutionState()
	if st == nil {
		return FindingGraderSpec{}, nil, errors.New("evolution state unavailable")
	}
	st.graderMu.Lock()
	defer st.graderMu.Unlock()
	anchors, err := s.ensureGraderAnchorsLocked(st)
	if err != nil {
		return FindingGraderSpec{}, nil, err
	}
	graders, err := s.ensureGradersLocked(st, anchors)
	if err != nil {
		return FindingGraderSpec{}, nil, err
	}
	for _, g := range graders {
		if g.Status == "active" {
			return g, anchors, nil
		}
	}
	return graders[0], anchors, nil
}

func (s *Server) saveGraderAnchor(in GraderAnchor) (*GraderAnchor, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	in.Title = strings.TrimSpace(in.Title)
	in.GoldLabel = strings.ToLower(strings.TrimSpace(in.GoldLabel))
	if in.GoldLabel != "confirmed" && in.GoldLabel != "false_positive" {
		return nil, errors.New("gold_label 必须为 confirmed 或 false_positive")
	}
	in.ProofSnippet = strings.TrimSpace(in.ProofSnippet)
	if in.Title == "" || in.ProofSnippet == "" {
		return nil, errors.New("锚点标题与证明片段（proof_snippet）不能为空")
	}
	in.Category = inferGraderCategory(in.Category, in.VulnClass)
	if in.Mode == "" {
		in.Mode = "live"
	}
	now := time.Now().UTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.CreatedBy == "" {
		in.CreatedBy = "human-operator"
	}

	st.graderMu.Lock()
	defer st.graderMu.Unlock()
	anchors, err := s.ensureGraderAnchorsLocked(st)
	if err != nil {
		return nil, err
	}
	// Deduplicate by SourceFindingID if >0, or explicit ID.
	if in.ID == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", in.GoldLabel, in.Title, now.UnixNano())))
		in.ID = "anc-" + hex.EncodeToString(sum[:6])
	}
	replaced := false
	for i := range anchors {
		if anchors[i].ID == in.ID || (in.SourceFindingID > 0 && anchors[i].SourceFindingID == in.SourceFindingID) {
			in.ID = anchors[i].ID
			anchors[i] = in
			replaced = true
			break
		}
	}
	if !replaced {
		anchors = append([]GraderAnchor{in}, anchors...)
	}
	if err := st.writeHarness2JSON(st.anchorVaultPath(), anchors); err != nil {
		return nil, err
	}
	// Recompute active grader metrics against updated Anchor Vault.
	if graders, gErr := s.ensureGradersLocked(st, anchors); gErr == nil {
		for i := range graders {
			if graders[i].Status == "active" {
				m := evaluateGraderAgainstAnchors(graders[i], anchors)
				graders[i].AnchorMetrics = &m
			}
		}
		_ = st.writeHarness2JSON(st.gradersPath(), graders)
	}
	cp := in
	return &cp, nil
}

func (s *Server) deleteGraderAnchor(id string) error {
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	st.graderMu.Lock()
	defer st.graderMu.Unlock()
	anchors, err := s.ensureGraderAnchorsLocked(st)
	if err != nil {
		return err
	}
	kept := make([]GraderAnchor, 0, len(anchors))
	found := false
	for _, a := range anchors {
		if a.ID == id {
			found = true
			continue
		}
		kept = append(kept, a)
	}
	if !found {
		return fmt.Errorf("anchor %q not found", id)
	}
	if err := st.writeHarness2JSON(st.anchorVaultPath(), kept); err != nil {
		return err
	}
	if graders, gErr := s.ensureGradersLocked(st, kept); gErr == nil {
		for i := range graders {
			if graders[i].Status == "active" {
				m := evaluateGraderAgainstAnchors(graders[i], kept)
				graders[i].AnchorMetrics = &m
			}
		}
		_ = st.writeHarness2JSON(st.gradersPath(), graders)
	}
	return nil
}

// harvestHumanAnchorFromFinding extracts a human-verified finding (and its baseline/proof
// snapshots) into the isolated Golden Anchor Vault. Only invoked for human verdicts!
func (s *Server) harvestHumanAnchorFromFinding(ctx context.Context, findingID int64, forcedLabel, createdBy string) (*GraderAnchor, error) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return nil, errors.New("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return nil, fmt.Errorf("finding #%d not found", findingID)
	}
	gold := strings.ToLower(strings.TrimSpace(forcedLabel))
	if gold == "" {
		if strings.EqualFold(f.VerificationState, "confirmed") || f.Status == db.FindingConfirmed || f.Status == db.FindingFixed || f.Status == db.FindingResolved {
			gold = "confirmed"
		} else if strings.EqualFold(f.VerificationState, "false_positive") || f.Status == db.FindingFalsePositive {
			gold = "false_positive"
		}
	}
	if gold != "confirmed" && gold != "false_positive" {
		return nil, fmt.Errorf("finding #%d 尚未确认真洞或误报结论（可显式指定 gold_label）", findingID)
	}

	ver, _ := s.m.pg.FindingVerification(ctx, findingID)
	var baseSnap, proofSnap string
	for _, sn := range ver.Snapshots {
		switch sn.Ref.Role {
		case "baseline":
			if baseSnap == "" {
				baseSnap = redactScenarioText(preview(sn.Content, 2400))
			}
		case "proof":
			if proofSnap == "" {
				proofSnap = redactScenarioText(preview(sn.Content, 2400))
			}
		}
	}
	if proofSnap == "" {
		proofSnap = redactScenarioText(preview(defaultString(f.Evidence, f.Summary), 2400))
	}
	cat := inferGraderCategory("", f.VulnClass)
	mode := "live"
	var expected, observed string
	var checks map[string]bool
	if ver.Validation != nil {
		cat = inferGraderCategory(ver.Validation.Category, f.VulnClass)
		mode = defaultString(ver.Validation.Mode, "live")
		expected = redactScenarioText(ver.Validation.Expected)
		observed = redactScenarioText(ver.Validation.Observed)
		checks = ver.Validation.Checks
	}
	title := defaultString(strings.TrimSpace(f.Name), strings.TrimSpace(f.VulnClass))
	if title == "" {
		title = fmt.Sprintf("Finding #%d", findingID)
	}
	return s.saveGraderAnchor(GraderAnchor{
		Title:           fmt.Sprintf("[#%d] %s", findingID, title),
		GoldLabel:       gold,
		Category:        cat,
		VulnClass:       f.VulnClass,
		Severity:        f.Severity,
		Mode:            mode,
		Summary:         redactScenarioText(f.Summary),
		Expected:        expected,
		Observed:        observed,
		BaselineSnippet: baseSnap,
		ProofSnippet:    proofSnap,
		Checks:          checks,
		SourceFindingID: findingID,
		CreatedBy:       defaultString(createdBy, "human-operator"),
	})
}

// ---------- Live Finding Pre-Grading ----------

func (s *Server) gradeFindingByID(ctx context.Context, findingID int64) (*FindingGradeEvaluation, error) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return nil, errors.New("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return nil, fmt.Errorf("finding #%d not found", findingID)
	}
	spec, _, err := s.activeFindingGrader()
	if err != nil {
		return nil, err
	}

	ver, _ := s.m.pg.FindingVerification(ctx, findingID)
	var baseSnap, proofSnap string
	for _, sn := range ver.Snapshots {
		switch sn.Ref.Role {
		case "baseline":
			if baseSnap == "" {
				baseSnap = sn.Content
			}
		case "proof":
			if proofSnap == "" {
				proofSnap = sn.Content
			}
		}
	}
	if proofSnap == "" {
		proofSnap = defaultString(f.Evidence, f.Summary)
	}
	in := graderEvalInput{
		VulnClass:       f.VulnClass,
		Severity:        f.Severity,
		Mode:            "static",
		Summary:         f.Summary,
		BaselineSnippet: baseSnap,
		ProofSnippet:    proofSnap,
	}
	if ver.Validation != nil {
		in.Category = ver.Validation.Category
		in.Mode = ver.Validation.Mode
		in.Expected = ver.Validation.Expected
		in.Observed = ver.Validation.Observed
		in.Checks = ver.Validation.Checks
	}
	sc, verdict, hardBlocked, dbs, sigs := evaluateItemWithGrader(spec, in)

	var explainParts []string
	switch verdict {
	case "likely_true":
		explainParts = append(explainParts, fmt.Sprintf("初筛通过（得分 %.2f >= %.2f）：证据具备明确跨边界差异且未命中已知误报陷阱", sc, spec.PassThreshold))
	case "high_fp_risk":
		explainParts = append(explainParts, fmt.Sprintf("高疑似误报预警（得分 %.2f）：命中确定性误报缺陷特征", sc))
	default:
		explainParts = append(explainParts, fmt.Sprintf("待人工/复测重点核实（得分 %.2f）：未命中硬性误报但正向差分信号较弱", sc))
	}
	for _, d := range dbs {
		explainParts = append(explainParts, fmt.Sprintf("[-%.2f %s] %s", math.Abs(d.WeightDelta), d.RuleName, d.Reason))
	}
	var tid int64
	if f.TaskID != nil {
		tid = *f.TaskID
	}
	eval := FindingGradeEvaluation{
		FindingID:          f.ID,
		TaskID:             tid,
		Title:              defaultString(strings.TrimSpace(f.Name), f.VulnClass),
		VulnClass:          f.VulnClass,
		Category:           inferGraderCategory(in.Category, f.VulnClass),
		Severity:           f.Severity,
		VerificationState:  f.VerificationState,
		GraderID:           spec.ID,
		GraderVersion:      spec.Version,
		Score:              sc,
		Verdict:            verdict,
		HardBlocked:        hardBlocked,
		SummaryExplanation: strings.Join(explainParts, "；"),
		TriggeredDrawbacks: dbs,
		TriggeredSignals:   sigs,
		EvaluatedAt:        time.Now().UTC(),
	}
	_ = s.upsertFindingGradeEvaluation(eval)
	return &eval, nil
}

func (s *Server) upsertFindingGradeEvaluation(ev FindingGradeEvaluation) error {
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	st.graderMu.Lock()
	defer st.graderMu.Unlock()
	var list []FindingGradeEvaluation
	if raw, err := os.ReadFile(st.graderEvaluationsPath()); err == nil && strings.TrimSpace(string(raw)) != "" {
		_ = json.Unmarshal(raw, &list)
	}
	replaced := false
	for i := range list {
		if list[i].FindingID == ev.FindingID {
			list[i] = ev
			replaced = true
			break
		}
	}
	if !replaced {
		list = append([]FindingGradeEvaluation{ev}, list...)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].EvaluatedAt.After(list[j].EvaluatedAt) })
	if len(list) > graderMaxEvaluationsHistory {
		list = list[:graderMaxEvaluationsHistory]
	}
	return st.writeHarness2JSON(st.graderEvaluationsPath(), list)
}

func (s *Server) listFindingGradeEvaluations(limit int) []FindingGradeEvaluation {
	st := s.evolutionState()
	if st == nil {
		return []FindingGradeEvaluation{}
	}
	st.graderMu.Lock()
	defer st.graderMu.Unlock()
	raw, err := os.ReadFile(st.graderEvaluationsPath())
	if err != nil || strings.TrimSpace(string(raw)) == "" {
		return []FindingGradeEvaluation{}
	}
	var list []FindingGradeEvaluation
	if json.Unmarshal(raw, &list) != nil {
		return []FindingGradeEvaluation{}
	}
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list
}

func (s *Server) getFindingGradeEvaluation(findingID int64) *FindingGradeEvaluation {
	for _, ev := range s.listFindingGradeEvaluations(0) {
		if ev.FindingID == findingID {
			cp := ev
			return &cp
		}
	}
	return nil
}

// ---------- Double-Ratchet Co-Evolution of Inspectable Grader ----------

func (s *Server) evolveFindingGrader(ctx context.Context, trigger, customFocus string) (*GraderEvolutionRun, error) {
	prov, err := s.evolutionProviderForAgent(evolverAgentKey)
	if err != nil {
		prov, err = s.evolutionProviderForAgent("worker")
		if err != nil {
			return nil, err
		}
	}
	return s.evolveFindingGraderWithProvider(ctx, prov, trigger, customFocus)
}

func (s *Server) evolveFindingGraderWithProvider(ctx context.Context, prov llm.RequestProvider, trigger, customFocus string) (*GraderEvolutionRun, error) {
	if prov == nil {
		return nil, errors.New("LLM provider unavailable")
	}
	started := time.Now().UTC()
	activeSpec, anchors, err := s.activeFindingGrader()
	if err != nil {
		return nil, err
	}

	// Gather PUBLIC failure/FP signals (NEVER expose anchor_vault.json to the LLM proposer!).
	clusterSummary := strings.TrimSpace(customFocus)
	if clusterSummary == "" {
		var lines []string
		if lib, lErr := s.listHarness2Library("", "", "", 12); lErr == nil {
			for _, e := range lib {
				if e.Outcome == "rejected" || strings.Contains(e.Title, "误报") || strings.Contains(e.Lesson, "误报") {
					lines = append(lines, fmt.Sprintf("- %s：%s", e.Title, preview(e.Lesson, 140)))
				}
			}
		}
		if len(lines) == 0 {
			lines = append(lines, "- GraphQL PERSISTED_QUERY_NOT_FOUND 或 Introspection disabled 报错被误报为越权/注入；静态缓存 304/404 默认页被误判为接口差异。")
		}
		clusterSummary = strings.Join(lines, "\n")
	}

	rulesJSON, _ := json.MarshalIndent(activeSpec.Rules, "", "  ")
	sys := "你是 LANSU 可解释漏洞初筛评分器元进化器（Co-Evolving Inspectable Grader Synthesizer）。你不能访问隐藏黄金锚点集，只能基于当前规则表与近期误报/漏报聚类现象，提出 1~3 条高精度确定性正则检测器（drawback_regex 或 signal_regex）。严禁编写宽泛通配正则（如 .*）导致真洞误杀或误报放水。只输出合法 JSON 数组。"
	user := fmt.Sprintf(`当前生效初筛器（v%d, pass_threshold=%.2f）：
%s

近期观测到的待覆盖误报/边界现象（不含隐藏锚点）：
%s

请输出 1~3 条新增或增强的 GraderDetectorRule JSON 数组，每个对象包含：
- id: 简短唯一 ID（如 "det-graphql-persisted-err"）
- name: 简短中文名称
- kind: "drawback_regex"（命中扣分防误报）或 "signal_regex"（命中加分识真洞）
- category_scope: "*" | "access_control" | "xss" | "sqli" | "information_disclosure" | "configuration"
- target_field: "proof" | "baseline" | "observed" | "summary" | "any"
- pattern: 精确 Go 正则表达式（必须合法且高特异性，严禁匹配正常真洞响应）
- weight_delta: 浮点数（drawback 填 -0.50 ~ -0.20；signal 填 +0.10 ~ +0.25）
- hard_block: 布尔值（仅确凿无疑的误报页面填 true）
- reason: 审计解释文案（不超过 80 字）`,
		activeSpec.Version, activeSpec.PassThreshold, string(rulesJSON), clusterSummary,
	)

	temp := 0.2
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:      []string{sys},
		Messages:    []llm.ChatMessage{llm.UserText(user)},
		MaxTokens:   4096,
		Temperature: &temp,
	})
	if err != nil {
		return nil, err
	}
	proposed, err := parseProposedGraderRules(msg.Text())
	if err != nil {
		return nil, err
	}

	// Build candidate grader on top of activeSpec.
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%d", activeSpec.Version+1, started.UnixNano())))
	runID := "grun-" + hex.EncodeToString(sum[:5])
	candSpec := activeSpec
	candSpec.ID = fmt.Sprintf("fg-v%d-%s", activeSpec.Version+1, hex.EncodeToString(sum[:3]))
	candSpec.Version = activeSpec.Version + 1
	candSpec.Name = fmt.Sprintf("Inspectable PreGrader v%d（双棘轮演化）", activeSpec.Version+1)
	candSpec.SourceRunID = runID
	candSpec.CreatedAt = started
	candSpec.UpdatedAt = started

	mergedRules := append([]GraderDetectorRule{}, activeSpec.Rules...)
	for _, pr := range proposed {
		replaced := false
		for i := range mergedRules {
			if mergedRules[i].ID == pr.ID {
				mergedRules[i] = pr
				replaced = true
				break
			}
		}
		if !replaced {
			mergedRules = append(mergedRules, pr)
		}
	}
	candSpec.Rules = mergedRules

	// Audit both baseline and candidate against the HIDDEN Anchor Vault!
	baseMetrics := evaluateGraderAgainstAnchors(activeSpec, anchors)
	candMetrics := evaluateGraderAgainstAnchors(candSpec, anchors)
	promote, collapseGuard, reason := checkDoubleRatchetGate(baseMetrics, candMetrics)
	candSpec.AnchorMetrics = &candMetrics

	st := s.evolutionState()
	st.graderMu.Lock()
	graders, _ := s.ensureGradersLocked(st, anchors)
	if promote {
		candSpec.Status = "active"
		for i := range graders {
			if graders[i].Status == "active" {
				graders[i].Status = "archived"
			}
		}
	} else {
		candSpec.Status = "rejected"
	}
	graders = append([]FindingGraderSpec{candSpec}, graders...)
	if len(graders) > 30 {
		graders = graders[:30]
	}
	_ = st.writeHarness2JSON(st.gradersPath(), graders)

	var runs []GraderEvolutionRun
	if raw, rErr := os.ReadFile(st.graderRunsPath()); rErr == nil && strings.TrimSpace(string(raw)) != "" {
		_ = json.Unmarshal(raw, &runs)
	}
	runRec := GraderEvolutionRun{
		RunID:             runID,
		Trigger:           defaultString(trigger, "manual"),
		ClusterSummary:    preview(clusterSummary, 400),
		ProposedRules:     proposed,
		BaselineGraderID:  activeSpec.ID,
		CandidateGraderID: candSpec.ID,
		BaselineMetrics:   baseMetrics,
		CandidateMetrics:  candMetrics,
		Promoted:          promote,
		CollapseGuard:     collapseGuard,
		DecisionReason:    reason,
		StartedAt:         started,
		FinishedAt:        time.Now().UTC(),
	}
	runs = append([]GraderEvolutionRun{runRec}, runs...)
	if len(runs) > graderMaxRunsHistory {
		runs = runs[:graderMaxRunsHistory]
	}
	_ = st.writeHarness2JSON(st.graderRunsPath(), runs)
	st.graderMu.Unlock()

	evStatus := "skipped"
	if promote {
		evStatus = "ok"
	} else if collapseGuard == "collapsed_all_pass" || collapseGuard == "collapsed_all_reject" {
		evStatus = "rolled_back"
	}
	s.recordEvolutionAutoEvent("finding_grader_evolved", candSpec.ID, evStatus,
		fmt.Sprintf("初筛裁判双棘轮演化 %s：%s", runID, map[bool]string{true: "晋级上线", false: "门禁拦截"}[promote]),
		reason)
	return &runRec, nil
}

func parseProposedGraderRules(raw string) ([]GraderDetectorRule, error) {
	text := stripJSONFence(raw)
	var rows []GraderDetectorRule
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		if sIdx, eIdx := strings.IndexByte(text, '['), strings.LastIndexByte(text, ']'); sIdx >= 0 && eIdx > sIdx {
			if aErr := json.Unmarshal([]byte(text[sIdx:eIdx+1]), &rows); aErr != nil {
				return nil, fmt.Errorf("parse grader rules: %w", aErr)
			}
		} else {
			return nil, fmt.Errorf("parse grader rules: %w", err)
		}
	}
	var valid []GraderDetectorRule
	for i, r := range rows {
		r.Name = strings.TrimSpace(r.Name)
		r.Pattern = strings.TrimSpace(r.Pattern)
		r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
		if r.Kind != "drawback_regex" && r.Kind != "signal_regex" {
			continue
		}
		if r.Name == "" || r.Pattern == "" {
			continue
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			continue
		}
		if r.ID == "" {
			r.ID = fmt.Sprintf("det-evo-%d", i+1)
		}
		if r.CategoryScope == "" {
			r.CategoryScope = "*"
		}
		if r.TargetField == "" {
			r.TargetField = "proof"
		}
		if r.Kind == "drawback_regex" && r.WeightDelta >= 0 {
			r.WeightDelta = -0.35
		}
		if r.Kind == "signal_regex" && r.WeightDelta <= 0 {
			r.WeightDelta = 0.15
		}
		r.WeightDelta = math.Max(-0.80, math.Min(0.50, r.WeightDelta))
		r.Enabled = true
		if r.Reason == "" {
			r.Reason = r.Name
		}
		valid = append(valid, r)
		if len(valid) >= 4 {
			break
		}
	}
	if len(valid) == 0 {
		return nil, errors.New("no valid inspectable detector rules synthesized")
	}
	return valid, nil
}

// ---------- HTTP Operator APIs (/api/evolution/grader/*) ----------

func (s *Server) graderStatusAPI(w http.ResponseWriter, r *http.Request) {
	st := s.evolutionState()
	if st == nil {
		writeErr(w, 500, "evolution state unavailable")
		return
	}
	active, anchors, err := s.activeFindingGrader()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	metrics := evaluateGraderAgainstAnchors(active, anchors)
	active.AnchorMetrics = &metrics

	st.graderMu.Lock()
	graders, _ := s.ensureGradersLocked(st, anchors)
	var runs []GraderEvolutionRun
	if raw, rErr := os.ReadFile(st.graderRunsPath()); rErr == nil && strings.TrimSpace(string(raw)) != "" {
		_ = json.Unmarshal(raw, &runs)
	}
	st.graderMu.Unlock()

	evals := s.listFindingGradeEvaluations(40)
	tpCount, fpCount, humanCount := 0, 0, 0
	for _, a := range anchors {
		if a.GoldLabel == "confirmed" {
			tpCount++
		} else {
			fpCount++
		}
		if !a.BuiltinSeed {
			humanCount++
		}
	}
	likelyTrue, highFP, needsFocus := 0, 0, 0
	for _, ev := range evals {
		switch ev.Verdict {
		case "likely_true":
			likelyTrue++
		case "high_fp_risk":
			highFP++
		default:
			needsFocus++
		}
	}
	if len(runs) > 10 {
		runs = runs[:10]
	}
	writeJSON(w, 200, map[string]any{
		"ok":            true,
		"active_grader": active,
		"graders":       graders,
		"anchor_vault": map[string]any{
			"total":           len(anchors),
			"true_positives":  tpCount,
			"false_positives": fpCount,
			"human_locked":    humanCount,
			"agent_isolated":  true,
		},
		"evaluations_summary": map[string]any{
			"total":              len(evals),
			"likely_true":        likelyTrue,
			"needs_human_focus":  needsFocus,
			"high_fp_risk":       highFP,
		},
		"evaluations": evals,
		"recent_runs": runs,
	})
}

func (s *Server) graderAnchorsListAPI(w http.ResponseWriter, r *http.Request) {
	st := s.evolutionState()
	if st == nil {
		writeErr(w, 500, "evolution state unavailable")
		return
	}
	st.graderMu.Lock()
	anchors, err := s.ensureGraderAnchorsLocked(st)
	st.graderMu.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(anchors), "anchors": anchors})
}

func (s *Server) graderAnchorSaveAPI(w http.ResponseWriter, r *http.Request) {
	var in GraderAnchor
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	saved, err := s.saveGraderAnchor(in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "anchor": saved})
}

func (s *Server) graderAnchorDeleteAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.deleteGraderAnchor(id); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": id})
}

func (s *Server) graderAnchorFromFindingAPI(w http.ResponseWriter, r *http.Request) {
	fid, ok := pathInt(r, "id")
	if !ok || fid <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var body struct {
		GoldLabel string `json:"gold_label"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	saved, err := s.harvestHumanAnchorFromFinding(r.Context(), fid, body.GoldLabel, "human-operator")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "anchor": saved})
}

func (s *Server) graderSyncVerifiedAnchorsAPI(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 500, "database unavailable")
		return
	}
	findings, err := s.m.pg.ListFindings(200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	imported := 0
	for _, f := range findings {
		if f.VerificationState != "confirmed" && f.VerificationState != "false_positive" &&
			f.Status != db.FindingConfirmed && f.Status != db.FindingFalsePositive {
			continue
		}
		// Golden Anchor Vault invariant: only import findings with an explicit human verdict,
		// never unreviewed AI retester verdicts (prevents self-confirming anchor drift).
		v, vErr := s.m.pg.FindingVerification(r.Context(), f.ID)
		if vErr != nil {
			continue
		}
		hasHumanVerdict := false
		for _, rev := range v.Reviews {
			if strings.EqualFold(strings.TrimSpace(rev.Actor), "human") {
				hasHumanVerdict = true
				break
			}
		}
		if !hasHumanVerdict {
			continue
		}
		if _, hErr := s.harvestHumanAnchorFromFinding(r.Context(), f.ID, "", "auto-sync-verified"); hErr == nil {
			imported++
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "imported": imported})
}

func (s *Server) graderGradeFindingAPI(w http.ResponseWriter, r *http.Request) {
	fid, ok := pathInt(r, "id")
	if !ok || fid <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	ev, err := s.gradeFindingByID(r.Context(), fid)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "evaluation": ev})
}

func (s *Server) graderGradeBatchAPI(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 500, "database unavailable")
		return
	}
	findings, err := s.m.pg.ListFindings(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	graded, likelyTrue, highFP := 0, 0, 0
	for _, f := range findings {
		ev, gErr := s.gradeFindingByID(r.Context(), f.ID)
		if gErr != nil || ev == nil {
			continue
		}
		graded++
		if ev.Verdict == "likely_true" {
			likelyTrue++
		} else if ev.Verdict == "high_fp_risk" {
			highFP++
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"graded":      graded,
		"likely_true": likelyTrue,
		"high_fp_risk": highFP,
	})
}

func (s *Server) graderEvolveAPI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Focus string `json:"focus"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	run, err := s.evolveFindingGrader(ctx, "manual", body.Focus)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "run": run})
}

func (s *Server) graderActivateVersionAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		AutoHoldHighFPRisk *bool `json:"auto_hold_high_fp_risk"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	st := s.evolutionState()
	if st == nil {
		writeErr(w, 500, "evolution state unavailable")
		return
	}
	st.graderMu.Lock()
	defer st.graderMu.Unlock()
	anchors, err := s.ensureGraderAnchorsLocked(st)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	graders, err := s.ensureGradersLocked(st, anchors)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	targetIdx := -1
	for i := range graders {
		if graders[i].ID == id {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		writeErr(w, 404, "grader version not found")
		return
	}
	for i := range graders {
		if i == targetIdx {
			graders[i].Status = "active"
			if body.AutoHoldHighFPRisk != nil {
				graders[i].AutoHoldHighFPRisk = *body.AutoHoldHighFPRisk
			}
			m := evaluateGraderAgainstAnchors(graders[i], anchors)
			graders[i].AnchorMetrics = &m
			graders[i].UpdatedAt = time.Now().UTC()
		} else if graders[i].Status == "active" {
			graders[i].Status = "archived"
		}
	}
	if err := st.writeHarness2JSON(st.gradersPath(), graders); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[finding-grader] activated grader=%s version=v%d", graders[targetIdx].ID, graders[targetIdx].Version)
	writeJSON(w, 200, map[string]any{"ok": true, "active_grader": graders[targetIdx]})
}
