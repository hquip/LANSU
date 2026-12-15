package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var ErrVerificationConflict = errors.New("验证材料已改变，请重新读取并提交")
var ErrFindingAlreadyConfirmed = errors.New("该漏洞已确认，不能重新提交验证材料")

type ValidationRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Role string `json:"role"`
}
type FindingValidation struct {
	Version         int64           `json:"version"`
	EvidenceVersion int64           `json:"evidence_version"`
	Category        string          `json:"category"`
	Mode            string          `json:"mode"`
	Target          string          `json:"target"`
	Identity        string          `json:"identity"`
	Preconditions   string          `json:"preconditions"`
	Expected        string          `json:"expected"`
	Observed        string          `json:"observed"`
	Impact          string          `json:"impact"`
	Severity        string          `json:"severity"`
	SeverityReason  string          `json:"severity_reason"`
	Checks          map[string]bool `json:"checks"`
	Evidence        []ValidationRef `json:"evidence"`
}
type ValidationSnapshot struct {
	Ref        ValidationRef `json:"ref"`
	Tool       string        `json:"tool"`
	Content    string        `json:"content"`
	SHA256     string        `json:"sha256"`
	ObservedAt time.Time     `json:"observed_at"`
	Static     bool          `json:"static"`
	Source     string        `json:"source,omitempty"`
}
type FindingVerification struct {
	State           string               `json:"state"`
	Version         int64                `json:"version"`
	EvidenceVersion int64                `json:"evidence_version"`
	Validation      *FindingValidation   `json:"validation,omitempty"`
	Snapshots       []ValidationSnapshot `json:"snapshots"`
	Reviews         []VerificationReview `json:"reviews"`
	Suppressions    []Suppression        `json:"suppressions"`
}
type VerificationReview struct {
	Version         int64     `json:"version"`
	Actor           string    `json:"actor"`
	Verdict         string    `json:"verdict"`
	Reason          string    `json:"reason"`
	CounterEvidence string    `json:"counter_evidence"`
	CreatedAt       time.Time `json:"created_at"`
}
type Suppression struct {
	ID        int64     `json:"id"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
	Enabled   bool      `json:"enabled"`
}

var verificationChecks = map[string][]string{
	"access_control":         {"ownership_checked", "distinct_identities", "unauthorized_effect"},
	"business_logic":         {"business_invariant_violated", "baseline_compared"},
	"ssrf":                   {"server_side_fetch_verified", "internal_or_oob_confirmed"},
	"xss":                    {"execution_observed", "context_checked"},
	"sqli":                   {"repeatable_difference", "network_cache_errors_excluded"},
	"information_disclosure": {"sensitive_content_verified", "public_content_excluded", "access_boundary_checked"},
	"configuration":          {"security_boundary_violated"},
	"other":                  {"security_boundary_violated"},
}

// xssNoExecutionGuidance steers workers in browserless/read-only sandboxes to
// the static path instead of looping on browser installs; static stays candidate.
const xssNoExecutionGuidance = "尚未核实类型检查项: execution_observed。live XSS 需要浏览器/JS 引擎真实执行证据（弹窗、控制台、DOM 变更或受控回连）。若当前沙箱没有浏览器/JS 引擎（如只读、非 root），不要尝试安装或下载浏览器、JS 引擎，也不要反复以 live 重试；改用 mode=static 重新提交：以正常对照和原始响应证明 payload 未经编码落入可执行的 HTML/属性/JS 上下文后设置 context_checked，impact 写明执行未验证。static 验证保持候选状态，不进入确认，后续可由具备浏览器的环境复核。"

func ValidateFindingValidation(v FindingValidation) error {
	if v.Mode != "live" && v.Mode != "static" {
		return errors.New("mode 必须为 live 或 static")
	}
	checks, ok := verificationChecks[v.Category]
	if !ok {
		return errors.New("不支持的验证类型")
	}
	for name, value := range map[string]string{"target": v.Target, "identity": v.Identity, "preconditions": v.Preconditions, "expected": v.Expected, "observed": v.Observed, "impact": v.Impact, "severity_reason": v.SeverityReason} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s 必填；不适用时说明原因", name)
		}
		if len(value) > 16000 {
			return errors.New("验证说明过长")
		}
	}
	if !ValidSeverity(v.Severity) {
		return errors.New("严重性无效")
	}
	if len(v.Evidence) == 0 || len(v.Evidence) > 8 {
		return errors.New("需要 1..8 条真实执行或流量证据")
	}
	proofs, baselines := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	for _, ref := range v.Evidence {
		if ref.Kind != "command" && ref.Kind != "conversation_command" && ref.Kind != "traffic" {
			return errors.New("证据必须引用真实 command 或已绑定 traffic ID")
		}
		id := strings.TrimSpace(ref.ID)
		if id == "" {
			return errors.New("证据 ID 缺失或重复")
		}
		// One execution can legitimately carry more than one role (a single Bash
		// script that runs the control and the exploit); only the same role twice
		// on the same record is a duplicate. live still demands distinct records.
		key := ref.Kind + ":" + id
		if seen[key+":"+ref.Role] {
			return errors.New("证据 ID 缺失或重复：同一条执行记录的同一 role 只需提交一次")
		}
		seen[key+":"+ref.Role] = true
		switch ref.Role {
		case "proof":
			proofs[key] = true
		case "baseline":
			baselines[key] = true
		case "supporting":
		default:
			return errors.New("证据用途必须为 proof/baseline/supporting")
		}
	}
	if len(proofs) == 0 {
		return errors.New("缺少 proof 证据：至少一条证据的 role 必须为 proof（真正体现漏洞的那次执行）；全部标成 supporting/baseline 不能进入复核")
	}
	if v.Mode == "live" {
		if len(baselines) == 0 {
			return errors.New("live 验证需要独立的正常对照：把一次正常（未攻击）请求单独执行一次，用它的 ID 以 role=baseline 提交，不要只标 supporting。若正常对照与利用写在同一条 Bash 脚本里无法拆分，改用 mode=static 提交")
		}
		if err := checkLiveIndependence(baselines, proofs); err != nil {
			return err
		}
		if v.Category == "xss" && !v.Checks["execution_observed"] {
			return errors.New(xssNoExecutionGuidance)
		}
		missing := []string{}
		for _, key := range checks {
			if !v.Checks[key] {
				missing = append(missing, key)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("尚未核实类型检查项（以下为本次全部缺项，逐项核实后在 checks 内置为 true）: %s", describeChecks(missing))
		}
	}
	return nil
}

const liveSameExecutionGuidance = "live 的正常对照与漏洞证明必须是两条不同的执行记录：分别执行一次正常请求和一次漏洞请求，提交两个不同的 ID（role=baseline 与 role=proof）。两者由同一条命令或脚本一起产生时不构成独立对照，改用 mode=static 提交"

// checkLiveIndependence rejects a live submission whose baseline and proof
// share an execution. Callers pass canonical source keys once references are
// resolved, so different spellings of one execution cannot pass as two.
func checkLiveIndependence(baselines, proofs map[string]bool) error {
	for key := range proofs {
		if baselines[key] {
			return errors.New(liveSameExecutionGuidance)
		}
	}
	return nil
}

// checkSnapshotSources applies the duplicate-role and live-independence rules
// to the execution each reference actually resolved to. Snapshots stored
// before sources were recorded carry no Source and are skipped.
func checkSnapshotSources(mode string, snapshots []ValidationSnapshot) error {
	proofs, baselines := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	for _, s := range snapshots {
		if s.Source == "" {
			continue
		}
		if seen[s.Source+":"+s.Ref.Role] {
			return fmt.Errorf("证据 %s 与另一条同为 role=%s 的证据指向同一条执行记录，只需提交一次", s.Ref.ID, s.Ref.Role)
		}
		seen[s.Source+":"+s.Ref.Role] = true
		switch s.Ref.Role {
		case "proof":
			proofs[s.Source] = true
		case "baseline":
			baselines[s.Source] = true
		}
	}
	if mode != "live" {
		return nil
	}
	return checkLiveIndependence(baselines, proofs)
}

// checkDescriptions explains every per-category check key so a rejected
// submission says what still has to be verified instead of only naming a key.
var checkDescriptions = map[string]string{
	"ownership_checked":             "已核实目标资源归属于另一身份，不是测试账号自己的数据",
	"distinct_identities":           "用两个不同身份（受害者与越权者）各自实际请求做过对照",
	"unauthorized_effect":           "越权身份确实读到或改到了不该访问的数据，产生了实际效果",
	"business_invariant_violated":   "破坏了具体业务不变量（金额、状态流转、数量、次数等）",
	"baseline_compared":             "与正常业务流程的实际结果做过对照",
	"server_side_fetch_verified":    "已确认请求由服务端发起，不是本地或浏览器侧发出",
	"internal_or_oob_confirmed":     "命中内网资源或收到受控带外回连，不只是响应时间差异",
	"execution_observed":            "观察到脚本真实执行（弹窗、控制台、DOM 变更或受控回连）",
	"context_checked":               "已核实 payload 未经编码落入可执行的 HTML/属性/JS 上下文",
	"repeatable_difference":         "布尔、时间或报错差异可重复复现，不是单次偶发",
	"network_cache_errors_excluded": "已排除网络抖动、缓存和通用错误页等替代解释",
	"sensitive_content_verified":    "已核实泄露内容确为敏感数据，不是示例或占位内容",
	"public_content_excluded":       "已排除该内容本就公开或属于预期可见范围",
	"access_boundary_checked":       "已确认该内容跨越了实际访问边界，未授权也能取得",
	"security_boundary_violated":    "已确认突破了具体安全边界或配置约束，并说明实际影响",
}

func describeChecks(keys []string) string {
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		if desc := checkDescriptions[key]; desc != "" {
			parts = append(parts, key+"（"+desc+"）")
			continue
		}
		parts = append(parts, key)
	}
	return strings.Join(parts, "；")
}

// looksLikeEvidenceDigestID reports the forms a worker pastes for the ev_*
// digest IDs that get_investigation_progress lists as available_evidence.
func looksLikeEvidenceDigestID(id string) bool {
	lower := strings.ToLower(strings.TrimSpace(id))
	return strings.HasPrefix(lower, "ev_") || strings.HasPrefix(lower, "ev-")
}

// explorationEvidenceToolUseMap reads the ev_* -> tool_use_id pairs this task's
// own intents already checkpointed, so validation accepts the evidence IDs a
// worker reads back from get_investigation_progress. It is scoped to a single
// exploration and therefore never resolves another task's execution records.
func explorationEvidenceToolUseMap(ctx context.Context, tx *sql.Tx, expID int64) map[string]string {
	out := map[string]string{}
	if expID <= 0 {
		return out
	}
	// Identical executions in different intents share a digest; rows are
	// ordered oldest execution first so the newest one is what the map keeps.
	rows, err := tx.QueryContext(ctx, `SELECT lower(e->>'id'),e->>'tool_use_id'
FROM exploration_nodes n
CROSS JOIN LATERAL jsonb_array_elements(COALESCE(n.payload->'investigation'->'progress'->'evidence','[]'::jsonb)) e
LEFT JOIN LATERAL (SELECT max(a.id) AS latest FROM activity a WHERE a.exploration_id=n.exploration_id AND a.kind='tool_use' AND a.tool_use_id=e->>'tool_use_id') act ON true
WHERE n.exploration_id=$1 AND n.kind='intent' AND COALESCE(e->>'id','')<>'' AND COALESCE(e->>'tool_use_id','')<>''
ORDER BY act.latest ASC NULLS FIRST, n.id ASC`, expID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var digest, toolUse string
		if rows.Scan(&digest, &toolUse) == nil {
			out[digest] = toolUse
		}
	}
	return out
}

// resolveEvidenceDigestID maps an ev_* digest ID (exact, "ev-" spelling, wrong
// case, or an unambiguous prefix) to the tool_use_id it was recorded against.
// Every other ID, and any ev_* this task never recorded, is returned unchanged
// so the existing task-scoped lookups still decide whether it is real.
func resolveEvidenceDigestID(id string, byDigest map[string]string) string {
	trimmed := strings.TrimSpace(id)
	if len(byDigest) == 0 || !looksLikeEvidenceDigestID(trimmed) {
		return trimmed
	}
	candidate := strings.ToLower(trimmed)
	if strings.HasPrefix(candidate, "ev-") {
		candidate = "ev_" + candidate[len("ev-"):]
	}
	if toolUse, ok := byDigest[candidate]; ok {
		return toolUse
	}
	if len(candidate) >= len("ev_")+8 {
		match := ""
		for digest, toolUse := range byDigest {
			if strings.HasPrefix(digest, candidate) {
				if match != "" {
					return trimmed
				}
				match = toolUse
			}
		}
		if match != "" {
			return match
		}
	}
	return trimmed
}

// storedValidationMatches reports whether the stored validation already carries
// the identical material, which makes a losing concurrent submission a no-op
// instead of a conflict. Only the version counters may differ; any real change
// to the claim or its evidence still conflicts.
func storedValidationMatches(ctx context.Context, tx *sql.Tx, id int64, v FindingValidation, currentVersion, currentEvidence int64) bool {
	var payload []byte
	var storedVersion, storedEvidence int64
	if tx.QueryRowContext(ctx, `SELECT version,evidence_version,payload FROM finding_validations WHERE finding_id=$1`, id).Scan(&storedVersion, &storedEvidence, &payload) != nil {
		return false
	}
	// The stored row must still be the finding's current validation (no later
	// severity or traffic change), and the retry must have been built from the
	// same versions the stored submission was accepted against.
	if storedVersion != currentVersion || storedEvidence != currentEvidence || v.Version != storedVersion-1 || v.EvidenceVersion != storedEvidence {
		return false
	}
	var stored FindingValidation
	if json.Unmarshal(payload, &stored) != nil {
		return false
	}
	stored.Version, stored.EvidenceVersion = 0, 0
	v.Version, v.EvidenceVersion = 0, 0
	left, leftErr := json.Marshal(stored)
	right, rightErr := json.Marshal(v)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return bytes.Equal(left, right)
}
func validationFingerprint(v FindingValidation) string {
	body, _ := json.Marshal([]string{v.Category, strings.TrimSpace(v.Target), strings.TrimSpace(v.Identity), strings.TrimSpace(v.Preconditions), strings.TrimSpace(v.Expected)})
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
func (d *DB) SubmitFindingValidation(ctx context.Context, id int64, v FindingValidation, traffic []ValidationSnapshot) error {
	if err := ValidateFindingValidation(v); err != nil {
		return err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = LockFindingEvidenceTx(tx, id, nil); err != nil {
		return err
	}
	var task, exp sql.NullInt64
	var version, evidenceVersion int64
	var state, vulnClass string
	err = tx.QueryRowContext(ctx, `SELECT f.task_id,t.exploration_id,f.verification_version,f.evidence_version,f.verification_state,f.vulnclass FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE f.id=$1 FOR UPDATE OF f`, id).Scan(&task, &exp, &version, &evidenceVersion, &state, &vulnClass)
	if err != nil {
		return err
	}
	if state == "confirmed" {
		return ErrFindingAlreadyConfirmed
	}
	if expected := verificationCategory(vulnClass); expected != "" && expected != v.Category {
		return fmt.Errorf("该漏洞类别要求 %s 验证项", expected)
	}
	if !task.Valid || !exp.Valid {
		return errors.New("原任务不存在，无法提交新的验证")
	}
	if version != v.Version || evidenceVersion != v.EvidenceVersion {
		// Concurrent workers routinely submit the identical material for the same
		// finding; the one that loses the race is a no-op, not a conflict to fix.
		if storedValidationMatches(ctx, tx, id, v, version, evidenceVersion) {
			return nil
		}
		return ErrVerificationConflict
	}
	digestRefs := explorationEvidenceToolUseMap(ctx, tx, exp.Int64)
	snapshots := []ValidationSnapshot{}
	for _, ref := range v.Evidence {
		var snapshot ValidationSnapshot
		if ref.Kind == "command" || ref.Kind == "conversation_command" {
			refTrimmed := resolveEvidenceDigestID(stripValidationCommandPrefix(ref.Kind, ref.ID), digestRefs)
			commandID, parseErr := strconv.ParseInt(refTrimmed, 10, 64)
			var input, output string
			var sourceID int64
			var observed time.Time
			if ref.Kind == "conversation_command" {
				if parseErr == nil {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(r.detail,''),u.created_at,u.id FROM conversation_activities u JOIN conversation_activities r ON r.conversation_id=u.conversation_id AND r.tool_use_id=u.tool_use_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' JOIN finding_retests rt ON rt.conversation_id=u.conversation_id WHERE rt.finding_id=$2 AND (u.id=$1 OR r.id=$1) AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, commandID, id).Scan(&snapshot.Tool, &input, &output, &observed, &sourceID)
				} else if refTrimmed != "" {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(r.detail,''),u.created_at,u.id FROM conversation_activities u JOIN conversation_activities r ON r.conversation_id=u.conversation_id AND r.tool_use_id=u.tool_use_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' JOIN finding_retests rt ON rt.conversation_id=u.conversation_id WHERE rt.finding_id=$2 AND u.tool_use_id=$1 AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, refTrimmed, id).Scan(&snapshot.Tool, &input, &output, &observed, &sourceID)
				} else {
					return errors.New("command ID 无效")
				}
			} else {
				if parseErr == nil {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),r.detail,u.created_at,u.id FROM activity u JOIN activity r ON r.tool_use_id=u.tool_use_id AND r.exploration_id=u.exploration_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' WHERE (u.id=$1 OR r.id=$1) AND u.exploration_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, commandID, exp.Int64).Scan(&snapshot.Tool, &input, &output, &observed, &sourceID)
				} else if refTrimmed != "" {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),r.detail,u.created_at,u.id FROM activity u JOIN activity r ON r.tool_use_id=u.tool_use_id AND r.exploration_id=u.exploration_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' WHERE u.tool_use_id=$1 AND u.exploration_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, refTrimmed, exp.Int64).Scan(&snapshot.Tool, &input, &output, &observed, &sourceID)
				} else {
					return errors.New("command ID 无效")
				}
			}
			if err != nil {
				if looksLikeEvidenceDigestID(ref.ID) {
					return fmt.Errorf("证据 ID %q 无法在本任务内解析为真实执行记录：ev_* 证据 ID 只有在它所属意图把配对的 tool_use_id 记入进度后才能引用；请改用 get_finding_validation 返回的 recent_valid_command_evidence 里的 id 或 tool_use_id 提交", ref.ID)
				}
				return fmt.Errorf("执行记录不属于本任务或尚无结果: %w", err)
			}
			if len(input)+len(output) > 256<<10 {
				return errors.New("执行证据超过 256 KiB，请引用已执行的聚焦验证输出")
			}
			snapshot.Source = ref.Kind + ":" + strconv.FormatInt(sourceID, 10)
			snapshot.Content = "INPUT\n" + input + "\nOUTPUT\n" + output
			snapshot.ObservedAt = observed
			lower := strings.ToLower(snapshot.Tool)
			live := liveExecutionTool(lower)
			if strings.HasPrefix(lower, "mcp__apitest__") {
				switch strings.TrimPrefix(lower, "mcp__apitest__") {
				case "httpraw", "authmatrixtest", "idorprobe", "sqliautoprobe", "sqliprovepoc", "fuzzapiendpoints", "probeendpoints", "graphqlintrospect", "executeworkflow", "executeservicechange", "querypostgres", "querymysql", "querymssql", "mongofind", "essearch", "grpccall", "websocket_receive":
					live = true
				}
			}
			snapshot.Static = !live
			if ref.Role == "proof" && (lower == "write" || lower == "edit" || lower == "report_finding" || strings.Contains(lower, "finding_validation")) {
				return errors.New("写文件或上报工具不能作为漏洞证明")
			}
		} else {
			found := false
			for _, item := range traffic {
				if item.Ref.ID == ref.ID {
					snapshot = item
					found = true
					break
				}
			}
			if !found {
				return errors.New("流量正文未经过宿主校验")
			}
			var snapshotID string
			err = tx.QueryRowContext(ctx, `SELECT s.id FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 AND b.id::text=$2`, id, ref.ID).Scan(&snapshotID)
			if err != nil {
				return errors.New("流量绑定不属于该漏洞")
			}
			snapshot.Source = "traffic:" + snapshotID
		}
		snapshot.Ref = ref
		sum := sha256.Sum256([]byte(snapshot.Content))
		snapshot.SHA256 = hex.EncodeToString(sum[:])
		if v.Mode == "live" && ref.Role != "supporting" {
			if snapshot.Static {
				return fmt.Errorf("证据 %s（role=%s，工具 %s）不是实时执行记录：live 的 baseline 与 proof 必须引用一次真实网络或执行工具的结果，索引、静态分析和写文件不能替代。本任务任意意图或 Worker 在 72 小时内的真实执行记录都可以引用；确实无法实时执行时改用 mode=static", ref.ID, ref.Role, snapshot.Tool)
			}
			if snapshot.ObservedAt.Before(time.Now().Add(-72 * time.Hour)) {
				return fmt.Errorf("证据 %s（role=%s）的实际执行时间已超过 72 小时：live 验证需要 72 小时内的执行或捕获，请重新执行一次正常对照和一次漏洞请求后再提交", ref.ID, ref.Role)
			}
		}
		snapshots = append(snapshots, snapshot)
	}
	if err = checkSnapshotSources(v.Mode, snapshots); err != nil {
		return err
	}
	next := "evidence_ready"
	if v.Mode == "static" {
		next = "candidate"
	}
	fingerprintData := validationFingerprint(v)
	for _, snapshot := range snapshots {
		if snapshot.Ref.Role == "proof" || snapshot.Ref.Role == "baseline" {
			fingerprintData += snapshot.Ref.Role + snapshot.SHA256
		}
	}
	fingerprintHash := sha256.Sum256([]byte(fingerprintData))
	fingerprint := hex.EncodeToString(fingerprintHash[:])
	var suppressed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_suppressions WHERE task_id=$1 AND fingerprint=$2 AND enabled AND expires_at>now())`, task.Int64, fingerprint).Scan(&suppressed); err != nil {
		return err
	}
	if suppressed {
		next = "suppressed"
	}
	v.Version = version + 1
	payload, _ := json.Marshal(v)
	raw, _ := json.Marshal(snapshots)
	_, err = tx.ExecContext(ctx, `INSERT INTO finding_validations(finding_id,version,evidence_version,payload,snapshots,fingerprint) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(finding_id) DO UPDATE SET version=EXCLUDED.version,evidence_version=EXCLUDED.evidence_version,payload=EXCLUDED.payload,snapshots=EXCLUDED.snapshots,fingerprint=EXCLUDED.fingerprint,submitted_at=now()`, id, v.Version, evidenceVersion, string(payload), string(raw), fingerprint)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE findings SET verification_state=$2,verification_version=$3 WHERE id=$1`, id, next, v.Version)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='candidate',payload=jsonb_set(payload,'{verification_state}',to_jsonb($2::text)) WHERE id=(SELECT node_id FROM findings WHERE id=$1)`, id, next)
	if err != nil {
		return err
	}
	if err = withdrawFindingNotificationsTx(ctx, tx, id); err != nil {
		return err
	}
	if next == "evidence_ready" {
		_, err = tx.ExecContext(ctx, `INSERT INTO finding_review_queue(finding_id,version) VALUES($1,$2) ON CONFLICT(finding_id) DO UPDATE SET version=EXCLUDED.version,state='pending',conversation_id=NULL,read_indices='[]',read_ranges='{}',decision=NULL,reprobe_count=0,reprobe=NULL,transient_retries=0,next_attempt_at=NULL,error='',updated_at=now()`, id, v.Version)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE finding_review_queue SET state='obsolete',updated_at=now() WHERE finding_id=$1`, id)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) FindingVerification(ctx context.Context, id int64) (FindingVerification, error) {
	var value FindingVerification
	value.Snapshots = []ValidationSnapshot{}
	value.Reviews = []VerificationReview{}
	value.Suppressions = []Suppression{}
	if err := d.QueryRowContext(ctx, `SELECT verification_state,verification_version,evidence_version FROM findings WHERE id=$1`, id).Scan(&value.State, &value.Version, &value.EvidenceVersion); err != nil {
		return value, err
	}
	var payload, snapshots []byte
	err := d.QueryRowContext(ctx, `SELECT payload,snapshots FROM finding_validations WHERE finding_id=$1`, id).Scan(&payload, &snapshots)
	if err != nil && err != sql.ErrNoRows {
		return value, err
	}
	if err == nil {
		json.Unmarshal(payload, &value.Validation)
		json.Unmarshal(snapshots, &value.Snapshots)
	}
	rows, err := d.QueryContext(ctx, `SELECT version,actor,verdict,reason,counter_evidence,created_at FROM finding_verification_reviews WHERE finding_id=$1 ORDER BY id DESC LIMIT 50`, id)
	if err != nil {
		return value, err
	}
	for rows.Next() {
		var r VerificationReview
		if err = rows.Scan(&r.Version, &r.Actor, &r.Verdict, &r.Reason, &r.CounterEvidence, &r.CreatedAt); err != nil {
			rows.Close()
			return value, err
		}
		value.Reviews = append(value.Reviews, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return value, err
	}
	rows, err = d.QueryContext(ctx, `SELECT id,reason,expires_at,enabled FROM finding_suppressions WHERE finding_id=$1 ORDER BY id DESC`, id)
	if err != nil {
		return value, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Suppression
		if err = rows.Scan(&r.ID, &r.Reason, &r.ExpiresAt, &r.Enabled); err != nil {
			return value, err
		}
		value.Suppressions = append(value.Suppressions, r)
	}
	return value, rows.Err()
}
func (d *DB) ReviewFindingVerification(ctx context.Context, id, version int64, actor, verdict, reason, counter string) error {
	if actor != "human" && !strings.HasPrefix(actor, "retester:") {
		return errors.New("复核必须由人工或独立复核会话提交")
	}
	if verdict != "confirmed" && verdict != "false_positive" && verdict != "inconclusive" {
		return errors.New("复核结论无效")
	}
	if strings.TrimSpace(reason) == "" || strings.TrimSpace(counter) == "" || len(reason) > 16000 || len(counter) > 16000 {
		return errors.New("必须记录复核依据及已排除的替代解释/反证")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = LockFindingEvidenceTx(tx, id, nil); err != nil {
		return err
	}
	var state string
	var current, ev int64
	if err = tx.QueryRowContext(ctx, `SELECT verification_state,verification_version,evidence_version FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&state, &current, &ev); err != nil {
		return err
	}
	if current != version {
		return ErrVerificationConflict
	}
	if strings.HasPrefix(actor, "retester:") {
		conv, e := strconv.ParseInt(strings.TrimPrefix(actor, "retester:"), 10, 64)
		if e != nil {
			return e
		}
		var active bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM finding_review_queue WHERE finding_id=$1 AND version=$2 AND conversation_id=$3 AND state='running')", id, version, conv).Scan(&active); err != nil {
			return err
		}
		if !active {
			return errors.New("独立复核会话已失效")
		}
	}
	if verdict == "confirmed" {
		var snapshotVersion int64
		var payload, raw []byte
		if err = tx.QueryRowContext(ctx, `SELECT evidence_version,payload,snapshots FROM finding_validations WHERE finding_id=$1 AND version=$2`, id, version).Scan(&snapshotVersion, &payload, &raw); err != nil {
			return err
		}
		var v FindingValidation
		var snapshots []ValidationSnapshot
		if json.Unmarshal(payload, &v) != nil || json.Unmarshal(raw, &snapshots) != nil {
			return errors.New("验证材料损坏")
		}
		if state != "evidence_ready" || snapshotVersion != ev || v.Mode != "live" {
			return errors.New("需先提交当前版本的 live 验证材料")
		}
		if err = ValidateFindingValidation(v); err != nil {
			return err
		}
		if err = checkSnapshotSources(v.Mode, snapshots); err != nil {
			return err
		}
		for _, s := range snapshots {
			if s.Ref.Role != "supporting" && (s.Static || s.ObservedAt.Before(time.Now().Add(-72*time.Hour))) {
				return errors.New("证据已过期或只有静态线索")
			}
		}
		if strings.HasPrefix(actor, "retester:") {
			conv, e := strconv.ParseInt(strings.TrimPrefix(actor, "retester:"), 10, 64)
			if e != nil {
				return e
			}
			var readRaw []byte
			if err = tx.QueryRowContext(ctx, `SELECT read_indices FROM finding_review_queue WHERE finding_id=$1 AND version=$2 AND conversation_id=$3 AND state='running'`, id, version, conv).Scan(&readRaw); err != nil {
				return errors.New("不是当前独立复核会话")
			}
			var read []int
			json.Unmarshal(readRaw, &read)
			for i, s := range snapshots {
				if s.Ref.Role == "supporting" {
					continue
				}
				seen := false
				for _, n := range read {
					if n == i {
						seen = true
					}
				}
				if !seen {
					return errors.New("复核者尚未读取全部正常对照与证明原始材料")
				}
			}
		}
		if _, err = tx.ExecContext(ctx, `UPDATE findings SET severity=$2 WHERE id=$1`, id, v.Severity); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO finding_verification_reviews(finding_id,version,actor,verdict,reason,counter_evidence,validation_payload,evidence_snapshots) VALUES($1,$2,$3,$4,$5,$6,(SELECT payload FROM finding_validations WHERE finding_id=$1),(SELECT snapshots FROM finding_validations WHERE finding_id=$1))`, id, version, actor, verdict, reason, counter); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE findings SET verification_state=$2,status=CASE WHEN $2='confirmed' AND status='false_positive' THEN 'pending' ELSE status END WHERE id=$1`, id, verdict); err != nil {
		return err
	}
	nodeState := "candidate"
	if verdict == "confirmed" {
		nodeState = "confirmed"
	}
	if verdict != "confirmed" {
		if err = withdrawFindingNotificationsTx(ctx, tx, id); err != nil {
			return err
		}
	}
	if verdict == "false_positive" {
		nodeState = "dismissed"
	}
	if _, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET state=$2,payload=jsonb_set(jsonb_set(payload,'{verification_state}',to_jsonb($3::text)),'{severity}',to_jsonb((SELECT severity FROM findings WHERE id=$1))) WHERE id=(SELECT node_id FROM findings WHERE id=$1)`, id, nodeState, verdict); err != nil {
		return err
	}
	if verdict == "confirmed" {
		var fresh int64
		e := tx.QueryRowContext(ctx, `INSERT INTO finding_confirmation_events(finding_id,node_id) SELECT id,node_id FROM findings WHERE id=$1 ON CONFLICT(finding_id) DO NOTHING RETURNING id`, id).Scan(&fresh)
		if e != nil && e != sql.ErrNoRows {
			return e
		}
		if fresh > 0 {
			if err = notifyVerifiedFindingTx(ctx, tx, id); err != nil {
				return err
			}
		}
	}
	if verdict == "false_positive" {
		if _, err = tx.ExecContext(ctx, `UPDATE findings SET status='false_positive' WHERE id=$1`, id); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE finding_review_queue SET state='completed',updated_at=now() WHERE finding_id=$1 AND version=$2`, id, version)
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) AddFindingSuppression(ctx context.Context, id, version int64, reason string, days int) (int64, error) {
	if strings.TrimSpace(reason) == "" || days < 1 || days > 30 {
		return 0, errors.New("误报规则需提供原因，期限为 1..30 天")
	}
	var result int64
	err := d.QueryRowContext(ctx, `INSERT INTO finding_suppressions(finding_id,task_id,fingerprint,reason,expires_at) SELECT f.id,f.task_id,v.fingerprint,$3,now()+($4::int*interval '1 day') FROM findings f JOIN finding_validations v ON v.finding_id=f.id WHERE f.id=$1 AND f.verification_version=$2 AND v.version=$2 AND f.verification_state='false_positive' RETURNING id`, id, version, reason, days).Scan(&result)
	return result, err
}

type TaskFindingValidationSummary struct {
	Total          int
	Validated      int
	PendingReviews int
}

func (s TaskFindingValidationSummary) AllSubmitted() bool {
	return s.Total > 0 && s.Validated == s.Total
}

// TaskFindingValidationSummary returns the total number of findings for a task
// and counts current-version validation submissions and their active reviews.
func (d *DB) TaskFindingValidationSummary(ctx context.Context, taskID int64) (TaskFindingValidationSummary, error) {
	if d == nil || taskID <= 0 {
		return TaskFindingValidationSummary{}, nil
	}
	return taskFindingValidationSummary(ctx, d, taskID)
}

func taskFindingValidationSummary(ctx context.Context, q pendingQuerier, taskID int64) (TaskFindingValidationSummary, error) {
	var s TaskFindingValidationSummary
	err := q.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(v.finding_id), COUNT(q.finding_id)
		FROM findings f
		LEFT JOIN finding_validations v
		  ON v.finding_id = f.id
		 AND v.version = f.verification_version
		 AND v.evidence_version = f.evidence_version
		LEFT JOIN finding_review_queue q
		  ON q.finding_id = v.finding_id AND q.version = v.version
		 AND q.state IN ('pending','starting','running')
		WHERE f.task_id = $1`, taskID).Scan(&s.Total, &s.Validated, &s.PendingReviews)
	return s, err
}

type ValidatedGoalMatch struct {
	GoalID        int64
	GoalText      string
	GoalVulnClass string
	FindingNodeID int64
}

func (s *ExplorationStore) ValidatedGoalMatches(ctx context.Context, taskID int64) (string, []ValidatedGoalMatch, error) {
	return s.validatedGoalMatches(ctx, s.db, taskID)
}

func (s *ExplorationStore) validatedGoalMatches(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, taskID int64) (string, []ValidatedGoalMatch, error) {
	rows, err := q.QueryContext(ctx, `
		WITH validated AS (
			SELECT f.id, f.vulnclass, n.id AS node_id, v.version, v.evidence_version
			FROM findings f
			JOIN finding_validations v ON v.finding_id=f.id AND v.version=f.verification_version AND v.evidence_version=f.evidence_version
			LEFT JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=$2 AND n.kind='finding'
			WHERE f.task_id=$1
		), revision AS (
			SELECT count(*) AS validated_count,
				COALESCE(string_agg(format('%s:%s:%s',id,version,evidence_version), ',' ORDER BY id), '') AS val
			FROM validated
		), by_class AS (
			SELECT vulnclass, count(*) AS finding_count, min(node_id) AS node_id
			FROM validated GROUP BY vulnclass
		)
		SELECT revision.val, g.id, COALESCE(g.payload->>'text',''), COALESCE(g.payload->>'vulnclass',''),
			COALESCE(by_class.finding_count, 0), COALESCE(by_class.node_id, 0)
		FROM exploration_nodes g CROSS JOIN revision
		LEFT JOIN by_class ON by_class.vulnclass=g.payload->>'vulnclass'
		WHERE g.exploration_id=$2 AND g.kind='goal' AND g.state='open'
		  AND revision.validated_count=(SELECT count(*) FROM findings WHERE task_id=$1)
		ORDER BY g.id`, taskID, s.expID)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var revision string
	var matches []ValidatedGoalMatch
	seen := map[string]bool{}
	for rows.Next() {
		var match ValidatedGoalMatch
		var findingCount int64
		if err := rows.Scan(&revision, &match.GoalID, &match.GoalText, &match.GoalVulnClass, &findingCount, &match.FindingNodeID); err != nil {
			return "", nil, err
		}
		if findingCount != 1 || match.FindingNodeID == 0 || strings.TrimSpace(match.GoalText) == "" ||
			strings.TrimSpace(match.GoalVulnClass) == "" || seen[match.GoalVulnClass] {
			return "", nil, nil
		}
		seen[match.GoalVulnClass] = true
		matches = append(matches, match)
	}
	return revision, matches, rows.Err()
}

// SettleValidatedGoal records an exhausted validation goal without satisfying it
// or adding a proof edge. The planner judges relevance and remaining work; the
// store verifies that the cited finding and the entire task are currently validated.
// With a validation revision, settle all eligible open goals in the same transaction.
func (s *ExplorationStore) SettleValidatedGoal(ctx context.Context, taskID, goalID, findingNodeID int64, goalText, goalVulnClass, reason string, expectedRevision ...string) error {
	reason = strings.TrimSpace(reason)
	if taskID <= 0 || goalID <= 0 || findingNodeID <= 0 || strings.TrimSpace(goalText) == "" || reason == "" || len(reason) > 2048 {
		return errors.New("收尾需提供当前目标文本、相关漏洞节点 ID 和具体理由")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var eligible bool
	if err := tx.QueryRowContext(ctx, `SELECT status='running' AND NOT paused AND NOT queued
		FROM tasks WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, taskID, s.expID).Scan(&eligible); err != nil {
		return err
	}
	if !eligible {
		return errors.New("只可收尾正在运行的任务")
	}
	if err := LockTaskEvidenceTx(tx, taskID); err != nil {
		return err
	}
	pending, err := pendingSummary(ctx, tx, s.expID)
	if err != nil {
		return err
	}
	if pending.Blocking > 0 {
		return &ResearchPendingError{Count: pending.Blocking}
	}
	summary, err := taskFindingValidationSummary(ctx, tx, taskID)
	if err != nil {
		return err
	}
	if !summary.AllSubmitted() {
		return errors.New("任务尚有未验证或验证版本已变更的漏洞")
	}
	if summary.PendingReviews > 0 {
		return errors.New("任务尚有当前版本漏洞等待独立复核")
	}
	matches := []ValidatedGoalMatch{{GoalID: goalID, FindingNodeID: findingNodeID, GoalText: goalText, GoalVulnClass: goalVulnClass}}
	automatic := len(expectedRevision) != 0
	if automatic {
		revision, current, err := s.validatedGoalMatches(ctx, tx, taskID)
		if err != nil {
			return err
		}
		if revision != expectedRevision[0] || len(current) == 0 {
			return ErrVerificationConflict
		}
		matches = current
	}
	for _, match := range matches {
		result, err := tx.ExecContext(ctx, `
		UPDATE exploration_nodes g
		SET state='abandoned', content_version=g.content_version+1,
		    payload=jsonb_set(g.payload, '{validation_settlement}', jsonb_build_object(
		        'finding_node_id', n.id, 'verification_version', f.verification_version,
		        'evidence_version', f.evidence_version, 'reason', $7::text))
		FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
		WHERE g.id=$3 AND g.exploration_id=$2 AND g.kind='goal' AND g.state='open'
		  AND g.payload->>'text'=$5
		  AND COALESCE(g.payload->>'vulnclass','')=$6
		  AND f.task_id=$1 AND n.id=$4 AND n.exploration_id=$2 AND n.kind='finding'
		  AND (NOT $8 OR f.vulnclass=$6)`,
			taskID, s.expID, match.GoalID, match.FindingNodeID, match.GoalText, match.GoalVulnClass, reason, automatic)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil {
			return err
		} else if changed != 1 {
			return errors.New("目标已变更，或引用的漏洞节点不属于本任务")
		}
	}
	return tx.Commit()
}

// stripValidationCommandPrefix normalizes accidental "command:123" or
// "conversation_command:123" prefixes pasted into evidence[].id back to the
// underlying numeric ID or tool_use_id without loosening scope checks.
func stripValidationCommandPrefix(kind, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if kind != "" {
		if rest, ok := strings.CutPrefix(trimmed, kind+":"); ok && strings.TrimSpace(rest) != "" {
			return strings.TrimSpace(rest)
		}
	}
	return trimmed
}

// VerificationCategoryForVulnClass returns the enforced validation category
// and its required live checks for a finding's vulnclass (empty when free-form).
func VerificationCategoryForVulnClass(raw string) (string, []string) {
	cat := verificationCategory(raw)
	if cat == "" {
		return "", nil
	}
	checks := verificationChecks[cat]
	if len(checks) == 0 {
		return cat, nil
	}
	out := make([]string, len(checks))
	copy(out, checks)
	return cat, out
}

func verificationCategory(raw string) string {
	value := strings.ToLower(raw)
	switch {
	case strings.Contains(value, "泄露") || strings.Contains(value, "泄漏") || strings.Contains(value, "disclosure") || strings.Contains(value, "directory") || strings.Contains(value, "目录"):
		return "information_disclosure"
	case strings.Contains(value, "xss") || strings.Contains(value, "跨站脚本"):
		return "xss"
	case strings.Contains(value, "sqli") || strings.Contains(value, "sql") && (strings.Contains(value, "inject") || strings.Contains(value, "注入")):
		return "sqli"
	case strings.Contains(value, "ssrf") || strings.Contains(value, "服务端请求伪造"):
		return "ssrf"
	case strings.Contains(value, "idor") || strings.Contains(value, "越权") || strings.Contains(value, "未授权") || strings.Contains(value, "access control"):
		return "access_control"
	case strings.Contains(value, "business") || strings.Contains(value, "logic") || strings.Contains(value, "业务") || strings.Contains(value, "逻辑") || strings.Contains(value, "并发") || strings.Contains(value, "race"):
		return "business_logic"
	}
	return ""
}
