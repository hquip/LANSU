package db

import (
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
	proof, baseline := "", ""
	seen := map[string]bool{}
	for _, ref := range v.Evidence {
		if ref.Kind != "command" && ref.Kind != "conversation_command" && ref.Kind != "traffic" {
			return errors.New("证据必须引用真实 command 或已绑定 traffic ID")
		}
		key := ref.Kind + ":" + ref.ID
		if strings.TrimSpace(ref.ID) == "" || seen[key] {
			return errors.New("证据 ID 缺失或重复")
		}
		seen[key] = true
		switch ref.Role {
		case "proof":
			proof = key
		case "baseline":
			baseline = key
		case "supporting":
		default:
			return errors.New("证据用途必须为 proof/baseline/supporting")
		}
	}
	if proof == "" {
		return errors.New("缺少 proof 证据")
	}
	if v.Mode == "live" {
		if baseline == "" || proof == baseline {
			return errors.New("live 验证需要独立的正常对照和漏洞证明")
		}
		for _, key := range checks {
			if !v.Checks[key] {
				if v.Category == "xss" && key == "execution_observed" {
					return errors.New(xssNoExecutionGuidance)
				}
				return fmt.Errorf("尚未核实类型检查项: %s", key)
			}
		}
	}
	return nil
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
		return ErrVerificationConflict
	}
	snapshots := []ValidationSnapshot{}
	for _, ref := range v.Evidence {
		var snapshot ValidationSnapshot
		if ref.Kind == "command" || ref.Kind == "conversation_command" {
			refTrimmed := strings.TrimSpace(ref.ID)
			commandID, parseErr := strconv.ParseInt(refTrimmed, 10, 64)
			var input, output string
			var observed time.Time
			if ref.Kind == "conversation_command" {
				if parseErr == nil {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(r.detail,''),u.created_at FROM conversation_activities u JOIN conversation_activities r ON r.conversation_id=u.conversation_id AND r.tool_use_id=u.tool_use_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' JOIN finding_retests rt ON rt.conversation_id=u.conversation_id WHERE rt.finding_id=$2 AND (u.id=$1 OR r.id=$1) AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, commandID, id).Scan(&snapshot.Tool, &input, &output, &observed)
				} else if refTrimmed != "" {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(r.detail,''),u.created_at FROM conversation_activities u JOIN conversation_activities r ON r.conversation_id=u.conversation_id AND r.tool_use_id=u.tool_use_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' JOIN finding_retests rt ON rt.conversation_id=u.conversation_id WHERE rt.finding_id=$2 AND u.tool_use_id=$1 AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, refTrimmed, id).Scan(&snapshot.Tool, &input, &output, &observed)
				} else {
					return errors.New("command ID 无效")
				}
			} else {
				if parseErr == nil {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),r.detail,u.created_at FROM activity u JOIN activity r ON r.tool_use_id=u.tool_use_id AND r.exploration_id=u.exploration_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' WHERE (u.id=$1 OR r.id=$1) AND u.exploration_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, commandID, exp.Int64).Scan(&snapshot.Tool, &input, &output, &observed)
				} else if refTrimmed != "" {
					err = tx.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),r.detail,u.created_at FROM activity u JOIN activity r ON r.tool_use_id=u.tool_use_id AND r.exploration_id=u.exploration_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.kind='tool_result' WHERE u.tool_use_id=$1 AND u.exploration_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND r.id>u.id ORDER BY r.id DESC LIMIT 1`, refTrimmed, exp.Int64).Scan(&snapshot.Tool, &input, &output, &observed)
				} else {
					return errors.New("command ID 无效")
				}
			}
			if err != nil {
				return fmt.Errorf("执行记录不属于本任务或尚无结果: %w", err)
			}
			if len(input)+len(output) > 256<<10 {
				return errors.New("执行证据超过 256 KiB，请引用已执行的聚焦验证输出")
			}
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
		}
		snapshot.Ref = ref
		sum := sha256.Sum256([]byte(snapshot.Content))
		snapshot.SHA256 = hex.EncodeToString(sum[:])
		if v.Mode == "live" && ref.Role != "supporting" && (snapshot.Static || snapshot.ObservedAt.Before(time.Now().Add(-72*time.Hour))) {
			return errors.New("live 对照与证明必须来自 72 小时内的实际执行或捕获；索引和静态分析不能替代")
		}
		snapshots = append(snapshots, snapshot)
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
		_, err = tx.ExecContext(ctx, `INSERT INTO finding_review_queue(finding_id,version) VALUES($1,$2) ON CONFLICT(finding_id) DO UPDATE SET version=EXCLUDED.version,state='pending',conversation_id=NULL,read_indices='[]',read_ranges='{}',decision=NULL,reprobe_count=0,reprobe=NULL,error='',updated_at=now()`, id, v.Version)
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

// SettleValidatedGoal records an exhausted validation goal without satisfying it
// or adding a proof edge. The planner judges relevance and remaining work; the
// store verifies that the cited finding and the entire task are currently validated.
func (s *ExplorationStore) SettleValidatedGoal(ctx context.Context, taskID, goalID, findingNodeID int64, goalText, goalVulnClass, reason string) error {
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
		  AND f.task_id=$1 AND n.id=$4 AND n.exploration_id=$2 AND n.kind='finding'`,
		taskID, s.expID, goalID, findingNodeID, goalText, goalVulnClass, reason)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return err
	} else if changed != 1 {
		return errors.New("目标已变更，或引用的漏洞节点不属于本任务")
	}
	return tx.Commit()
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
