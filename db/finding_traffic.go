package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrEvidenceConflict = errors.New("流量证据已变更，请刷新后重试")
	ErrFindingNotFound  = errors.New("漏洞不存在")
	ErrEvidenceNotFound = errors.New("流量证据不存在")
)

// This lock covers the evidence filesystem as well as its SQL references. All
// processes sharing the database use it, including readers, exports and GC.
const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id 不能为空")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("无效的流量用途 %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

// CaptureEvidenceSource is frozen with the HTTP bodies. Labels and task-channel
// attribution are distinct from proof that an operation caused a request.
type CaptureEvidenceSource struct {
	BindingID  string `json:"binding_id"`
	TaskID     int64  `json:"task_id"`
	Mode       string `json:"mode"`
	Peer       string `json:"peer"`
	ClientAddr string `json:"client_addr"`
	FlowID     string `json:"flow_id"`
	Relation   string `json:"relation"`
	ObservedAt int64  `json:"observed_at_ns"`
}
type TrafficEvidenceSnapshot struct {
	CaptureSource   *CaptureEvidenceSource `json:"capture_source,omitempty"`
	ID              string                 `json:"id"`
	SourceTrafficID string                 `json:"source_traffic_id"`
	CapturedAt      int64                  `json:"captured_at"`
	URL             string                 `json:"url"`
	Method          string                 `json:"method"`
	Status          int                    `json:"status"`
	ContentType     string                 `json:"content_type"`
	ReqHead         string                 `json:"req_head,omitempty"`
	RespHead        string                 `json:"resp_head,omitempty"`
	ReqHash         string                 `json:"req_hash"`
	RespHash        string                 `json:"resp_hash"`
	ReqLen          int64                  `json:"req_len"`
	RespLen         int64                  `json:"resp_len"`
	CreatedAt       time.Time              `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize makes the snapshot's text columns safe for PostgreSQL. URL and the
// head blocks come straight off the wire, so a target answering with a non-UTF-8
// header (a GBK `Content-Disposition: filename=…`, a NUL byte) would otherwise
// abort the INSERT and roll back the whole finding — losing a confirmed finding
// over a malformed response header. Applied before hashing so the ID always
// matches the bytes that actually land in the table.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	if s.CaptureSource != nil {
		source := *s.CaptureSource
		source.BindingID = utf8Clean(source.BindingID)
		source.Mode = utf8Clean(source.Mode)
		source.Peer = utf8Clean(source.Peer)
		source.ClientAddr = utf8Clean(source.ClientAddr)
		source.FlowID = utf8Clean(source.FlowID)
		source.Relation = utf8Clean(source.Relation)
		s.CaptureSource = &source
	}
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LockTaskEvidenceTx serializes writes with archive queueing (which locks the
// same task row). Once queued, its snapshot must not acquire new evidence.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRow(`SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRow(`SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("证据快照元数据哈希不匹配")
	}
	// The ID was computed over the normalized form; store those same bytes.
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	var source any
	if s.CaptureSource != nil {
		raw, err := json.Marshal(s.CaptureSource)
		if err != nil {
			return err
		}
		source = string(raw)
	}
	_, err := tx.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at,capture_source)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt, source)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	var position int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		if err := refreshFindingTrafficSignatureTx(tx, findingID); err != nil {
			return err
		}
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

func refreshFindingTrafficSignatureTx(tx *sql.Tx, findingID int64) error {
	var in FindingSignatureInput
	var class string
	err := tx.QueryRow(`SELECT vulnclass,COALESCE(signature_submitted_method,''),COALESCE(signature_param_location,''),
COALESCE(signature_param_name,''),COALESCE(signature_auth_boundary,'')
FROM findings WHERE id=$1 AND signature_version=$2 AND signature_infer_endpoint`,
		findingID, findingSignatureVersion).Scan(&class, &in.Method, &in.ParamLocation, &in.ParamName, &in.AuthBoundary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT b.role,s.url,s.method FROM finding_traffic_bindings b
JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1`, findingID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var evidence []PreparedTrafficEvidence
	for rows.Next() {
		var e PreparedTrafficEvidence
		if err := rows.Scan(&e.Ref.Role, &e.Snapshot.URL, &e.Snapshot.Method); err != nil {
			return err
		}
		evidence = append(evidence, e)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	signature, _ := in.withTrafficEndpoint(evidence).normalized(strings.ToLower(strings.TrimSpace(class)))
	_, err = tx.Exec(`UPDATE findings SET signature_endpoint=NULLIF($2,''),signature_method=NULLIF($3,''),signature_path=NULLIF($4,''),
correlation_signature_key=NULLIF($5,'') WHERE id=$1`, findingID, signature.Endpoint, signature.Method, signature.Path, signature.Key)
	return err
}

func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	_, err := tx.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
	return err
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(`SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return nil, err
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out, rows.Err()
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("无效的流量用途")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := map[int64]bool{}
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for position, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var res sql.Result
			var err error
			if remove {
				res, err = tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				res, err = tx.Exec(`UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
			if remove || role != nil {
				if err := refreshFindingTrafficSignatureTx(tx, findingID); err != nil {
					return err
				}
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	EvidenceHintID                                       int64
	Signature                                            FindingSignatureInput
}

type RecordedFinding struct {
	VerificationState string          `json:"verification_state"`
	FindingID         int64           `json:"finding_id,string"`
	NodeID            int64           `json:"finding_node_id,string"`
	IdempotentHit     bool            `json:"idempotent_hit,omitempty"`
	CorrelationHit    bool            `json:"correlation_hit,omitempty"`
	Traffic           *FindingTraffic `json:"traffic"`
}

// ctx 由调用方传入本次事务所用的上下文（而非在内部取 context.Background）：
// 事务内新加的推送事件写入同样应受调用方的取消与超时约束。
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("漏洞所属任务与探索记录不匹配")
		}
	}
	if in.IntentID > 0 {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
	}
	inferEndpoint := strings.TrimSpace(in.Signature.Endpoint) == ""
	submittedMethod := normalizedFindingMethod(in.Signature.Method)
	in.Signature = in.Signature.withTrafficEndpoint(prepared)
	class := strings.ToLower(strings.TrimSpace(in.VulnClass))
	signature, endpoint := in.Signature.normalized(class)
	key := findingRetryKey(in, signature, endpoint, class, prepared)
	if key != "" {
		out := &RecordedFinding{IdempotentHit: true}
		err := tx.QueryRowContext(ctx, `SELECT id,node_id,verification_state FROM findings
WHERE task_id=$1 AND idempotency_key=$2 AND idempotency_key <> ''`, in.TaskID, key).Scan(&out.FindingID, &out.NodeID, &out.VerificationState)
		if err == nil {
			out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
			return out, err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if hit, err := correlatedFindingTx(ctx, tx, in, signature, prepared); hit != nil || err != nil {
		return hit, err
	}
	var signatureVersion *int
	if signature != (findingSignature{}) {
		version := findingSignatureVersion
		signatureVersion = &version
	}
	payload, _ := json.Marshal(map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}})
	out := &RecordedFinding{VerificationState: "candidate"}
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2,9,'candidate',$3) RETURNING id`, in.ExplorationID, string(payload), in.Worker).Scan(&out.NodeID); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assets := in.AssetIDs
	if assets == nil {
		assets = []int64{}
	}
	raw, _ := json.Marshal(assets)
	if err := tx.QueryRowContext(ctx, `INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,
idempotency_key,signature_version,signature_endpoint,signature_method,signature_path,signature_param_location,signature_param_name,signature_auth_boundary,
correlation_signature_key,signature_infer_endpoint,signature_submitted_method)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,''),$11,NULLIF($12,''),NULLIF($13,''),NULLIF($14,''),NULLIF($15,''),
NULLIF($16,''),NULLIF($17,''),NULLIF($18,''),$19,NULLIF($20,'')) RETURNING id`,
		in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw),
		key, signatureVersion, signature.Endpoint, signature.Method, signature.Path, signature.ParamLocation, signature.ParamName,
		signature.AuthBoundary, signature.Key, inferEndpoint, submittedMethod).Scan(&out.FindingID); err != nil {
		return nil, err
	}
	// Candidates are retained without notification; first independent confirmation emits it.
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	var err error
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// correlatedFindingTx returns the task's existing finding with the same full
// correlation signature (class, method, path template, parameter, auth boundary)
// on the same origin, so concurrent workers reporting one vulnerability share a
// record. Callers hold LockTaskEvidenceTx, which serializes the lookup and the
// insert per task. Only a still-unvalidated candidate takes the new traffic:
// binding bumps evidence_version, which would stale a submitted or confirmed
// verification. A false positive without an active suppression rule is never
// canonical: fresh evidence gets a new candidate and validation's rule decides.
func correlatedFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, signature findingSignature, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if in.TaskID <= 0 || signature.Key == "" || signature.Endpoint == "" {
		return nil, nil
	}
	out := &RecordedFinding{CorrelationHit: true}
	var validated bool
	err := tx.QueryRowContext(ctx, `SELECT f.id,f.node_id,f.verification_state,
EXISTS(SELECT 1 FROM finding_validations v WHERE v.finding_id=f.id)
FROM findings f WHERE f.task_id=$1 AND f.signature_version=$2 AND f.correlation_signature_key=$3 AND f.signature_endpoint=$4
AND (f.verification_state<>'false_positive' AND f.status<>'false_positive'
 OR EXISTS(SELECT 1 FROM finding_suppressions s WHERE s.finding_id=f.id AND s.enabled AND s.expires_at>now()))
ORDER BY (f.verification_state='confirmed') DESC, f.id LIMIT 1`, in.TaskID, findingSignatureVersion, signature.Key, signature.Endpoint).
		Scan(&out.FindingID, &out.NodeID, &out.VerificationState, &validated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if in.IntentID > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	if out.VerificationState == "candidate" && !validated {
		if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
			return nil, err
		}
	}
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// RecordFinding is the atomic legacy/no-recorder path used by tools and tests.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	err = d.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return
}

// PopulateFindingTrafficIDs only enriches already-visible nodes. It performs no
// discovery or ID guessing, and leaves the legacy node ID unchanged.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID int64
		var count int
		if err := rows.Scan(&findingID, &nodeID, &count); err != nil {
			return err
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
	}
	return rows.Err()
}

func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END),report_verification_version=verification_version WHERE id=$1`, id, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return
}
