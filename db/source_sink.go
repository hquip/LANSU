package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrSourceSinkInvalid = errors.New("invalid source sink")
var ErrSourceSinkNotFound = errors.New("source sink not found")

// sourceSinkTypes 是灰盒 / 白盒源码审计里可记录的危险 sink 类别。这张表只保存
// 「静态定位到的假设」，不保存可直接重放的完整请求；动态验证仍由后续意图派发经过
// 不变的资产 gate / URLInScope 完成。
var sourceSinkTypes = map[string]bool{
	"sql_injection":   true,
	"command_exec":    true,
	"ssrf":            true,
	"path_traversal":  true,
	"file_upload":     true,
	"deserialization": true,
	"ssti":            true,
	"xxe":             true,
	"open_redirect":   true,
	"auth_bypass":     true,
	"idor":            true,
	"other":           true,
}

var sourceSinkMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true,
}

var sourceSinkParamIn = map[string]bool{
	"query": true, "path": true, "body": true, "header": true, "cookie": true,
}

var sourceSinkAuthGaps = map[string]bool{
	"none": true, "partial": true, "missing": true, "unknown": true,
}

// SourceSinkParam 描述一个参数的「构造元数据」（名字、位置、形态提示），用于指导
// 后续授权范围内的动态验证。不存放现成的攻击 payload。
type SourceSinkParam struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Shape    string `json:"shape,omitempty"`
	Required bool   `json:"required,omitempty"`
	Note     string `json:"note,omitempty"`
}

type SourceSinkItem struct {
	ID            int64             `json:"id"`
	TaskID        int64             `json:"task_id"`
	NodeID        *int64            `json:"node_id,omitempty"`
	FindingID     *int64            `json:"finding_id,omitempty"`
	TargetAssetID *int64            `json:"target_asset_id,omitempty"`
	SinkType      string            `json:"sink_type"`
	RoutePath     string            `json:"route_path"`
	HTTPMethod    string            `json:"http_method"`
	ParamSpec     []SourceSinkParam `json:"param_spec"`
	AuthGap       string            `json:"auth_gap"`
	AuthGapNote   string            `json:"auth_gap_note"`
	SourceRef     string            `json:"source_ref"`
	Basis         string            `json:"basis"`
	Confidence    string            `json:"confidence"`
	Status        string            `json:"status"`
	Worker        string            `json:"worker"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
	Inherited     bool              `json:"inherited,omitempty"`
}

type SourceSinkInput struct {
	SinkType      string            `json:"sink_type"`
	RoutePath     string            `json:"route_path"`
	HTTPMethod    string            `json:"http_method"`
	ParamSpec     []SourceSinkParam `json:"param_spec"`
	AuthGap       string            `json:"auth_gap"`
	AuthGapNote   string            `json:"auth_gap_note"`
	SourceRef     string            `json:"source_ref"`
	Basis         string            `json:"basis"`
	Confidence    string            `json:"confidence"`
	Status        string            `json:"status"`
	TargetAssetID *int64            `json:"target_asset_id,omitempty"`
	FindingID     *int64            `json:"finding_id,omitempty"`
}

type SourceSinkFilter struct {
	TaskID   int64
	SinkType string
	AuthGap  string
	Status   string
	Query    string
	Limit    int
	Offset   int
}

type SourceSinkPage struct {
	Items   []*SourceSinkItem `json:"items"`
	Total   int               `json:"total"`
	Counts  map[string]int    `json:"counts"`
	Enabled bool              `json:"enabled"`
}

func ValidSourceSinkStatus(status string) bool {
	return status == "unverified" || status == "confirmed" || status == "refuted" || status == "ignored"
}

func ValidSourceSinkConfidence(confidence string) bool {
	return confidence == "observed" || confidence == "inferred" || confidence == "unknown"
}

func normalizeSourceSinkParams(params []SourceSinkParam) ([]SourceSinkParam, error) {
	if len(params) > 50 {
		return nil, fmt.Errorf("%w: 参数过多", ErrSourceSinkInvalid)
	}
	out := make([]SourceSinkParam, 0, len(params))
	seen := map[string]bool{}
	for _, p := range params {
		p.Name = strings.TrimSpace(p.Name)
		p.In = strings.ToLower(strings.TrimSpace(p.In))
		p.Shape = strings.TrimSpace(p.Shape)
		p.Note = strings.TrimSpace(p.Note)
		if p.Name == "" {
			return nil, fmt.Errorf("%w: 参数名必填", ErrSourceSinkInvalid)
		}
		if p.In == "" {
			p.In = "query"
		}
		if !sourceSinkParamIn[p.In] {
			return nil, fmt.Errorf("%w: 参数位置无效: %s", ErrSourceSinkInvalid, p.In)
		}
		if utf8.RuneCountInString(p.Name) > 200 || len(p.Shape) > 1024 || len(p.Note) > 1024 {
			return nil, fmt.Errorf("%w: 参数字段过长", ErrSourceSinkInvalid)
		}
		key := p.In + "\x00" + p.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].In != out[j].In {
			return out[i].In < out[j].In
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func NormalizeSourceSink(in SourceSinkInput) (SourceSinkInput, error) {
	in.SinkType = strings.TrimSpace(in.SinkType)
	in.RoutePath = strings.TrimSpace(in.RoutePath)
	in.HTTPMethod = strings.ToUpper(strings.TrimSpace(in.HTTPMethod))
	in.AuthGap = strings.ToLower(strings.TrimSpace(in.AuthGap))
	in.AuthGapNote = strings.TrimSpace(in.AuthGapNote)
	in.SourceRef = strings.TrimSpace(in.SourceRef)
	in.Basis = strings.TrimSpace(in.Basis)
	in.Confidence = strings.ToLower(strings.TrimSpace(in.Confidence))
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if !sourceSinkTypes[in.SinkType] {
		return in, fmt.Errorf("%w: sink 类型无效", ErrSourceSinkInvalid)
	}
	if in.RoutePath == "" || in.SourceRef == "" || in.Basis == "" {
		return in, fmt.Errorf("%w: 路由、来源引用和依据必填", ErrSourceSinkInvalid)
	}
	if utf8.RuneCountInString(in.RoutePath) > 2048 || len(in.SourceRef) > 1024 || len(in.Basis) > 8192 || len(in.AuthGapNote) > 4096 {
		return in, fmt.Errorf("%w: 路由、来源、依据或鉴权说明过长", ErrSourceSinkInvalid)
	}
	if in.HTTPMethod != "" && !sourceSinkMethods[in.HTTPMethod] {
		return in, fmt.Errorf("%w: HTTP 方法无效", ErrSourceSinkInvalid)
	}
	if in.AuthGap == "" {
		in.AuthGap = "unknown"
	}
	if !sourceSinkAuthGaps[in.AuthGap] {
		return in, fmt.Errorf("%w: 鉴权盲区取值无效", ErrSourceSinkInvalid)
	}
	if in.Confidence == "" {
		return in, fmt.Errorf("%w: confidence 必填（observed/inferred/unknown）", ErrSourceSinkInvalid)
	}
	if !ValidSourceSinkConfidence(in.Confidence) {
		return in, fmt.Errorf("%w: confidence 取值无效", ErrSourceSinkInvalid)
	}
	if in.Status == "" {
		in.Status = "unverified"
	}
	if !ValidSourceSinkStatus(in.Status) {
		return in, fmt.Errorf("%w: 状态无效", ErrSourceSinkInvalid)
	}
	if in.Confidence != "observed" && in.Status == "confirmed" {
		return in, fmt.Errorf("%w: 非实证结果不得标记 confirmed", ErrSourceSinkInvalid)
	}
	if in.TargetAssetID != nil && *in.TargetAssetID <= 0 {
		return in, fmt.Errorf("%w: target_asset_id 必须为正整数", ErrSourceSinkInvalid)
	}
	if in.FindingID != nil && *in.FindingID <= 0 {
		return in, fmt.Errorf("%w: finding_id 必须为正整数", ErrSourceSinkInvalid)
	}
	params, err := normalizeSourceSinkParams(in.ParamSpec)
	if err != nil {
		return in, err
	}
	in.ParamSpec = params
	return in, nil
}

const sourceSinkCols = `id,task_id,node_id,finding_id,target_asset_id,sink_type,route_path,http_method,param_spec,auth_gap,auth_gap_note,source_ref,basis,confidence,status,worker,created_at,updated_at`
const sourceSinkSelectCols = `s.id,s.task_id,s.node_id,s.finding_id,s.target_asset_id,s.sink_type,s.route_path,s.http_method,s.param_spec,s.auth_gap,s.auth_gap_note,s.source_ref,s.basis,s.confidence,s.status,s.worker,s.created_at,s.updated_at`

func scanSourceSink(row interface{ Scan(...any) error }) (*SourceSinkItem, error) {
	item := &SourceSinkItem{}
	var params []byte
	if err := row.Scan(&item.ID, &item.TaskID, &item.NodeID, &item.FindingID, &item.TargetAssetID, &item.SinkType, &item.RoutePath, &item.HTTPMethod, &params, &item.AuthGap, &item.AuthGapNote, &item.SourceRef, &item.Basis, &item.Confidence, &item.Status, &item.Worker, &item.CreatedAt, &item.UpdatedAt); err != nil {
		return nil, err
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &item.ParamSpec); err != nil {
			return nil, err
		}
	}
	if item.ParamSpec == nil {
		item.ParamSpec = []SourceSinkParam{}
	}
	return item, nil
}

func (d *DB) RecordSourceSink(ctx context.Context, taskID, nodeID int64, worker string, input SourceSinkInput) (*SourceSinkItem, error) {
	in, err := NormalizeSourceSink(input)
	if err != nil {
		return nil, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var found int64
	if err = tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&found); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSourceSinkNotFound
	} else if err != nil {
		return nil, err
	}
	var node any
	if nodeID > 0 {
		if err = tx.QueryRowContext(ctx, `SELECT n.id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id=$1 AND n.id=$2`, taskID, nodeID).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: 来源节点不属于当前任务", ErrSourceSinkInvalid)
		} else if err != nil {
			return nil, err
		}
		node = nodeID
	}
	if in.FindingID != nil {
		if err = tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE id=$1 AND task_id=$2`, *in.FindingID, taskID).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: finding 不属于当前任务", ErrSourceSinkInvalid)
		} else if err != nil {
			return nil, err
		}
	}
	if in.TargetAssetID != nil {
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM assets a WHERE a.id=$2 AND ($1=ANY(a.task_ids) OR EXISTS(SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id))`, taskID, *in.TargetAssetID).Scan(&count); err != nil {
			return nil, err
		}
		if count != 1 {
			return nil, fmt.Errorf("%w: 目标资产不属于当前任务", ErrSourceSinkInvalid)
		}
	}
	params, _ := json.Marshal(in.ParamSpec)
	query := `INSERT INTO task_source_sinks(task_id,node_id,finding_id,target_asset_id,sink_type,route_path,http_method,param_spec,auth_gap,auth_gap_note,source_ref,basis,confidence,status,worker)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT(task_id,sink_type,route_path,source_ref) DO UPDATE SET updated_at=now(),
 http_method=CASE WHEN EXCLUDED.http_method<>'' THEN EXCLUDED.http_method ELSE task_source_sinks.http_method END,
 param_spec=CASE WHEN task_source_sinks.status='unverified' THEN EXCLUDED.param_spec ELSE task_source_sinks.param_spec END,
 auth_gap=CASE WHEN task_source_sinks.status='unverified' THEN EXCLUDED.auth_gap ELSE task_source_sinks.auth_gap END,
 auth_gap_note=CASE WHEN task_source_sinks.status='unverified' THEN EXCLUDED.auth_gap_note ELSE task_source_sinks.auth_gap_note END,
 basis=CASE
   WHEN task_source_sinks.confidence='observed' AND EXCLUDED.confidence<>'observed' THEN task_source_sinks.basis
   WHEN task_source_sinks.status='unverified' THEN EXCLUDED.basis
   ELSE task_source_sinks.basis END,
 confidence=CASE WHEN task_source_sinks.confidence='observed' THEN 'observed' ELSE EXCLUDED.confidence END,
 status=CASE WHEN task_source_sinks.status='unverified' THEN EXCLUDED.status ELSE task_source_sinks.status END,
 finding_id=COALESCE(task_source_sinks.finding_id, EXCLUDED.finding_id),
 target_asset_id=COALESCE(task_source_sinks.target_asset_id, EXCLUDED.target_asset_id)
RETURNING ` + sourceSinkCols
	returning, err := scanSourceSink(tx.QueryRowContext(ctx, query, taskID, node, in.FindingID, in.TargetAssetID, in.SinkType, in.RoutePath, in.HTTPMethod, string(params), in.AuthGap, in.AuthGapNote, in.SourceRef, in.Basis, in.Confidence, in.Status, worker))
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return returning, nil
}

func sourceSinkScope() string {
	return ` FROM task_source_sinks s JOIN tasks t ON t.id=s.task_id AND t.deleted_at IS NULL WHERE ($1::bigint=0 OR s.task_id=$1 OR EXISTS(SELECT 1 FROM task_relations r WHERE r.task_id=$1 AND r.source_task_id=s.task_id))`
}

func (d *DB) ListSourceSinks(ctx context.Context, f SourceSinkFilter) (*SourceSinkPage, error) {
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 25
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	page := &SourceSinkPage{Items: []*SourceSinkItem{}, Counts: map[string]int{}, Enabled: d.GetBool(SettingTaskIntelligence, false)}
	for kind := range sourceSinkTypes {
		page.Counts[kind] = 0
	}
	scope := sourceSinkScope()
	args := []any{f.TaskID}
	rows, err := d.QueryContext(ctx, `SELECT sink_type,count(*)`+scope+` GROUP BY sink_type`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind string
		var count int
		if err = rows.Scan(&kind, &count); err != nil {
			rows.Close()
			return nil, err
		}
		page.Counts[kind] = count
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	where := scope + ` AND ($2='' OR s.sink_type=$2) AND ($3='' OR s.auth_gap=$3) AND ($4='' OR s.status=$4) AND ($5='' OR s.route_path ILIKE '%'||$5||'%' OR s.source_ref ILIKE '%'||$5||'%' OR s.basis ILIKE '%'||$5||'%' OR s.worker ILIKE '%'||$5||'%')`
	args = append(args, f.SinkType, f.AuthGap, f.Status, f.Query)
	if err = d.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&page.Total); err != nil {
		return nil, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err = d.QueryContext(ctx, `SELECT `+sourceSinkSelectCols+where+` ORDER BY s.id DESC LIMIT $6 OFFSET $7`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		item, e := scanSourceSink(rows)
		if e != nil {
			return nil, e
		}
		item.Inherited = f.TaskID > 0 && item.TaskID != f.TaskID
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

func (d *DB) GetSourceSink(ctx context.Context, id int64) (*SourceSinkItem, error) {
	item, err := scanSourceSink(d.QueryRowContext(ctx, `SELECT `+sourceSinkSelectCols+` FROM task_source_sinks s JOIN tasks t ON t.id=s.task_id AND t.deleted_at IS NULL WHERE s.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSourceSinkNotFound
	}
	return item, err
}

func (d *DB) UpdateSourceSinkStatus(ctx context.Context, taskID, id int64, status string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !ValidSourceSinkStatus(status) {
		return fmt.Errorf("%w: 状态无效", ErrSourceSinkInvalid)
	}
	res, err := d.ExecContext(ctx, `UPDATE task_source_sinks SET status=$3, updated_at=now() WHERE id=$2 AND task_id=$1`, taskID, id, status)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrSourceSinkNotFound
	}
	return nil
}

// SetSourceSinkResult records the dynamic-validation verdict of a source sink —
// the closed-loop write-back from pentest/retester after in-scope live testing.
// It updates the sink status and optionally links the finding that proves or
// refutes it, preserving evidence provenance. A supplied finding must belong to
// the same task.
func (d *DB) SetSourceSinkResult(ctx context.Context, taskID, id int64, status string, findingID *int64) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !ValidSourceSinkStatus(status) {
		return fmt.Errorf("%w: 状态无效", ErrSourceSinkInvalid)
	}
	if findingID != nil {
		if *findingID <= 0 {
			return fmt.Errorf("%w: finding_id 必须为正整数", ErrSourceSinkInvalid)
		}
		var found int64
		if err := d.QueryRowContext(ctx, `SELECT id FROM findings WHERE id=$1 AND task_id=$2`, *findingID, taskID).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: finding 不属于当前任务", ErrSourceSinkInvalid)
		} else if err != nil {
			return err
		}
	}
	clearFinding := findingID == nil && (status == "refuted" || status == "ignored")
	res, err := d.ExecContext(ctx, `UPDATE task_source_sinks SET status=$3, finding_id=CASE WHEN $5 THEN NULL ELSE COALESCE($4, finding_id) END, updated_at=now() WHERE id=$2 AND task_id=$1`, taskID, id, status, findingID, clearFinding)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrSourceSinkNotFound
	}
	return nil
}
