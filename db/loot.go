package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrLootInvalid = errors.New("invalid loot")
var ErrLootNotFound = errors.New("loot not found")

var lootTypes = []string{"access_key", "db_credential", "jwt_secret", "service_credential", "session_token", "internal_cidr", "ssrf_entry"}

var lootSecretKeys = map[string]map[string]bool{
	"access_key":         {"access_key_id": true, "secret_access_key": true, "provider": true, "region": true, "endpoint": true},
	"db_credential":      {"password": true, "driver": true, "host": true, "port": true, "username": true, "database": true},
	"jwt_secret":         {"secret": true, "alg": true},
	"service_credential": {"password": true, "token": true, "cookie": true, "username": true, "endpoint": true, "protocol": true},
	"session_token":      {"token": true, "cookie": true},
	"internal_cidr":      {"cidr": true},
	"ssrf_entry":         {"url": true, "param": true, "method": true},
}

type LootItem struct {
	ID         int64             `json:"id"`
	TaskID     int64             `json:"task_id"`
	NodeID     *int64            `json:"node_id,omitempty"`
	FindingID  *int64            `json:"finding_id,omitempty"`
	LootType   string            `json:"loot_type"`
	Label      string            `json:"label"`
	Secret     map[string]string `json:"secret"`
	Evidence   string            `json:"evidence"`
	Confidence string            `json:"confidence"`
	Status     string            `json:"status"`
	AssetIDs   []int64           `json:"asset_ids"`
	Worker     string            `json:"worker"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Inherited  bool              `json:"inherited,omitempty"`
}

type LootInput struct {
	LootType   string            `json:"loot_type"`
	Label      string            `json:"label"`
	Secret     map[string]string `json:"secret"`
	Evidence   string            `json:"evidence"`
	Confidence string            `json:"confidence"`
	Status     string            `json:"status"`
	AssetIDs   []int64           `json:"asset_ids"`
	FindingID  *int64            `json:"finding_id,omitempty"`
}

type LootFilter struct {
	TaskID   int64
	LootType string
	Status   string
	Query    string
	Limit    int
	Offset   int
}

type LootPage struct {
	Items   []*LootItem    `json:"items"`
	Total   int            `json:"total"`
	Counts  map[string]int `json:"counts"`
	Enabled bool           `json:"enabled"`
}

func ValidLootStatus(status string) bool {
	return status == "unverified" || status == "verified" || status == "invalid" || status == "exhausted"
}

func NormalizeLoot(in LootInput) (LootInput, error) {
	in.LootType = strings.TrimSpace(in.LootType)
	in.Label = strings.TrimSpace(in.Label)
	in.Evidence = strings.TrimSpace(in.Evidence)
	if _, ok := lootSecretKeys[in.LootType]; !ok || in.Label == "" || in.Evidence == "" || len(in.Secret) == 0 {
		return in, fmt.Errorf("%w: 类型、标签、证据和 secret 必填", ErrLootInvalid)
	}
	if utf8.RuneCountInString(in.Label) > 200 || len(in.Evidence) > 8192 || len(in.AssetIDs) > 100 {
		return in, fmt.Errorf("%w: 标签、证据或关联资产过长", ErrLootInvalid)
	}
	if in.Confidence != "observed" && in.Confidence != "inferred" {
		return in, fmt.Errorf("%w: confidence 必须为 observed/inferred", ErrLootInvalid)
	}
	if in.Status == "" {
		in.Status = "unverified"
	}
	if !ValidLootStatus(in.Status) {
		return in, fmt.Errorf("%w: 状态无效", ErrLootInvalid)
	}
	if in.Confidence == "inferred" && in.Status == "verified" {
		return in, fmt.Errorf("%w: 推测不能标记为验证成功", ErrLootInvalid)
	}
	allowed := lootSecretKeys[in.LootType]
	for key, value := range in.Secret {
		if !allowed[key] || strings.TrimSpace(value) == "" {
			return in, fmt.Errorf("%w: secret 字段无效或为空: %s", ErrLootInvalid, key)
		}
		maxLen := 8192
		if key == "cookie" {
			maxLen = 32768
		}
		if len(value) > maxLen {
			return in, fmt.Errorf("%w: secret 字段过长", ErrLootInvalid)
		}
	}
	if err := validateLootSecret(in.LootType, in.Secret); err != nil {
		return in, err
	}
	seen := map[int64]bool{}
	ids := make([]int64, 0, len(in.AssetIDs))
	for _, id := range in.AssetIDs {
		if id <= 0 {
			return in, fmt.Errorf("%w: asset_ids 必须为正整数", ErrLootInvalid)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	in.AssetIDs = ids
	return in, nil
}

func requireLootKey(secret map[string]string, keys ...string) bool {
	for _, key := range keys {
		if strings.TrimSpace(secret[key]) != "" {
			return true
		}
	}
	return false
}

func validateLootSecret(kind string, secret map[string]string) error {
	valid := true
	switch kind {
	case "access_key":
		valid = requireLootKey(secret, "access_key_id") && requireLootKey(secret, "secret_access_key")
	case "db_credential":
		valid = requireLootKey(secret, "password")
	case "jwt_secret":
		valid = requireLootKey(secret, "secret")
	case "service_credential":
		valid = requireLootKey(secret, "password", "token", "cookie")
	case "session_token":
		valid = requireLootKey(secret, "token", "cookie")
	case "internal_cidr":
		_, _, err := net.ParseCIDR(secret["cidr"])
		valid = err == nil
	case "ssrf_entry":
		u, err := url.Parse(secret["url"])
		valid = err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https")
	}
	if !valid {
		return fmt.Errorf("%w: %s 缺少有效必填字段", ErrLootInvalid, kind)
	}
	return nil
}

func lootFingerprint(in LootInput) string {
	keys := make([]string, 0, len(in.Secret))
	for key := range in.Secret {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	canonical := make([][2]string, 0, len(keys))
	for _, key := range keys {
		canonical = append(canonical, [2]string{key, in.Secret[key]})
	}
	b, _ := json.Marshal([]any{in.LootType, canonical, in.AssetIDs})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

const lootCols = `id,task_id,node_id,finding_id,loot_type,label,secret,evidence,confidence,status,asset_ids,worker,created_at,updated_at`
const lootSelectCols = `l.id,l.task_id,l.node_id,l.finding_id,l.loot_type,l.label,l.secret,l.evidence,l.confidence,l.status,l.asset_ids,l.worker,l.created_at,l.updated_at`

func scanLoot(row interface{ Scan(...any) error }) (*LootItem, error) {
	item := &LootItem{}
	var secret, assets []byte
	if err := row.Scan(&item.ID, &item.TaskID, &item.NodeID, &item.FindingID, &item.LootType, &item.Label, &secret, &item.Evidence, &item.Confidence, &item.Status, &assets, &item.Worker, &item.CreatedAt, &item.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(secret, &item.Secret); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(assets, &item.AssetIDs); err != nil {
		return nil, err
	}
	return item, nil
}

func (d *DB) RecordLoot(ctx context.Context, taskID, nodeID int64, worker string, input LootInput) (*LootItem, error) {
	in, err := NormalizeLoot(input)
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
		return nil, ErrLootNotFound
	} else if err != nil {
		return nil, err
	}
	var node any
	if nodeID > 0 {
		if err = tx.QueryRowContext(ctx, `SELECT n.id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id=$1 AND n.id=$2`, taskID, nodeID).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: 来源节点不属于当前任务", ErrLootInvalid)
		} else if err != nil {
			return nil, err
		}
		node = nodeID
	}
	if in.FindingID != nil {
		if err = tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE id=$1 AND task_id=$2`, *in.FindingID, taskID).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: finding 不属于当前任务", ErrLootInvalid)
		} else if err != nil {
			return nil, err
		}
	}
	if len(in.AssetIDs) > 0 {
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM assets a WHERE a.id=ANY($2::bigint[]) AND ($1=ANY(a.task_ids) OR EXISTS(SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id))`, taskID, in.AssetIDs).Scan(&count); err != nil {
			return nil, err
		}
		if count != len(in.AssetIDs) {
			return nil, fmt.Errorf("%w: 关联资产不属于当前任务", ErrLootInvalid)
		}
	}
	secret, _ := json.Marshal(in.Secret)
	assets, _ := json.Marshal(in.AssetIDs)
	query := `INSERT INTO task_loot(task_id,node_id,finding_id,loot_type,label,secret,evidence,confidence,status,asset_ids,worker,fingerprint)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT(task_id,loot_type,fingerprint) DO UPDATE SET updated_at=now(),
 evidence=CASE
   WHEN task_loot.confidence='observed' AND EXCLUDED.confidence='inferred' THEN task_loot.evidence
   WHEN task_loot.status='unverified' THEN EXCLUDED.evidence
   ELSE task_loot.evidence END,
 node_id=CASE
   WHEN task_loot.confidence='observed' AND EXCLUDED.confidence='inferred' THEN task_loot.node_id
   WHEN task_loot.status='unverified' THEN EXCLUDED.node_id
   ELSE task_loot.node_id END,
 worker=CASE
   WHEN task_loot.confidence='observed' AND EXCLUDED.confidence='inferred' THEN task_loot.worker
   WHEN task_loot.status='unverified' THEN EXCLUDED.worker
   ELSE task_loot.worker END,
 confidence=CASE WHEN task_loot.confidence='observed' THEN 'observed' ELSE EXCLUDED.confidence END,
 status=CASE WHEN task_loot.status='unverified' THEN EXCLUDED.status ELSE task_loot.status END,
 finding_id=COALESCE(task_loot.finding_id, EXCLUDED.finding_id)
RETURNING ` + lootCols
	returning, err := scanLoot(tx.QueryRowContext(ctx, query, taskID, node, in.FindingID, in.LootType, in.Label, string(secret), in.Evidence, in.Confidence, in.Status, string(assets), worker, lootFingerprint(in)))
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return returning, nil
}

func lootScope() string {
	return ` FROM task_loot l JOIN tasks t ON t.id=l.task_id AND t.deleted_at IS NULL WHERE ($1::bigint=0 OR l.task_id=$1 OR EXISTS(SELECT 1 FROM task_relations r WHERE r.task_id=$1 AND r.source_task_id=l.task_id))`
}

func (d *DB) ListLoot(ctx context.Context, f LootFilter) (*LootPage, error) {
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 25
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	page := &LootPage{Items: []*LootItem{}, Counts: map[string]int{}, Enabled: d.GetBool(SettingTaskIntelligence, false)}
	for _, kind := range lootTypes {
		page.Counts[kind] = 0
	}
	scope := lootScope()
	args := []any{f.TaskID}
	rows, err := d.QueryContext(ctx, `SELECT loot_type,count(*)`+scope+` GROUP BY loot_type`, args...)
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
	where := scope + ` AND ($2='' OR l.loot_type=$2) AND ($3='' OR l.status=$3) AND ($4='' OR l.label ILIKE '%'||$4||'%' OR l.evidence ILIKE '%'||$4||'%' OR l.worker ILIKE '%'||$4||'%')`
	args = append(args, f.LootType, f.Status, f.Query)
	if err = d.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&page.Total); err != nil {
		return nil, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err = d.QueryContext(ctx, `SELECT `+lootSelectCols+where+` ORDER BY l.id DESC LIMIT $5 OFFSET $6`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		item, e := scanLoot(rows)
		if e != nil {
			return nil, e
		}
		item.Inherited = f.TaskID > 0 && item.TaskID != f.TaskID
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

func (d *DB) GetLoot(ctx context.Context, id int64) (*LootItem, error) {
	item, err := scanLoot(d.QueryRowContext(ctx, `SELECT `+lootSelectCols+` FROM task_loot l JOIN tasks t ON t.id=l.task_id AND t.deleted_at IS NULL WHERE l.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLootNotFound
	}
	return item, err
}

func (d *DB) UpdateLootStatus(ctx context.Context, taskID, id int64, status string) error {
	if !ValidLootStatus(status) {
		return fmt.Errorf("%w: 状态无效", ErrLootInvalid)
	}
	result, err := d.ExecContext(ctx, `UPDATE task_loot SET status=$3,updated_at=now() WHERE id=$1 AND task_id=$2 AND EXISTS(SELECT 1 FROM tasks WHERE id=$2 AND deleted_at IS NULL)`, id, taskID, status)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrLootNotFound
	}
	return nil
}
