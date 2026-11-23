package db

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// LootPivotCandidate is a DERIVED, read-only suggestion: a stored loot item on
// one side, and an asset that is already authorized for the SAME task on the
// other, where that secret could plausibly be reused or a pivot attempted.
//
// Deriving a candidate performs no network activity and dispatches nothing. It
// never widens authorization: candidate targets are enumerated strictly from
// the task's own authorized assets (QueryByTask: $taskID = ANY(task_ids)), so a
// cross-task or out-of-scope asset can never appear here. Any live reuse still
// goes through the unchanged execution-time scope gate (URLInScope / asset
// gates); this type only helps an operator see which authorized assets a secret
// opens up, with an evidence reference back to the source loot.
type LootPivotCandidate struct {
	LootID        int64  `json:"loot_id"`
	LootType      string `json:"loot_type"`
	LootLabel     string `json:"loot_label"`
	LootStatus    string `json:"loot_status"`
	PivotKind     string `json:"pivot_kind"`
	TargetAssetID int64  `json:"target_asset_id"`
	TargetType    string `json:"target_type"`
	TargetLabel   string `json:"target_label"`
	Rationale     string `json:"rationale"`
	// EvidenceFindingID points at the finding the source loot is anchored to
	// (0 when none), so a candidate carries an evidence/audit trail.
	EvidenceFindingID int64 `json:"evidence_finding_id,omitempty"`
}

// pivotTargetTypes maps a loot type to the asset types whose candidates we
// enumerate, plus the pivot kind label. Targets are always restricted to the
// task's own authorized assets afterwards; this only narrows by asset type.
var pivotTargetTypes = map[string]struct {
	types []string
	kind  string
}{
	"access_key":         {[]string{"service", "endpoint", "app", "subdomain"}, "credential_reuse"},
	"service_credential": {[]string{"service", "endpoint", "app", "subdomain"}, "credential_reuse"},
	"session_token":      {[]string{"service", "endpoint", "subdomain"}, "session_replay"},
	"db_credential":      {[]string{"service"}, "db_login"},
	"jwt_secret":         {[]string{"service", "endpoint"}, "jwt_forge"},
	"internal_cidr":      {[]string{"ip"}, "internal_reach"},
	"ssrf_entry":         {[]string{"ip", "service", "endpoint"}, "ssrf_pivot"},
}

// dataStoreHints identify a service asset that looks like a data store / object
// storage, so a db_credential pivot targets the right services rather than any
// web service.
var dataStoreHints = []string{
	"redis", "elasticsearch", "elastic", "mysql", "mariadb", "postgres", "postgresql",
	"mongo", "mongodb", "memcache", "memcached", "oracle", "mssql", "sqlserver",
	"clickhouse", "cassandra", "db", "database", "oss", "s3", "minio", "cos", "object",
}

const pivotAssetFetchCap = 20000

func assetLabel(a *Asset) string {
	for _, v := range []string{a.URL, a.Domain, a.IP, a.AppName, a.RootDomain} {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return fmt.Sprintf("asset#%d", a.ID)
}

func looksLikeDataStore(a *Asset) bool {
	hay := strings.ToLower(strings.Join([]string{a.ServiceType, a.ServiceName, a.URL, a.PageTitle}, " "))
	for _, h := range dataStoreHints {
		if strings.Contains(hay, h) {
			return true
		}
	}
	return false
}

// assetHost returns the host (domain or IP) an asset hangs off, for scope-shape
// checks that do not need a full URL.
func assetHost(a *Asset) string {
	if a.Domain != "" {
		return a.Domain
	}
	if a.IP != "" {
		return a.IP
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			return u.Hostname()
		}
	}
	return ""
}

// taskAuthorizedAssets returns the task's own authorized assets of the given
// type, deduplicated. It reuses QueryByTask, whose predicate ($taskID =
// ANY(task_ids)) IS the same-task authorization boundary, so nothing outside
// the task's authorized scope is ever returned.
func (d *DB) taskAuthorizedAssets(taskID int64, typ string) ([]*Asset, error) {
	out := []*Asset{}
	seen := map[int64]bool{}
	offset := 0
	for len(out) < pivotAssetFetchCap {
		limit := 100
		if remaining := pivotAssetFetchCap - len(out); remaining < limit {
			limit = remaining
		}
		batch, err := d.Assets().QueryByTask(taskID, typ, limit, offset)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		for _, a := range batch {
			if !seen[a.ID] {
				seen[a.ID] = true
				out = append(out, a)
			}
		}
		if len(batch) < limit {
			break
		}
		offset += limit
	}
	ids := make([]int64, 0, len(out))
	for _, a := range out {
		ids = append(ids, a.ID)
	}
	hits, err := d.Assets().CheckAssetsIntercept(taskID, ids)
	if err != nil {
		return nil, err
	}
	blocked := make(map[int64]struct{}, len(hits))
	for _, hit := range hits {
		if hit.Asset != nil {
			blocked[hit.Asset.ID] = struct{}{}
		}
	}
	if len(blocked) > 0 {
		allowed := out[:0]
		for _, a := range out {
			if _, ok := blocked[a.ID]; !ok {
				allowed = append(allowed, a)
			}
		}
		out = allowed
	}
	return out, nil
}

// DerivePivotCandidates computes the read-only pivot-candidate graph for a task:
// for each stored loot item owned by the task, which of the task's already
// authorized assets that secret could be reused against. It issues no network
// requests and dispatches nothing. Loot inherited from related tasks and loot
// marked invalid/exhausted are excluded, keeping reuse strictly same-task.
func (d *DB) DerivePivotCandidates(ctx context.Context, taskID int64) ([]*LootPivotCandidate, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: 需要 task_id", ErrLootInvalid)
	}
	page, err := d.ListLoot(ctx, LootFilter{TaskID: taskID, Limit: 100})
	if err != nil {
		return nil, err
	}
	loot := page.Items
	// ListLoot caps at 100; page deeper if the task has more loot.
	for offset := 100; len(page.Items) == 100; offset += 100 {
		page, err = d.ListLoot(ctx, LootFilter{TaskID: taskID, Limit: 100, Offset: offset})
		if err != nil {
			return nil, err
		}
		loot = append(loot, page.Items...)
		if offset > 10000 {
			break
		}
	}

	// Fetch each needed asset type once.
	assetCache := map[string][]*Asset{}
	getAssets := func(typ string) ([]*Asset, error) {
		if v, ok := assetCache[typ]; ok {
			return v, nil
		}
		v, e := d.taskAuthorizedAssets(taskID, typ)
		if e != nil {
			return nil, e
		}
		assetCache[typ] = v
		return v, nil
	}

	candidates := []*LootPivotCandidate{}
	for _, item := range loot {
		// Same-task only: skip loot inherited from related tasks, and loot that
		// is no longer actionable.
		if item.Inherited || item.TaskID != taskID {
			continue
		}
		if item.Status == "invalid" || item.Status == "exhausted" {
			continue
		}
		spec, ok := pivotTargetTypes[item.LootType]
		if !ok {
			continue
		}
		var cidr *net.IPNet
		if item.LootType == "internal_cidr" {
			if _, parsed, e := net.ParseCIDR(item.Secret["cidr"]); e == nil {
				cidr = parsed
			} else {
				continue
			}
		}
		for _, typ := range spec.types {
			assets, e := getAssets(typ)
			if e != nil {
				return nil, e
			}
			for _, a := range assets {
				if !pivotTargetMatches(item, a, cidr) {
					continue
				}
				c := &LootPivotCandidate{
					LootID:        item.ID,
					LootType:      item.LootType,
					LootLabel:     item.Label,
					LootStatus:    item.Status,
					PivotKind:     spec.kind,
					TargetAssetID: a.ID,
					TargetType:    a.Type,
					TargetLabel:   assetLabel(a),
					Rationale:     pivotRationale(item, a, spec.kind),
				}
				if item.FindingID != nil {
					c.EvidenceFindingID = *item.FindingID
				}
				candidates = append(candidates, c)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].LootID != candidates[j].LootID {
			return candidates[i].LootID > candidates[j].LootID
		}
		return candidates[i].TargetAssetID < candidates[j].TargetAssetID
	})
	return candidates, nil
}

// pivotTargetMatches applies the per-loot-type filtering on top of the asset's
// type (the type set was already restricted by the caller).
func pivotTargetMatches(item *LootItem, a *Asset, cidr *net.IPNet) bool {
	switch item.LootType {
	case "db_credential":
		return looksLikeDataStore(a)
	case "internal_cidr":
		ip := net.ParseIP(strings.TrimSpace(a.IP))
		return cidr != nil && ip != nil && cidr.Contains(ip)
	default:
		// credential_reuse / session_replay / jwt_forge / ssrf_pivot: any
		// authorized asset of the allowed type with an addressable host.
		return assetHost(a) != "" || (a.Type == "app" && strings.TrimSpace(a.AppName) != "")
	}
}

func pivotRationale(item *LootItem, a *Asset, kind string) string {
	switch kind {
	case "db_login":
		return fmt.Sprintf("数据库口令「%s」可在同任务授权数据服务 %s 上做登录复用验证", item.Label, assetLabel(a))
	case "jwt_forge":
		return fmt.Sprintf("JWT 密钥「%s」可用于对同任务授权接口 %s 伪造/验证令牌", item.Label, assetLabel(a))
	case "session_replay":
		return fmt.Sprintf("会话令牌「%s」可在同任务授权资产 %s 上重放验证", item.Label, assetLabel(a))
	case "internal_reach":
		return fmt.Sprintf("内网段「%s」覆盖同任务授权主机 %s,可做可达性纵深验证", item.Label, assetLabel(a))
	case "ssrf_pivot":
		return fmt.Sprintf("SSRF 入口「%s」可尝试到达同任务授权资产 %s", item.Label, assetLabel(a))
	default:
		return fmt.Sprintf("凭据「%s」可在同任务授权资产 %s 上做复用验证", item.Label, assetLabel(a))
	}
}

// ---- Attack-chain pivot dispatch provenance + chain assembly (PR3) ----

// RecordPivotIntent records that a loot item was dispatched as a scope-enforced
// deepening intent against one of the task's authorized assets. It is
// idempotent on (task_id, loot_id, target_asset_id): a repeat returns
// created=false so the caller does not spawn a duplicate intent.
func (d *DB) RecordPivotIntent(ctx context.Context, taskID, lootID, assetID, intentNodeID int64, kind, worker string) (bool, error) {
	res, err := d.Exec(`INSERT INTO task_loot_pivots(task_id,loot_id,target_asset_id,intent_node_id,pivot_kind,worker)
VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT(task_id,loot_id,target_asset_id) DO NOTHING`, taskID, lootID, assetID, intentNodeID, kind, worker)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ExistingPivotPairs returns the (loot_id, target_asset_id) pairs already
// dispatched for a task, keyed "lootID:assetID", so the dispatcher skips them.
func (d *DB) ExistingPivotPairs(ctx context.Context, taskID int64) (map[string]bool, error) {
	rows, err := d.Query(`SELECT loot_id, target_asset_id FROM task_loot_pivots WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var lootID, assetID int64
		if err := rows.Scan(&lootID, &assetID); err != nil {
			return nil, err
		}
		out[fmt.Sprintf("%d:%d", lootID, assetID)] = true
	}
	return out, rows.Err()
}

// LootChainFinding is one finding reached on a pivot intent (or a node it
// yielded), i.e. a verified step of the chain.
type LootChainFinding struct {
	FindingID int64  `json:"finding_id"`
	NodeID    int64  `json:"node_id"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
}

// LootChainPivot is one dispatched pivot: the authorized target, the intent it
// drove, and any findings that intent reached.
type LootChainPivot struct {
	PivotKind     string             `json:"pivot_kind"`
	TargetAssetID int64              `json:"target_asset_id"`
	TargetLabel   string             `json:"target_label"`
	IntentNodeID  int64              `json:"intent_node_id"`
	IntentState   string             `json:"intent_state"`
	Findings      []LootChainFinding `json:"findings"`
}

// LootChain is the assembled chain spine rooted at one loot item: its source
// finding (if any) -> the loot -> the pivots dispatched from it -> the findings
// those pivots reached. Walking the existing exploration graph, not a new edge
// type; chains are read-only and advisory.
type LootChain struct {
	LootID          int64            `json:"loot_id"`
	LootType        string           `json:"loot_type"`
	LootLabel       string           `json:"loot_label"`
	SourceFindingID int64            `json:"source_finding_id,omitempty"`
	Pivots          []LootChainPivot `json:"pivots"`
}

type lootChainMeta struct {
	typ, label, status string
	findingID          int64
}

// AssembleLootChains builds the attack-chain view for a task from the pivot
// provenance recorded by RecordPivotIntent. Only loot owned by the task (not
// inherited from related tasks) roots a chain, keeping the view same-task.
func (d *DB) AssembleLootChains(ctx context.Context, taskID int64) ([]*LootChain, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: 需要 task_id", ErrLootInvalid)
	}
	// Owned loot metadata.
	meta := map[int64]lootChainMeta{}
	page, err := d.ListLoot(ctx, LootFilter{TaskID: taskID, Limit: 100})
	if err != nil {
		return nil, err
	}
	collect := func(p *LootPage) {
		for _, it := range p.Items {
			if it.TaskID != taskID || it.Inherited {
				continue
			}
			var fid int64
			if it.FindingID != nil {
				fid = *it.FindingID
			}
			meta[it.ID] = lootChainMeta{typ: it.LootType, label: it.Label, status: it.Status, findingID: fid}
		}
	}
	collect(page)
	for offset := 100; len(page.Items) == 100; offset += 100 {
		page, err = d.ListLoot(ctx, LootFilter{TaskID: taskID, Limit: 100, Offset: offset})
		if err != nil {
			return nil, err
		}
		collect(page)
		if offset > 10000 {
			break
		}
	}

	// Pivot rows for the task.
	rows, err := d.Query(`SELECT p.loot_id, p.pivot_kind, p.target_asset_id,
COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, ''),
p.intent_node_id, COALESCE(n.state,'')
FROM task_loot_pivots p
LEFT JOIN assets a ON a.id=p.target_asset_id
LEFT JOIN exploration_nodes n ON n.id=p.intent_node_id
WHERE p.task_id=$1 ORDER BY p.loot_id DESC, p.id`, taskID)
	if err != nil {
		return nil, err
	}
	chains := []*LootChain{}
	byLoot := map[int64]*LootChain{}
	type pivotRef struct {
		ch  *LootChain
		idx int
	}
	pivotByIntent := map[int64]pivotRef{}
	intentNodeIDs := []int64{}
	func() {
		defer rows.Close()
		for rows.Next() {
			var lootID, assetID, intentNode int64
			var kind, label, state string
			if err = rows.Scan(&lootID, &kind, &assetID, &label, &intentNode, &state); err != nil {
				return
			}
			m, ok := meta[lootID]
			if !ok {
				continue // loot not owned by this task; skip
			}
			ch := byLoot[lootID]
			if ch == nil {
				ch = &LootChain{LootID: lootID, LootType: m.typ, LootLabel: m.label, SourceFindingID: m.findingID}
				byLoot[lootID] = ch
				chains = append(chains, ch)
			}
			ch.Pivots = append(ch.Pivots, LootChainPivot{PivotKind: kind, TargetAssetID: assetID, TargetLabel: label, IntentNodeID: intentNode, IntentState: state})
			pivotByIntent[intentNode] = pivotRef{ch: ch, idx: len(ch.Pivots) - 1}
			intentNodeIDs = append(intentNodeIDs, intentNode)
		}
	}()
	if err != nil {
		return nil, err
	}
	if len(intentNodeIDs) == 0 {
		return chains, nil
	}

	// Findings reached on each pivot intent: the intent node itself, or a
	// finding node it yielded/spawned.
	frows, err := d.Query(`SELECT src.id, f.id, f.node_id, COALESCE(f.name,''), COALESCE(f.severity,''), COALESCE(f.summary,'')
FROM unnest($2::bigint[]) AS src(id)
JOIN findings f ON f.task_id=$1 AND (
    f.node_id = src.id
    OR f.node_id IN (SELECT e.dst_id FROM exploration_edges e WHERE e.src_id=src.id AND e.rel IN ('yields','spawns'))
)
ORDER BY f.id`, taskID, intentNodeIDs)
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	for frows.Next() {
		var intentNode, findingID int64
		var nodeID *int64
		var name, severity, summary string
		if err := frows.Scan(&intentNode, &findingID, &nodeID, &name, &severity, &summary); err != nil {
			return nil, err
		}
		ref, ok := pivotByIntent[intentNode]
		if !ok {
			continue
		}
		p := &ref.ch.Pivots[ref.idx]
		var n int64
		if nodeID != nil {
			n = *nodeID
		}
		p.Findings = append(p.Findings, LootChainFinding{FindingID: findingID, NodeID: n, Name: name, Severity: severity, Summary: summary})
	}
	return chains, frows.Err()
}
