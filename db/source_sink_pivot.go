package db

import (
	"context"
	"fmt"
	"sort"
)

// SourceSinkProbeCandidate is a DERIVED, read-only suggestion pairing a
// statically located dangerous sink (from task_source_sinks) with one of the
// task's own authorized web assets to validate it against at runtime.
//
// Deriving a candidate performs no network activity and dispatches nothing. It
// never widens authorization: candidate targets are enumerated strictly from
// the task's own authorized assets (QueryByTask: $taskID = ANY(task_ids)) with
// intercepted assets removed, so a cross-task or out-of-scope asset can never
// appear here. Any live validation still goes through the unchanged
// execution-time scope gate (URLInScope / asset gates) via addOneIntent; this
// type only turns a static hypothesis into a scope-enforced validation target,
// with an evidence reference back to the source sink.
type SourceSinkProbeCandidate struct {
	SourceSinkID  int64             `json:"source_sink_id"`
	SinkType      string            `json:"sink_type"`
	RoutePath     string            `json:"route_path"`
	HTTPMethod    string            `json:"http_method"`
	ParamSpec     []SourceSinkParam `json:"param_spec"`
	AuthGap       string            `json:"auth_gap"`
	AuthGapNote   string            `json:"auth_gap_note"`
	Confidence    string            `json:"confidence"`
	TargetAssetID int64             `json:"target_asset_id"`
	TargetType    string            `json:"target_type"`
	TargetLabel   string            `json:"target_label"`
	Rationale     string            `json:"rationale"`
	// EvidenceFindingID points at the finding the source sink is anchored to
	// (0 when none), so a candidate carries an evidence/audit trail.
	EvidenceFindingID int64 `json:"evidence_finding_id,omitempty"`
}

// sourceSinkProbeTargetTypes are the asset types a web-route sink can be
// validated against. Targets are always further restricted to the task's own
// authorized assets; this only narrows by type.
var sourceSinkProbeTargetTypes = []string{"endpoint", "service", "app", "subdomain"}

// DeriveSourceSinkProbeCandidates computes the read-only probe-candidate list
// for a task: for each UNVERIFIED source-sink owned by the task, which of the
// task's already authorized web assets that sink could be dynamically validated
// against. It issues no network requests and dispatches nothing. Source sinks
// inherited from related tasks, and sinks already triaged
// (confirmed/refuted/ignored), are excluded.
func (d *DB) DeriveSourceSinkProbeCandidates(ctx context.Context, taskID int64) ([]*SourceSinkProbeCandidate, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: 需要 task_id", ErrSourceSinkInvalid)
	}
	var sinks []*SourceSinkItem
	for offset := 0; ; offset += 100 {
		page, err := d.ListSourceSinks(ctx, SourceSinkFilter{TaskID: taskID, Status: "unverified", Limit: 100, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, s := range page.Items {
			if s.Inherited || s.TaskID != taskID {
				continue
			}
			sinks = append(sinks, s)
		}
		if len(page.Items) < 100 || offset > 10000 {
			break
		}
	}
	if len(sinks) == 0 {
		return []*SourceSinkProbeCandidate{}, nil
	}

	// Fetch the task's authorized web assets once, deduped by id. taskAuthorizedAssets
	// reuses QueryByTask (the same-task authorization boundary) and drops intercepted
	// assets, so nothing out-of-scope is ever enumerated.
	assetByID := map[int64]*Asset{}
	order := []int64{}
	for _, typ := range sourceSinkProbeTargetTypes {
		assets, err := d.taskAuthorizedAssets(taskID, typ)
		if err != nil {
			return nil, err
		}
		for _, a := range assets {
			if _, ok := assetByID[a.ID]; !ok {
				assetByID[a.ID] = a
				order = append(order, a.ID)
			}
		}
	}

	mk := func(s *SourceSinkItem, a *Asset) *SourceSinkProbeCandidate {
		c := &SourceSinkProbeCandidate{
			SourceSinkID:  s.ID,
			SinkType:      s.SinkType,
			RoutePath:     s.RoutePath,
			HTTPMethod:    s.HTTPMethod,
			ParamSpec:     s.ParamSpec,
			AuthGap:       s.AuthGap,
			AuthGapNote:   s.AuthGapNote,
			Confidence:    s.Confidence,
			TargetAssetID: a.ID,
			TargetType:    a.Type,
			TargetLabel:   assetLabel(a),
			Rationale:     sourceSinkProbeRationale(s, a),
		}
		if s.FindingID != nil {
			c.EvidenceFindingID = *s.FindingID
		}
		return c
	}
	candidates := []*SourceSinkProbeCandidate{}
	for _, s := range sinks {
		if s.TargetAssetID != nil {
			// Operator pinned an explicit target: validate only it, and only if it
			// is one of the task's authorized (non-intercepted) web assets.
			if a, ok := assetByID[*s.TargetAssetID]; ok {
				candidates = append(candidates, mk(s, a))
			}
			continue
		}
		// No explicit target: offer every authorized web asset as a candidate.
		for _, id := range order {
			candidates = append(candidates, mk(s, assetByID[id]))
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].SourceSinkID != candidates[j].SourceSinkID {
			return candidates[i].SourceSinkID > candidates[j].SourceSinkID
		}
		return candidates[i].TargetAssetID < candidates[j].TargetAssetID
	})
	return candidates, nil
}

func sourceSinkProbeRationale(s *SourceSinkItem, a *Asset) string {
	gap := "鉴权未知"
	switch s.AuthGap {
	case "missing":
		gap = "鉴权缺失"
	case "partial":
		gap = "鉴权部分覆盖"
	case "none":
		gap = "有鉴权"
	}
	method := s.HTTPMethod
	if method == "" {
		method = "ANY"
	}
	return fmt.Sprintf("源码静态定位的 %s sink(%s %s,%s)可在同任务授权资产 %s 上做动态证真", s.SinkType, method, s.RoutePath, gap, assetLabel(a))
}

// RecordSourceSinkProbe records that a source sink was dispatched as a
// scope-enforced validation intent against one of the task's authorized assets.
// It is idempotent on (task_id, source_sink_id, target_asset_id): a repeat
// returns created=false so the caller does not spawn a duplicate intent.
func (d *DB) RecordSourceSinkProbe(ctx context.Context, taskID, sinkID, assetID, intentNodeID int64, sinkType, worker string) (bool, error) {
	res, err := d.Exec(`INSERT INTO task_source_sink_probes(task_id,source_sink_id,target_asset_id,intent_node_id,sink_type,worker)
VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT(task_id,source_sink_id,target_asset_id) DO NOTHING`, taskID, sinkID, assetID, intentNodeID, sinkType, worker)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ExistingSourceSinkProbes returns the (source_sink_id, target_asset_id) pairs
// already dispatched for a task, keyed "sinkID:assetID", so the dispatcher skips
// them.
func (d *DB) ExistingSourceSinkProbes(ctx context.Context, taskID int64) (map[string]bool, error) {
	rows, err := d.Query(`SELECT source_sink_id, target_asset_id FROM task_source_sink_probes WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var sinkID, assetID int64
		if err := rows.Scan(&sinkID, &assetID); err != nil {
			return nil, err
		}
		out[fmt.Sprintf("%d:%d", sinkID, assetID)] = true
	}
	return out, rows.Err()
}

// ---- Graybox closure: static sink -> dispatched probes -> proven findings ----

// SourceSinkChainFinding is one finding reached on a probe intent (or a node it
// yielded), i.e. a dynamically-proven step of the graybox chain.
type SourceSinkChainFinding struct {
	FindingID int64  `json:"finding_id"`
	NodeID    int64  `json:"node_id"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Status    string `json:"status"`
}

// SourceSinkChainProbe is one dispatched probe: the authorized target, the intent
// it drove, and any findings that intent reached.
type SourceSinkChainProbe struct {
	TargetAssetID int64                    `json:"target_asset_id"`
	TargetLabel   string                   `json:"target_label"`
	IntentNodeID  int64                    `json:"intent_node_id"`
	IntentState   string                   `json:"intent_state"`
	Findings      []SourceSinkChainFinding `json:"findings"`
}

// SourceSinkChain is the assembled graybox chain rooted at one static source
// sink: the sink, the scope-enforced probe intents dispatched from it, and the
// findings those probes reached. Read-only and advisory; it walks the existing
// provenance (task_source_sink_probes) and exploration graph, adding no edges.
type SourceSinkChain struct {
	SourceSinkID int64                  `json:"source_sink_id"`
	SinkType     string                 `json:"sink_type"`
	RoutePath    string                 `json:"route_path"`
	AuthGap      string                 `json:"auth_gap"`
	Status       string                 `json:"status"`
	FindingID    int64                  `json:"finding_id,omitempty"`
	Probes       []SourceSinkChainProbe `json:"probes"`
}

type sourceSinkChainMeta struct {
	sinkType, routePath, authGap, status string
	findingID                            int64
}

// AssembleSourceSinkChains builds the graybox closure view for a task from the
// probe provenance recorded by RecordSourceSinkProbe. Only source sinks owned by
// the task (not inherited from related tasks) root a chain, keeping the view
// same-task.
func (d *DB) AssembleSourceSinkChains(ctx context.Context, taskID int64) ([]*SourceSinkChain, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: 需要 task_id", ErrSourceSinkInvalid)
	}
	meta := map[int64]sourceSinkChainMeta{}
	for offset := 0; ; offset += 100 {
		page, err := d.ListSourceSinks(ctx, SourceSinkFilter{TaskID: taskID, Limit: 100, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, s := range page.Items {
			if s.Inherited || s.TaskID != taskID {
				continue
			}
			var fid int64
			if s.FindingID != nil {
				fid = *s.FindingID
			}
			meta[s.ID] = sourceSinkChainMeta{sinkType: s.SinkType, routePath: s.RoutePath, authGap: s.AuthGap, status: s.Status, findingID: fid}
		}
		if len(page.Items) < 100 || offset > 10000 {
			break
		}
	}

	rows, err := d.Query(`SELECT p.source_sink_id, p.target_asset_id,
COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, ''),
p.intent_node_id, COALESCE(n.state,'')
FROM task_source_sink_probes p
LEFT JOIN assets a ON a.id=p.target_asset_id
LEFT JOIN exploration_nodes n ON n.id=p.intent_node_id
WHERE p.task_id=$1 ORDER BY p.source_sink_id DESC, p.id`, taskID)
	if err != nil {
		return nil, err
	}
	chains := []*SourceSinkChain{}
	bySink := map[int64]*SourceSinkChain{}
	type probeRef struct {
		ch  *SourceSinkChain
		idx int
	}
	probeByIntent := map[int64]probeRef{}
	intentNodeIDs := []int64{}
	func() {
		defer rows.Close()
		for rows.Next() {
			var sinkID, assetID, intentNode int64
			var label, state string
			if err = rows.Scan(&sinkID, &assetID, &label, &intentNode, &state); err != nil {
				return
			}
			m, ok := meta[sinkID]
			if !ok {
				continue
			}
			ch := bySink[sinkID]
			if ch == nil {
				ch = &SourceSinkChain{SourceSinkID: sinkID, SinkType: m.sinkType, RoutePath: m.routePath, AuthGap: m.authGap, Status: m.status, FindingID: m.findingID}
				bySink[sinkID] = ch
				chains = append(chains, ch)
			}
			ch.Probes = append(ch.Probes, SourceSinkChainProbe{TargetAssetID: assetID, TargetLabel: label, IntentNodeID: intentNode, IntentState: state})
			probeByIntent[intentNode] = probeRef{ch: ch, idx: len(ch.Probes) - 1}
			intentNodeIDs = append(intentNodeIDs, intentNode)
		}
	}()
	if err != nil {
		return nil, err
	}
	if len(intentNodeIDs) == 0 {
		return chains, nil
	}

	frows, err := d.Query(`SELECT src.id, f.id, f.node_id, COALESCE(f.name,''), COALESCE(f.severity,''), COALESCE(f.summary,''), COALESCE(f.status,'')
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
		var name, severity, summary, status string
		if err := frows.Scan(&intentNode, &findingID, &nodeID, &name, &severity, &summary, &status); err != nil {
			return nil, err
		}
		ref, ok := probeByIntent[intentNode]
		if !ok {
			continue
		}
		p := &ref.ch.Probes[ref.idx]
		var n int64
		if nodeID != nil {
			n = *nodeID
		}
		p.Findings = append(p.Findings, SourceSinkChainFinding{FindingID: findingID, NodeID: n, Name: name, Severity: severity, Summary: summary, Status: status})
	}
	return chains, frows.Err()
}
