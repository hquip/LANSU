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
