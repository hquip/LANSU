package agentcore

import (
	"errors"
	"strings"
)

func (s GraphStore) Search(threadID, query, typ string, limit int) ([]GraphNode, error) {
	rec, err := s.Read(threadID)
	if err != nil {
		return nil, err
	}
	query = strings.ToLower(strings.TrimSpace(query))
	typ = strings.ToLower(strings.TrimSpace(typ))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []GraphNode
	for _, n := range rec.Nodes {
		if typ != "" && strings.ToLower(n.Type) != typ {
			continue
		}
		hay := strings.ToLower(n.ID + " " + n.Type + " " + n.Label + " " + graphDataText(n.Data))
		if query != "" && !strings.Contains(hay, query) {
			continue
		}
		out = append(out, n)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s GraphStore) ExportChain(threadID, startID string, depth int) (map[string]any, error) {
	rec, err := s.Read(threadID)
	if err != nil {
		return nil, err
	}
	if depth <= 0 || depth > 12 {
		depth = 5
	}
	startID = strings.TrimSpace(startID)
	if startID == "" {
		startID = "thread:" + safeID(threadID)
	}
	nodesByID := map[string]GraphNode{}
	for _, n := range rec.Nodes {
		nodesByID[n.ID] = n
	}
	if _, ok := nodesByID[startID]; !ok {
		return nil, errors.New("start node not found: " + startID)
	}
	adj := map[string][]GraphEdge{}
	for _, e := range rec.Edges {
		adj[e.From] = append(adj[e.From], e)
		adj[e.To] = append(adj[e.To], GraphEdge{From: e.To, To: e.From, Label: reverseEdgeLabel(e.Label)})
	}
	seen := map[string]bool{startID: true}
	var nodes []GraphNode
	var edges []GraphEdge
	type item struct {
		ID    string
		Depth int
	}
	queue := []item{{ID: startID}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		nodes = append(nodes, nodesByID[cur.ID])
		if cur.Depth >= depth {
			continue
		}
		for _, e := range adj[cur.ID] {
			if nodesByID[e.To].ID == "" {
				continue
			}
			edges = append(edges, e)
			if !seen[e.To] {
				seen[e.To] = true
				queue = append(queue, item{ID: e.To, Depth: cur.Depth + 1})
			}
		}
	}
	chain := evidenceChainDetail(nodes, edges)
	chainScore, chainMissing := evidenceCoverage(nodes)
	chainSignals := evidenceSignals(&GraphRecord{Nodes: nodes, Edges: edges})
	chainQuality := evidenceChainQuality(nodes, edges, chainSignals, chainMissing)
	return map[string]any{
		"thread_id": threadID,
		"start_id":  startID,
		"depth":     depth,
		"nodes":     nodes,
		"edges":     edges,
		"summary":   evidenceChainSummary(nodes, edges),
		"chain":     chain,
		"timeline":  evidenceTimeline(nodes),
		"quality": map[string]any{
			"coverage_score":   chainScore,
			"missing_core":     chainMissing,
			"signals":          chainSignals,
			"chain_quality":    chainQuality,
			"ready_for_report": truthy(chainQuality["ready_for_report"]),
			"advice":           evidenceRecommendations(chainMissing, anyStringSlice(chainQuality["missing_links"]), chainSignals),
		},
	}, nil
}

func (s GraphStore) Analyze(threadID string) (map[string]any, error) {
	rec, err := s.Read(threadID)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	qualityScores := []float64{}
	signals := evidenceSignals(rec)
	for _, n := range rec.Nodes {
		counts[n.Type]++
		if n.Type == "evidence_quality" && n.Data != nil {
			switch v := n.Data["score"].(type) {
			case float64:
				qualityScores = append(qualityScores, v)
			case int:
				qualityScores = append(qualityScores, float64(v))
			}
		}
	}
	score, missing := evidenceCoverage(rec.Nodes)
	chainQuality := evidenceChainQuality(rec.Nodes, rec.Edges, signals, missing)
	return map[string]any{
		"thread_id":        threadID,
		"node_count":       len(rec.Nodes),
		"edge_count":       len(rec.Edges),
		"type_counts":      counts,
		"missing_core":     missing,
		"quality_scores":   qualityScores,
		"signals":          signals,
		"chain":            evidenceChainDetail(rec.Nodes, rec.Edges),
		"timeline":         evidenceTimeline(rec.Nodes),
		"coverage_score":   score,
		"chain_quality":    chainQuality,
		"ready_for_report": truthy(chainQuality["ready_for_report"]),
		"advice":           evidenceRecommendations(missing, anyStringSlice(chainQuality["missing_links"]), signals),
	}, nil
}

func (s GraphStore) CompareEvidence(threadID, leftID, rightID string) (map[string]any, error) {
	rec, err := s.Read(threadID)
	if err != nil {
		return nil, err
	}
	nodes := map[string]GraphNode{}
	for _, n := range rec.Nodes {
		nodes[n.ID] = n
	}
	left, ok := nodes[strings.TrimSpace(leftID)]
	if !ok {
		return nil, errors.New("left evidence node not found")
	}
	right, ok := nodes[strings.TrimSpace(rightID)]
	if !ok {
		return nil, errors.New("right evidence node not found")
	}
	diff := compareEvidenceData(left.Data, right.Data)
	return map[string]any{
		"thread_id": threadID,
		"left":      map[string]any{"id": left.ID, "type": left.Type, "label": left.Label},
		"right":     map[string]any{"id": right.ID, "type": right.Type, "label": right.Label},
		"diff":      diff,
		"advice":    compareEvidenceAdvice(diff),
	}, nil
}
