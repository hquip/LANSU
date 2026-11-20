package agentcore

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func ForkThread(root, sourceID, newID, atEventID, title string) (*ThreadRecord, error) {
	sourceID = safeID(sourceID)
	if sourceID == "" {
		return nil, errors.New("source thread id required")
	}
	if strings.TrimSpace(newID) == "" {
		newID = sourceID + "-fork-" + time.Now().UTC().Format("20060102-150405")
	}
	newID = safeID(newID)
	ts := NewThreadStore(root)
	src, err := ts.ReadThread(sourceID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	dst := *src
	dst.ID = newID
	dst.Title = firstNonEmpty(title, src.Title+" fork")
	dst.Status = "forked"
	dst.ParentID = sourceID
	dst.BranchName = newID
	dst.ForkedFromEventID = strings.TrimSpace(atEventID)
	dst.HandoffExternalID = ""
	dst.HandoffAt = time.Time{}
	dst.RequeueCount = 0
	dst.LastFailure = ""
	dst.Archived = false
	dst.CreatedAt = now
	dst.UpdatedAt = now
	dst.Messages = append([]Message{}, src.Messages...)
	dst.Messages = trimMessagesAtEvent(dst.Messages, atEventID)
	dst.Messages = append(dst.Messages, Message{Role: "system", Content: "forked from " + sourceID, CreatedAt: now})
	if err := ts.writeThread(&dst); err != nil {
		return nil, err
	}
	copiedEvents := copyEvents(root, sourceID, newID, atEventID)
	copyJSONIfExists(filepath.Join(root, "plans", sourceID+".json"), filepath.Join(root, "plans", newID+".json"), func(p *PlanRecord) {
		p.ThreadID = newID
		p.UpdatedAt = now
	})
	copyRolloutForFork(root, sourceID, newID, copiedEvents)
	copyDebugForFork(root, sourceID, newID, copiedEvents, now)
	copyGraphForFork(root, sourceID, newID, copiedEvents, now)
	return &dst, nil
}

type ThreadMetaUpdate struct {
	Title             *string
	Status            *string
	BranchName        *string
	HandoffExternalID *string
	Failure           *string
	Pinned            *bool
	Archived          *bool
	Note              string
	IncrementRequeue  bool
}

func UpdateThreadMeta(root, id string, upd ThreadMetaUpdate) (*ThreadRecord, error) {
	ts := NewThreadStore(root)
	rec, err := ts.ReadThread(id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if upd.Title != nil {
		rec.Title = strings.TrimSpace(*upd.Title)
	}
	if upd.Status != nil {
		rec.Status = strings.TrimSpace(*upd.Status)
	}
	if upd.BranchName != nil {
		rec.BranchName = strings.TrimSpace(*upd.BranchName)
	}
	if upd.HandoffExternalID != nil {
		rec.HandoffExternalID = strings.TrimSpace(*upd.HandoffExternalID)
		rec.HandoffAt = now
	}
	if upd.Failure != nil {
		rec.LastFailure = strings.TrimSpace(*upd.Failure)
	}
	if upd.Pinned != nil {
		rec.Pinned = *upd.Pinned
	}
	if upd.Archived != nil {
		rec.Archived = *upd.Archived
	}
	if upd.IncrementRequeue {
		rec.RequeueCount++
	}
	rec.UpdatedAt = now
	if strings.TrimSpace(upd.Note) != "" {
		rec.Messages = append(rec.Messages, Message{Role: "system", Content: strings.TrimSpace(upd.Note), CreatedAt: now})
	}
	return rec, ts.writeThread(rec)
}

func CompareThreads(root, leftID, rightID string) (map[string]any, error) {
	left, err := NewThreadStore(root).ReadThread(leftID)
	if err != nil {
		return nil, err
	}
	right, err := NewThreadStore(root).ReadThread(rightID)
	if err != nil {
		return nil, err
	}
	leftEvents, _ := NewEventStore(root).List(leftID, 2000)
	rightEvents, _ := NewEventStore(root).List(rightID, 2000)
	leftGraph, _ := NewGraphStore(root).Read(leftID)
	rightGraph, _ := NewGraphStore(root).Read(rightID)
	leftTools := eventToolCounts(leftEvents)
	rightTools := eventToolCounts(rightEvents)
	leftTypes := graphTypeCounts(leftGraph)
	rightTypes := graphTypeCounts(rightGraph)
	return map[string]any{
		"left": map[string]any{
			"id": left.ID, "status": left.Status, "messages": len(left.Messages), "events": len(leftEvents), "graph_nodes": graphNodeCount(leftGraph), "graph_edges": graphEdgeCount(leftGraph), "tools": leftTools, "graph_types": leftTypes, "latest_events": latestEventSummaries(leftEvents, 6),
		},
		"right": map[string]any{
			"id": right.ID, "status": right.Status, "messages": len(right.Messages), "events": len(rightEvents), "graph_nodes": graphNodeCount(rightGraph), "graph_edges": graphEdgeCount(rightGraph), "tools": rightTools, "graph_types": rightTypes, "latest_events": latestEventSummaries(rightEvents, 6),
		},
		"diff": map[string]any{
			"status_changed":     left.Status != right.Status,
			"message_delta":      len(right.Messages) - len(left.Messages),
			"event_delta":        len(rightEvents) - len(leftEvents),
			"graph_node_delta":   graphNodeCount(rightGraph) - graphNodeCount(leftGraph),
			"graph_edge_delta":   graphEdgeCount(rightGraph) - graphEdgeCount(leftGraph),
			"tool_delta":         intMapDelta(leftTools, rightTools),
			"graph_type_delta":   intMapDelta(leftTypes, rightTypes),
			"recommendation":     compareThreadRecommendation(left, right, leftEvents, rightEvents, leftGraph, rightGraph),
			"left_unique_tools":  uniqueMapKeys(leftTools, rightTools),
			"right_unique_tools": uniqueMapKeys(rightTools, leftTools),
			"left_unique_types":  uniqueMapKeys(leftTypes, rightTypes),
			"right_unique_types": uniqueMapKeys(rightTypes, leftTypes),
		},
	}, nil
}

func MarkThreadStatus(root, id, status, note string) (*ThreadRecord, error) {
	st := firstNonEmpty(status)
	upd := ThreadMetaUpdate{Note: note}
	if st != "" {
		upd.Status = &st
	}
	return UpdateThreadMeta(root, id, upd)
}

func trimMessagesAtEvent(messages []Message, eventID string) []Message {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return messages
	}
	for i, msg := range messages {
		if msg.EventID == eventID {
			return append([]Message{}, messages[:i+1]...)
		}
	}
	return messages
}

func copyEvents(root, sourceID, newID, atEventID string) map[string]bool {
	events, _ := NewEventStore(root).List(sourceID, 5000)
	store := NewEventStore(root)
	copied := map[string]bool{}
	for _, ev := range events {
		oldID := strings.TrimSpace(ev.ID)
		ev.ThreadID = newID
		_, _ = store.Append(ev)
		if oldID != "" {
			copied[oldID] = true
		}
		if atEventID != "" && oldID == atEventID {
			break
		}
	}
	return copied
}

func copyGraphForFork(root, sourceID, newID string, copiedEvents map[string]bool, now time.Time) {
	src, err := NewGraphStore(root).Read(sourceID)
	if err != nil || src == nil {
		return
	}
	if len(copiedEvents) == 0 {
		copyJSONIfExists(filepath.Join(root, "graphs", sourceID+".json"), filepath.Join(root, "graphs", newID+".json"), func(g *GraphRecord) {
			g.ThreadID = newID
			g.UpdatedAt = now
		})
		return
	}
	keep := map[string]bool{"thread:" + sourceID: true, "thread:" + newID: true}
	for id := range copiedEvents {
		keep["event:"+id] = true
	}
	changed := true
	for changed {
		changed = false
		for _, e := range src.Edges {
			if strings.HasPrefix(e.From, "thread:") {
				continue
			}
			if keep[e.From] && !keep[e.To] {
				keep[e.To] = true
				changed = true
			}
		}
	}
	dst := &GraphRecord{ThreadID: newID, UpdatedAt: now}
	for _, n := range src.Nodes {
		if !keep[n.ID] {
			continue
		}
		if n.ID == "thread:"+sourceID {
			n.ID = "thread:" + newID
			n.Label = newID
		}
		dst.Nodes = appendUniqueNode(dst.Nodes, n)
	}
	if len(dst.Nodes) == 0 {
		dst.Nodes = append(dst.Nodes, GraphNode{ID: "thread:" + newID, Type: "thread", Label: newID})
	}
	nodeIDs := map[string]bool{}
	for _, n := range dst.Nodes {
		nodeIDs[n.ID] = true
	}
	for _, e := range src.Edges {
		from, to := e.From, e.To
		if from == "thread:"+sourceID {
			from = "thread:" + newID
		}
		if to == "thread:"+sourceID {
			to = "thread:" + newID
		}
		if nodeIDs[from] && nodeIDs[to] {
			dst.Edges = append(dst.Edges, GraphEdge{From: from, To: to, Label: e.Label})
		}
	}
	_ = NewGraphStore(root).write(dst)
}

func copyRolloutForFork(root, sourceID, newID string, copiedEvents map[string]bool) {
	src, err := NewRolloutStore(root).Read(sourceID)
	if err != nil || src == nil {
		return
	}
	dst := RolloutRecord{ThreadID: newID, TaskID: src.TaskID}
	for _, ev := range src.Events {
		if len(copiedEvents) > 0 && !copiedEvents[strings.TrimSpace(ev.ID)] {
			continue
		}
		ev.ThreadID = newID
		dst.Events = append(dst.Events, ev)
	}
	_ = NewRolloutStore(root).Save(newID, dst.TaskID, dst.Events)
}

func copyDebugForFork(root, sourceID, newID string, copiedEvents map[string]bool, now time.Time) {
	src, err := NewDebugStore(root).Read(sourceID)
	if err != nil || src == nil {
		return
	}
	dst := *src
	dst.ThreadID = newID
	dst.CreatedAt = now
	dst.UpdatedAt = now
	if len(copiedEvents) > 0 {
		events, _ := NewEventStore(root).List(newID, 5000)
		maxStep := 0
		files := map[string]bool{}
		for _, ev := range events {
			if ev.StepNo > maxStep {
				maxStep = ev.StepNo
			}
			for _, f := range ev.Files {
				if strings.TrimSpace(f) != "" {
					files[f] = true
				}
			}
		}
		dst.ModelCalls = filterDebugModelCalls(dst.ModelCalls, maxStep)
		dst.ModelOutputs = filterDebugOutputs(dst.ModelOutputs, maxStep)
		dst.ToolTrace = filterDebugOutputs(dst.ToolTrace, maxStep)
		dst.Evidence = filterDebugEvidence(dst.Evidence, files)
	}
	_ = NewDebugStore(root).write(&dst)
}

func filterDebugModelCalls(in []DebugModelCall, maxStep int) []DebugModelCall {
	if maxStep <= 0 {
		return nil
	}
	var out []DebugModelCall
	for _, call := range in {
		if call.StepNo <= maxStep {
			out = append(out, call)
		}
	}
	return out
}

func filterDebugOutputs(in []DebugOutput, maxStep int) []DebugOutput {
	if maxStep <= 0 {
		return nil
	}
	var out []DebugOutput
	for _, item := range in {
		if item.StepNo <= maxStep {
			out = append(out, item)
		}
	}
	return out
}

func filterDebugEvidence(in []string, keep map[string]bool) []string {
	if len(keep) == 0 {
		return nil
	}
	var out []string
	for _, item := range in {
		if keep[item] {
			out = append(out, item)
		}
	}
	return out
}

func copyJSONIfExists[T any](src, dst string, mutate func(*T)) {
	var v T
	if err := readJSONFile(src, &v); err != nil {
		return
	}
	mutate(&v)
	_ = writeJSONAtomic(dst, &v)
}

func graphNodeCount(g *GraphRecord) int {
	if g == nil {
		return 0
	}
	return len(g.Nodes)
}

func graphEdgeCount(g *GraphRecord) int {
	if g == nil {
		return 0
	}
	return len(g.Edges)
}

func eventToolCounts(events []Event) map[string]int {
	out := map[string]int{}
	for _, ev := range events {
		tool := strings.TrimSpace(ev.Tool)
		if tool == "" {
			tool = string(ev.Type)
		}
		out[tool]++
	}
	return out
}

func graphTypeCounts(g *GraphRecord) map[string]int {
	out := map[string]int{}
	if g == nil {
		return out
	}
	for _, n := range g.Nodes {
		typ := strings.TrimSpace(n.Type)
		if typ == "" {
			typ = "unknown"
		}
		out[typ]++
	}
	return out
}

func intMapDelta(left, right map[string]int) map[string]int {
	out := map[string]int{}
	seen := map[string]bool{}
	for k := range left {
		seen[k] = true
	}
	for k := range right {
		seen[k] = true
	}
	for k := range seen {
		delta := right[k] - left[k]
		if delta != 0 {
			out[k] = delta
		}
	}
	return out
}

func uniqueMapKeys(left, right map[string]int) []string {
	var out []string
	for k := range left {
		if right[k] == 0 {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func latestEventSummaries(events []Event, limit int) []map[string]any {
	if limit <= 0 {
		limit = 6
	}
	start := len(events) - limit
	if start < 0 {
		start = 0
	}
	var out []map[string]any
	for _, ev := range events[start:] {
		out = append(out, map[string]any{
			"id":      ev.ID,
			"type":    ev.Type,
			"tool":    ev.Tool,
			"step_no": ev.StepNo,
			"text":    clampString(strings.Join(strings.Fields(ev.Text), " "), 160),
		})
	}
	return out
}

func compareThreadRecommendation(left, right *ThreadRecord, leftEvents, rightEvents []Event, leftGraph, rightGraph *GraphRecord) string {
	switch {
	case left == nil || right == nil:
		return "missing thread metadata; inspect both branches before continuing"
	case right.Status == "failed" && left.Status != "failed":
		return "right branch failed; continue left or fork before replaying failed steps"
	case left.Status == "failed" && right.Status != "failed":
		return "left branch failed; continue right or inspect left failure before merging"
	case graphNodeCount(rightGraph) > graphNodeCount(leftGraph) && len(rightEvents) >= len(leftEvents):
		return "right branch has more evidence graph coverage"
	case graphNodeCount(leftGraph) > graphNodeCount(rightGraph) && len(leftEvents) >= len(rightEvents):
		return "left branch has more evidence graph coverage"
	case len(rightEvents) > len(leftEvents):
		return "right branch has progressed further in event history"
	case len(leftEvents) > len(rightEvents):
		return "left branch has progressed further in event history"
	default:
		return "branches are structurally similar; compare latest events and graph deltas"
	}
}

func ThreadContinuationHint(root, threadID, eventID string) string {
	events, _ := NewEventStore(root).List(threadID, 2000)
	var out []string
	seen := eventID == ""
	for _, ev := range events {
		if !seen {
			if ev.ID == eventID {
				seen = true
			}
			continue
		}
		if ev.Text != "" {
			out = append(out, fmt.Sprintf("%s %s: %s", ev.Type, ev.Tool, clampString(strings.Join(strings.Fields(ev.Text), " "), 300)))
		}
		if len(out) >= 20 {
			break
		}
	}
	return strings.Join(out, "\n")
}

func ensureDirFor(path string) error {
	return EnsurePrivateDirectory(filepath.Dir(path))
}
