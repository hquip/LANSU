package agentcore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type GraphStore struct {
	Root string
}

type GraphRecord struct {
	ThreadID  string      `json:"thread_id"`
	Nodes     []GraphNode `json:"nodes"`
	Edges     []GraphEdge `json:"edges"`
	UpdatedAt time.Time   `json:"updated_at"`
}

type GraphNode struct {
	ID    string         `json:"id"`
	Type  string         `json:"type"`
	Label string         `json:"label"`
	Data  map[string]any `json:"data,omitempty"`
}

type GraphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

func NewGraphStore(root string) GraphStore {
	return GraphStore{Root: filepath.Clean(root)}
}

func (s GraphStore) AddEvent(threadID string, ev Event) error {
	threadID = safeID(threadID)
	if threadID == "" {
		return errors.New("thread id required")
	}
	rec, readErr := s.Read(threadID)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("read existing evidence graph: %w", readErr)
	}
	if rec == nil {
		rec = &GraphRecord{ThreadID: threadID}
		rec.Nodes = append(rec.Nodes, GraphNode{ID: "thread:" + threadID, Type: "thread", Label: threadID})
	}
	nodeID := "event:" + ev.ID
	rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: nodeID, Type: string(ev.Type), Label: eventLabel(ev), Data: map[string]any{"tool": ev.Tool, "step_no": ev.StepNo}})
	rec.Edges = append(rec.Edges, GraphEdge{From: "thread:" + threadID, To: nodeID, Label: "contains"})
	for _, f := range ev.Files {
		fileNode := "file:" + f
		rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: fileNode, Type: "file", Label: f})
		rec.Edges = append(rec.Edges, GraphEdge{From: nodeID, To: fileNode, Label: "touches"})
	}
	rec.addAutoEvidence(nodeID, ev)
	rec.UpdatedAt = time.Now().UTC()
	return s.write(rec)
}

func (s GraphStore) Read(threadID string) (*GraphRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	var rec GraphRecord
	if err := readJSONFile(filepath.Join(s.Root, "graphs", threadID+".json"), &rec); err != nil {
		return nil, err
	}
	redactGraphRecord(&rec)
	return &rec, nil
}

func (s GraphStore) write(rec *GraphRecord) error {
	redactGraphRecord(rec)
	dir := filepath.Join(s.Root, "graphs")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(dir, safeID(rec.ThreadID)+".json"), rec)
}

func redactGraphRecord(rec *GraphRecord) {
	if rec == nil {
		return
	}
	for i := range rec.Nodes {
		rec.Nodes[i].Label = redactRecordedText(rec.Nodes[i].Label)
		rec.Nodes[i].Data = cloneDebugMap(rec.Nodes[i].Data)
		redactDebugMap(rec.Nodes[i].Data)
	}
}

func appendUniqueNode(nodes []GraphNode, n GraphNode) []GraphNode {
	for _, old := range nodes {
		if old.ID == n.ID {
			return nodes
		}
	}
	return append(nodes, n)
}

func appendUniqueEdge(edges []GraphEdge, e GraphEdge) []GraphEdge {
	for _, old := range edges {
		if old.From == e.From && old.To == e.To && old.Label == e.Label {
			return edges
		}
	}
	return append(edges, e)
}

func eventLabel(ev Event) string {
	if ev.Tool != "" {
		return ev.Tool
	}
	if ev.Text != "" {
		return clampString(ev.Text, 80)
	}
	return string(ev.Type)
}
