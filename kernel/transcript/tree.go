package transcript

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
	"xbai/llm"
)

// TreeNode represents one message or branch_summary node inside a single
// session's append-only JSONL history tree.
type TreeNode struct {
	EntryID       string           `json:"entry_id"`
	ParentEntryID string           `json:"parent_entry_id,omitempty"`
	FromEntryID   string           `json:"from_entry_id,omitempty"`
	Kind          string           `json:"kind"` // message | branch_summary
	BranchLabel   string           `json:"branch_label,omitempty"`
	Role          string           `json:"role,omitempty"`
	Preview       string           `json:"preview,omitempty"`
	Text          string           `json:"text,omitempty"`
	Message       *llm.ChatMessage `json:"message,omitempty"`
	Time          time.Time        `json:"time"`
	Depth         int              `json:"depth"`
	Children      []string         `json:"children,omitempty"`
}

// BranchInfo summarizes one leaf (or labeled branch point) in a session tree.
type BranchInfo struct {
	LeafID  string    `json:"leaf_id"`
	Label   string    `json:"label,omitempty"`
	Depth   int       `json:"depth"`
	Preview string    `json:"preview,omitempty"`
	Time    time.Time `json:"time"`
	Active  bool      `json:"active"`
}

// Tree indexes all intra-session entries by EntryID/ParentEntryID and tracks
// the active leaf pointer. Legacy flat transcripts (without EntryID) are
// deterministically chained as synthetic nodes ("legacy-1", "legacy-2", ...).
type Tree struct {
	nodes    map[string]*TreeNode
	order    []string
	roots    []string
	leafID   string
	hasLeaf  bool
	labels   map[string]string
	allCount int
}

func hasTreeRecords(records []Record) bool {
	for _, r := range records {
		if r.EntryID != "" || r.ParentEntryID != "" || r.Kind == "leaf" || r.Kind == "branch_summary" {
			return true
		}
	}
	return false
}

// BuildTree reconstructs an intra-session branching tree from append-only records.
func BuildTree(records []Record) *Tree {
	t := &Tree{
		nodes:  map[string]*TreeNode{},
		labels: map[string]string{},
	}
	lastID := ""
	legacySeq := 0
	for _, r := range records {
		switch r.Kind {
		case "leaf":
			t.leafID = strings.TrimSpace(r.TargetEntryID)
			t.hasLeaf = true
			if lbl := strings.TrimSpace(r.BranchLabel); lbl != "" && t.leafID != "" {
				t.labels[t.leafID] = lbl
				if n := t.nodes[t.leafID]; n != nil {
					n.BranchLabel = lbl
				}
			}
			continue
		}
		if r.Message == nil && r.Kind != "branch_summary" {
			continue
		}
		id := strings.TrimSpace(r.EntryID)
		parent := strings.TrimSpace(r.ParentEntryID)
		if id == "" {
			legacySeq++
			id = fmt.Sprintf("legacy-%d", legacySeq)
			if parent == "" {
				parent = lastID
			}
		} else if parent == "" && !r.RootParent && r.Kind != "branch_summary" && lastID != "" && !t.hasLeaf {
			// A writer resumed via legacy ResumeCount without setting leafID
			// continues linearly from the previous node unless the record
			// explicitly declares RootParent, is a branch_summary, or a leaf
			// switch has already been recorded.
			parent = lastID
		}
		if _, exists := t.nodes[id]; exists {
			continue
		}
		var msgCopy *llm.ChatMessage
		role := ""
		preview := ""
		if r.Message != nil {
			cloned := llm.CloneMessages([]llm.ChatMessage{*r.Message})[0]
			msgCopy = &cloned
			role = string(cloned.Role)
			preview = treePreview(cloned.Content, 120)
			if preview == "" && len(cloned.ToolCalls) > 0 {
				preview = "tool_call: " + cloned.ToolCalls[0].Name
			}
		} else if r.Text != "" {
			m := llm.UserText("[branch summary]\n" + r.Text)
			msgCopy = &m
			role = string(llm.RoleUser)
			preview = treePreview(r.Text, 120)
		}
		kind := r.Kind
		if kind == "" {
			kind = "message"
		}
		depth := 1
		if parent != "" {
			if pn := t.nodes[parent]; pn != nil {
				depth = pn.Depth + 1
				pn.Children = append(pn.Children, id)
			} else {
				// Orphaned parent reference stays anchored at root rather than panicking.
				parent = ""
				t.roots = append(t.roots, id)
			}
		} else {
			t.roots = append(t.roots, id)
		}
		node := &TreeNode{
			EntryID:       id,
			ParentEntryID: parent,
			FromEntryID:   strings.TrimSpace(r.FromEntryID),
			Kind:          kind,
			BranchLabel:   strings.TrimSpace(r.BranchLabel),
			Role:          role,
			Preview:       preview,
			Text:          r.Text,
			Message:       msgCopy,
			Time:          r.Time,
			Depth:         depth,
		}
		if node.BranchLabel != "" {
			t.labels[id] = node.BranchLabel
		}
		t.nodes[id] = node
		t.order = append(t.order, id)
		t.allCount++
		lastID = id
		if !t.hasLeaf || parent == t.leafID || (t.leafID == "" && parent == "") {
			t.leafID = id
		}
	}
	if t.leafID != "" && t.nodes[t.leafID] == nil {
		t.leafID = lastID
	}
	return t
}

// LeafID returns the currently active leaf EntryID ("" when tree is empty or at root).
func (t *Tree) LeafID() string {
	if t == nil {
		return ""
	}
	return t.leafID
}

// Node looks up one entry by ID.
func (t *Tree) Node(entryID string) (*TreeNode, bool) {
	if t == nil {
		return nil, false
	}
	n, ok := t.nodes[strings.TrimSpace(entryID)]
	return n, ok
}

// Nodes returns all nodes in append order.
func (t *Tree) Nodes() []*TreeNode {
	if t == nil {
		return nil
	}
	out := make([]*TreeNode, 0, len(t.order))
	for _, id := range t.order {
		out = append(out, t.nodes[id])
	}
	return out
}

// Children returns the direct children of entryID (or roots when entryID == "").
func (t *Tree) Children(entryID string) []*TreeNode {
	if t == nil {
		return nil
	}
	entryID = strings.TrimSpace(entryID)
	var ids []string
	if entryID == "" {
		ids = t.roots
	} else if n := t.nodes[entryID]; n != nil {
		ids = n.Children
	}
	out := make([]*TreeNode, 0, len(ids))
	for _, id := range ids {
		if c := t.nodes[id]; c != nil {
			out = append(out, c)
		}
	}
	return out
}

// Path returns nodes from root to leafID (inclusive). Empty when leafID == "" or unknown.
func (t *Tree) Path(leafID string) []*TreeNode {
	if t == nil {
		return nil
	}
	cur := strings.TrimSpace(leafID)
	if cur == "" {
		return nil
	}
	var rev []*TreeNode
	seen := map[string]bool{}
	for cur != "" && !seen[cur] {
		seen[cur] = true
		n := t.nodes[cur]
		if n == nil {
			break
		}
		rev = append(rev, n)
		cur = n.ParentEntryID
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// ActiveMessages returns cloned ChatMessages along the root -> LeafID path.
func (t *Tree) ActiveMessages() []llm.ChatMessage {
	if t == nil || t.leafID == "" {
		return nil
	}
	return t.MessagesAt(t.leafID)
}

// MessagesAt returns cloned ChatMessages along the root -> leafID path.
func (t *Tree) MessagesAt(leafID string) []llm.ChatMessage {
	path := t.Path(leafID)
	out := make([]llm.ChatMessage, 0, len(path))
	for _, n := range path {
		if n.Message != nil {
			out = append(out, llm.CloneMessages([]llm.ChatMessage{*n.Message})[0])
		}
	}
	return out
}

// SafeBranchTarget reports whether entryID is a safe conversation turn boundary
// (root, or a path with no dangling unmatched tool_use blocks at its tail).
func (t *Tree) SafeBranchTarget(entryID string) bool {
	entryID = strings.TrimSpace(entryID)
	if entryID == "" {
		return true
	}
	if t == nil {
		return false
	}
	if _, ok := t.nodes[entryID]; !ok {
		return false
	}
	msgs := t.MessagesAt(entryID)
	return len(llm.RepairPendingToolTail(msgs)) == len(msgs)
}

// Leaves returns all nodes with no children, in append order.
func (t *Tree) Leaves() []*TreeNode {
	if t == nil {
		return nil
	}
	var out []*TreeNode
	for _, id := range t.order {
		n := t.nodes[id]
		if n != nil && len(n.Children) == 0 {
			out = append(out, n)
		}
	}
	return out
}

// Branches returns summaries for all leaves (and any active non-leaf pointer).
func (t *Tree) Branches() []BranchInfo {
	if t == nil {
		return nil
	}
	leaves := t.Leaves()
	out := make([]BranchInfo, 0, len(leaves)+1)
	seenActive := false
	for _, n := range leaves {
		active := n.EntryID == t.leafID
		if active {
			seenActive = true
		}
		label := n.BranchLabel
		if label == "" {
			label = t.labels[n.EntryID]
		}
		out = append(out, BranchInfo{
			LeafID:  n.EntryID,
			Label:   label,
			Depth:   n.Depth,
			Preview: n.Preview,
			Time:    n.Time,
			Active:  active,
		})
	}
	if !seenActive && t.leafID != "" {
		if n := t.nodes[t.leafID]; n != nil {
			out = append(out, BranchInfo{
				LeafID:  n.EntryID,
				Label:   t.labels[n.EntryID],
				Depth:   n.Depth,
				Preview: n.Preview,
				Time:    n.Time,
				Active:  true,
			})
		}
	}
	return out
}

// AbandonedPath returns the nodes on fromLeafID after the lowest common
// ancestor shared with toEntryID (in chronological root->leaf order). These are
// the turns that would leave the active context when switching branches.
func (t *Tree) AbandonedPath(fromLeafID, toEntryID string) []*TreeNode {
	if t == nil {
		return nil
	}
	fromPath := t.Path(fromLeafID)
	if len(fromPath) == 0 {
		return nil
	}
	toPath := t.Path(toEntryID)
	lca := 0
	for lca < len(fromPath) && lca < len(toPath) && fromPath[lca].EntryID == toPath[lca].EntryID {
		lca++
	}
	if lca >= len(fromPath) {
		return nil
	}
	return append([]*TreeNode(nil), fromPath[lca:]...)
}

// DefaultBranchSummary builds a deterministic bounded summary of abandoned
// branch nodes when switching branches without an external LLM summarizer.
func DefaultBranchSummary(abandoned []*TreeNode, maxChars int) string {
	if len(abandoned) == 0 {
		return ""
	}
	if maxChars <= 0 {
		maxChars = 1600
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Previous branch (%d entries):", len(abandoned))
	for _, n := range abandoned {
		if n == nil || n.Message == nil {
			continue
		}
		role := string(n.Message.Role)
		snippet := treePreview(n.Message.Content, 160)
		if snippet == "" && len(n.Message.ToolCalls) > 0 {
			names := make([]string, 0, len(n.Message.ToolCalls))
			for _, tc := range n.Message.ToolCalls {
				names = append(names, tc.Name)
			}
			snippet = "called tools: " + strings.Join(names, ", ")
		}
		if snippet == "" {
			continue
		}
		line := fmt.Sprintf("\n- [%s] %s", role, snippet)
		if b.Len()+len(line) > maxChars {
			b.WriteString("\n- ...(truncated)")
			break
		}
		b.WriteString(line)
	}
	return strings.TrimSpace(b.String())
}

func treePreview(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	return string([]rune(s)[:maxRunes]) + "…"
}
