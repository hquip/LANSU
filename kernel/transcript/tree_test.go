package transcript

import (
	"strings"
	"testing"

	"xbai/llm"
)

func TestTranscriptTreeBranchSwitchAndSummary(t *testing.T) {
	store := NewStore(t.TempDir())
	w := store.Writer("sess-tree", "", "")

	// Linear root: u1 -> a1 -> u2 -> a2
	base := []llm.ChatMessage{
		llm.UserText("u1"),
		{Role: llm.RoleAssistant, Content: "a1"},
		llm.UserText("u2-deadend"),
		{Role: llm.RoleAssistant, Content: "a2-deadend"},
	}
	if err := w.Checkpoint(base); err != nil {
		t.Fatalf("checkpoint base: %v", err)
	}

	records, err := store.Load("sess-tree", "")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	tree := BuildTree(records)
	if tree.LeafID() == "" {
		t.Fatalf("expected non-empty leaf id")
	}
	nodes := tree.Nodes()
	if len(nodes) != 4 {
		t.Fatalf("expected 4 tree nodes, got %d", len(nodes))
	}
	a1ID := nodes[1].EntryID
	oldLeaf := tree.LeafID()

	// Abandoned path from oldLeaf back to a1ID should be [u2-deadend, a2-deadend]
	abandoned := tree.AbandonedPath(oldLeaf, a1ID)
	if len(abandoned) != 2 || abandoned[0].Message.Content != "u2-deadend" || abandoned[1].Message.Content != "a2-deadend" {
		t.Fatalf("unexpected abandoned path: %+v", abandoned)
	}
	summary := DefaultBranchSummary(abandoned, 0)
	if !strings.Contains(summary, "u2-deadend") || !strings.Contains(summary, "a2-deadend") {
		t.Fatalf("unexpected default summary: %q", summary)
	}

	// Switch branch back to a1 with summary
	newLeaf, _, err := w.SwitchBranch(a1ID, summary, "retry-clean")
	if err != nil {
		t.Fatalf("SwitchBranch: %v", err)
	}
	if newLeaf == "" || newLeaf == oldLeaf {
		t.Fatalf("expected new branch summary leaf, got %q", newLeaf)
	}

	// Continue writing on the new branch: u3 -> a3
	activeAfterSwitch, err := store.Load("sess-tree", "")
	if err != nil {
		t.Fatalf("reload after switch: %v", err)
	}
	msgs := Messages(activeAfterSwitch)
	// Should contain u1, a1, branch_summary user message
	if len(msgs) != 3 || msgs[0].Content != "u1" || msgs[1].Content != "a1" || !strings.Contains(msgs[2].Content, "u2-deadend") {
		t.Fatalf("unexpected messages after branch switch: %+v", msgs)
	}
	msgs = append(msgs, llm.UserText("u3-new"), llm.ChatMessage{Role: llm.RoleAssistant, Content: "a3-new"})
	if err := w.Checkpoint(msgs); err != nil {
		t.Fatalf("checkpoint branch 2: %v", err)
	}

	finalRecords, err := store.Load("sess-tree", "")
	if err != nil {
		t.Fatalf("final load: %v", err)
	}
	finalTree := BuildTree(finalRecords)
	if leaves := finalTree.Leaves(); len(leaves) != 2 {
		t.Fatalf("expected 2 branch leaves, got %d", len(leaves))
	}
	finalMsgs := Messages(finalRecords)
	if len(finalMsgs) != 5 || finalMsgs[3].Content != "u3-new" || finalMsgs[4].Content != "a3-new" {
		t.Fatalf("unexpected final branch messages: %+v", finalMsgs)
	}
	// Switching back to oldLeaf still recovers the original deadend branch losslessly!
	oldMsgs := finalTree.MessagesAt(oldLeaf)
	if len(oldMsgs) != 4 || oldMsgs[2].Content != "u2-deadend" || oldMsgs[3].Content != "a2-deadend" {
		t.Fatalf("old branch was not preserved: %+v", oldMsgs)
	}
}

func TestTranscriptTreeLegacyFlatCompatibility(t *testing.T) {
	// Legacy records without EntryID / ParentEntryID
	legacy := []Record{
		{Kind: "message", SessionID: "s1", Message: &llm.ChatMessage{Role: llm.RoleUser, Content: "first"}},
		{Kind: "message", SessionID: "s1", Message: &llm.ChatMessage{Role: llm.RoleAssistant, Content: "second"}},
	}
	msgs := Messages(legacy)
	if len(msgs) != 2 || msgs[0].Content != "first" || msgs[1].Content != "second" {
		t.Fatalf("legacy flat transcript broke: %+v", msgs)
	}
	tree := BuildTree(legacy)
	if len(tree.Nodes()) != 2 || tree.LeafID() != "legacy-2" {
		t.Fatalf("unexpected legacy tree: nodes=%d leaf=%q", len(tree.Nodes()), tree.LeafID())
	}
}
