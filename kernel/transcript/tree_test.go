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

func TestSwitchBranchRootWithSummaryReloadDoesNotCarryOldBranch(t *testing.T) {
	store := NewConversationStore(t.TempDir())
	w := store.Writer("root-sum", "", "")
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("old prompt"),
		{Role: llm.RoleAssistant, Content: "old reply"},
	}); err != nil {
		t.Fatal(err)
	}

	// First-ever branch switch back to root ("") WITH summary.
	newLeaf, active, err := w.SwitchBranch("", "abandoned old direction", "fresh-root")
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || !strings.Contains(active[0].Content, "abandoned old direction") {
		t.Fatalf("returned active messages should contain only summary, got %+v", active)
	}

	reloaded, err := store.Load("root-sum", "")
	if err != nil {
		t.Fatal(err)
	}
	reloadedMsgs := Messages(reloaded)
	if len(reloadedMsgs) != 1 || strings.Contains(reloadedMsgs[0].Content, "old prompt") || !strings.Contains(reloadedMsgs[0].Content, "abandoned old direction") {
		t.Fatalf("reloaded root-with-summary leaked old branch: %+v", reloadedMsgs)
	}

	// Resume on a fresh writer and append a follow-up prompt.
	w2 := store.Writer("root-sum", "", "")
	w2.SetLeaf(newLeaf, len(reloadedMsgs))
	next := append(reloadedMsgs, llm.UserText("new prompt"), llm.ChatMessage{Role: llm.RoleAssistant, Content: "new reply"})
	if err := w2.Checkpoint(next); err != nil {
		t.Fatal(err)
	}
	finalRecords, err := store.Load("root-sum", "")
	if err != nil {
		t.Fatal(err)
	}
	finalMsgs := Messages(finalRecords)
	if len(finalMsgs) != 3 || finalMsgs[1].Content != "new prompt" || finalMsgs[2].Content != "new reply" {
		t.Fatalf("unexpected messages after root-with-summary resume: %+v", finalMsgs)
	}
}

func TestSwitchBranchRootWithoutSummaryAndLegacyResumeCount(t *testing.T) {
	store := NewConversationStore(t.TempDir())
	// Seed legacy flat records without EntryID.
	if err := store.Append("legacy-mix", Record{Kind: "message", Message: &llm.ChatMessage{Role: llm.RoleUser, Content: "legacy-u1"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append("legacy-mix", Record{Kind: "message", Message: &llm.ChatMessage{Role: llm.RoleAssistant, Content: "legacy-a1"}}); err != nil {
		t.Fatal(err)
	}
	// Legacy ResumeCount chaining continues linearly.
	w := store.Writer("legacy-mix", "", "")
	w.ResumeCount(2)
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("legacy-u1"),
		{Role: llm.RoleAssistant, Content: "legacy-a1"},
		llm.UserText("u2"),
	}); err != nil {
		t.Fatal(err)
	}
	recs, _ := store.Load("legacy-mix", "")
	if got := Messages(recs); len(got) != 3 || got[0].Content != "legacy-u1" || got[2].Content != "u2" {
		t.Fatalf("legacy ResumeCount chaining broke: %+v", got)
	}

	// Now switch back to empty root without summary.
	if _, active, err := w.SwitchBranch("", "", "clean-root"); err != nil {
		t.Fatal(err)
	} else if len(active) != 0 {
		t.Fatalf("expected 0 active messages on root without summary, got %+v", active)
	}
	recs, _ = store.Load("legacy-mix", "")
	if got := Messages(recs); len(got) != 0 {
		t.Fatalf("expected 0 reloaded messages on root without summary, got %+v", got)
	}
}

func TestSwitchBranchDetectsUnsafeMidToolAndRepairsBeforeSummary(t *testing.T) {
	store := NewConversationStore(t.TempDir())
	w := store.Writer("mid-tool", "", "")
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("run check"),
		{
			Role: llm.RoleAssistant,
			ToolCalls: []llm.ToolCall{
				{ID: "call_1", Name: "Read", Arguments: `{"path":"a.txt"}`},
			},
		},
		{Role: llm.RoleTool, ToolCallID: "call_1", Content: "file body"},
		{Role: llm.RoleAssistant, Content: "done"},
	}); err != nil {
		t.Fatal(err)
	}
	recs, _ := store.Load("mid-tool", "")
	tree := BuildTree(recs)
	nodes := tree.Nodes()
	if len(nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(nodes))
	}
	// Node 1 is the assistant tool_use without its tool_result yet -> unsafe boundary.
	if tree.SafeBranchTarget(nodes[1].EntryID) {
		t.Fatalf("expected mid-tool assistant node to be marked unsafe")
	}
	// Node 0 (user), Node 2 (tool_result), Node 3 (assistant text) are safe.
	if !tree.SafeBranchTarget(nodes[0].EntryID) || !tree.SafeBranchTarget(nodes[2].EntryID) || !tree.SafeBranchTarget(nodes[3].EntryID) {
		t.Fatalf("expected non-mid-tool nodes to be marked safe")
	}
	// Even if a caller switches to the mid-tool node with a summary, SwitchBranch
	// inserts a synthetic interrupted tool_result BEFORE the summary so no orphan tool_use exists.
	_, active, err := w.SwitchBranch(nodes[1].EntryID, "retry cleanly", "repair-mid-tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 4 || active[2].Role != llm.RoleTool || active[2].ToolCallID != "call_1" || active[3].Role != llm.RoleUser {
		t.Fatalf("expected synthetic tool_result before branch summary, got %+v", active)
	}
	reloaded, _ := store.Load("mid-tool", "")
	reloadedMsgs := Messages(reloaded)
	if len(reloadedMsgs) != 4 || reloadedMsgs[2].Role != llm.RoleTool || reloadedMsgs[2].ToolCallID != "call_1" {
		t.Fatalf("reloaded messages missing repaired tool result: %+v", reloadedMsgs)
	}
}
