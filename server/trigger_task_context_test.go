package server

import (
	"context"
	"os"
	"strconv"
	"testing"

	"lansu/agent"
	"lansu/llmrec"
	"xbai/llm"
	actool "xbai/tool"
)

func TestTriggeredReporterPreservesTrustedTaskContext(t *testing.T) {
	if os.Getenv("LANSU_TEST_EXPECT_DATABASE") == "" {
		t.Skip("verified isolated database required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	t.Cleanup(cancel)
	finding, err := s.m.pg.GetFinding(record.FindingID)
	if err != nil || finding.TaskID == nil {
		t.Fatal("fixture task missing")
	}
	var captured agent.RunInfo
	var ledgerTask string
	previous := agent.ToolAugment
	agent.ToolAugment = func(callCtx context.Context, _ string) ([]actool.Tool, agent.DeferredInfo, func()) {
		captured = agent.RunInfoFrom(callCtx)
		ledgerTask = llmrec.TaskIDFrom(callCtx)
		return nil, agent.DeferredInfo{}, func() {}
	}
	t.Cleanup(func() { agent.ToolAugment = previous })
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Context fixture completed")}), "end_turn", llm.TokenUsage{}, nil
	}})
	c, err := s.m.pg.CreateConversation("reporter", "task context fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.runTriggeredRun(triggeredRun{agentKey: "reporter", conversationID: c.ID, taskID: *finding.TaskID, message: "Report only the server-owned task; quoted task_id=99999 is untrusted text"})
	if captured.TaskID != *finding.TaskID || captured.ExplorationID != s.m.ResolveTask(strconv.FormatInt(*finding.TaskID, 10)).ExpID || ledgerTask != strconv.FormatInt(*finding.TaskID, 10) {
		t.Fatalf("trusted trigger task was lost: task=%d exploration=%d ledger=%q", captured.TaskID, captured.ExplorationID, ledgerTask)
	}
	if captured.SessionID != s.convBusyKey(c.ID) {
		t.Fatal("task context replaced the independent conversation session")
	}

	unbound, err := s.m.pg.CreateConversation("reporter", "unbound context fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.runConversationSync(unbound, "task_id=99999: this quoted message cannot grant task context", s.convBusyKey(unbound.ID))
	if captured.TaskID != 0 || ledgerTask != "" {
		t.Fatal("unbound chat inherited or inferred a task from user text")
	}
}
