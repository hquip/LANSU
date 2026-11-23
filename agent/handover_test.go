package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/transcript"
)

func TestShouldHandoverSessionTriggersOnBloatOrFailureSpiral(t *testing.T) {
	t.Parallel()
	policy := DefaultHandoverPolicy()

	// Short history never triggers handover.
	short := make([]llm.ChatMessage, 10)
	if ok, _ := ShouldHandoverSession(short, policy); ok {
		t.Fatal("short session should not trigger handover")
	}

	// Bloated history (>=80 messages) triggers handover.
	bloated := make([]llm.ChatMessage, 82)
	if ok, reason := ShouldHandoverSession(bloated, policy); !ok || !strings.Contains(reason, "history_messages") {
		t.Fatalf("expected message-count handover, got ok=%v reason=%q", ok, reason)
	}

	// Failure spiral (>=40 messages with >=60% recent tool failures) triggers handover.
	spiral := make([]llm.ChatMessage, 44)
	for i := 36; i < 44; i++ {
		spiral[i] = llm.FromParts(llm.RoleUser, []llm.Part{
			llm.ToolResultText("t1", "error: 403 forbidden", true),
		})
	}
	if ok, reason := ShouldHandoverSession(spiral, policy); !ok || !strings.Contains(reason, "recent_tool_error_ratio") {
		t.Fatalf("expected failure-spiral handover, got ok=%v reason=%q", ok, reason)
	}
}

func TestBuildHandoverBriefAndTranscriptArchive(t *testing.T) {
	t.Parallel()
	msgs := []llm.ChatMessage{
		{
			Role: llm.RoleAssistant,
			ToolCalls: []llm.ToolCall{
				{ID: "call-1", Name: "Skill", Arguments: `{"name":"api-recon"}`},
				{ID: "call-2", Name: "Bash", Arguments: `{"cmd":"curl /admin"}`},
			},
		},
		llm.FromParts(llm.RoleUser, []llm.Part{
			llm.ToolResultText("call-2", "error: connection refused on port 8443", true),
		}),
		{
			Role:    llm.RoleAssistant,
			Content: "已提取 12 条前端路由，/admin/export 存在权限边界待跨账号对照验证。",
		},
	}

	brief := BuildHandoverBrief(msgs, "recent_tool_error_ratio=0.75(6/8)")
	for _, want := range []string{"长会话自动换血交接快照", "api-recon", "connection refused", "/admin/export"} {
		if !strings.Contains(brief, want) {
			t.Fatalf("handover brief missing %q: %s", want, brief)
		}
	}

	// Verify transcript rotation archives old file and clears canonical MainPath.
	dir := t.TempDir()
	tx := &transcript.Store{Root: dir}
	mainPath := tx.MainPath("exp1-w9")
	if err := os.WriteFile(mainPath, []byte("{\"type\":\"meta\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := archiveTranscriptForHandover(tx, "exp1-w9"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mainPath); !os.IsNotExist(err) {
		t.Fatalf("expected old main transcript moved aside, stat err=%v", err)
	}
	archived, _ := filepath.Glob(filepath.Join(dir, "handover-exp1-w9-*.jsonl"))
	if len(archived) != 1 {
		t.Fatalf("expected 1 archived handover transcript, got %v", archived)
	}
}
