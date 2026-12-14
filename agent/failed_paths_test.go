package agent

import (
	"context"
	"strings"
	"testing"

	"lansu/db"
	"xbai/llm"
	session "xbai/session"
)

func TestExtractFailedPathsDistillsErrorToolResults(t *testing.T) {
	t.Parallel()
	msgs := []llm.ChatMessage{
		{
			Role: llm.RoleAssistant,
			ToolCalls: []llm.ToolCall{
				{ID: "c1", Name: "Bash", Arguments: `{"cmd":"curl /admin"}`},
				{ID: "c2", Name: "HTTPProbe", Arguments: `{"url":"/export"}`},
			},
		},
		llm.FromParts(llm.RoleUser, []llm.Part{
			llm.ToolResultText("c1", "error: connection refused on port 8443", true),
			llm.ToolResultText("c2", "ok: 200 fetched", false),
		}),
	}
	got := ExtractFailedPaths(msgs, 6)
	if len(got) != 1 {
		t.Fatalf("expected 1 dead end (only the error result), got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "Bash") || !strings.Contains(got[0], "connection refused") {
		t.Fatalf("dead end missing tool name/detail: %q", got[0])
	}
}

func TestExtractFailedPathsDedupsAndCaps(t *testing.T) {
	t.Parallel()
	var msgs []llm.ChatMessage
	for i := 0; i < 5; i++ {
		msgs = append(msgs,
			llm.ChatMessage{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "x", Name: "Bash"}}},
			llm.FromParts(llm.RoleUser, []llm.Part{llm.ToolResultText("x", "error: 403 forbidden", true)}),
		)
	}
	if got := ExtractFailedPaths(msgs, 6); len(got) != 1 {
		t.Fatalf("identical dead ends should dedup to 1, got %d: %v", len(got), got)
	}
	if got := ExtractFailedPaths(msgs, 0); got != nil {
		t.Fatalf("max=0 should yield nil, got %v", got)
	}
}

func TestRecordFailedPathsMergesDedupsAndBounds(t *testing.T) {
	t.Parallel()
	r := &investigationRun{failedPaths: []string{"a"}}
	r.recordFailedPaths([]string{"a", "b", " ", "b", "c"})
	if strings.Join(r.failedPaths, "|") != "a|b|c" {
		t.Fatalf("expected a|b|c, got %v", r.failedPaths)
	}
	many := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		many = append(many, string(rune('A'+i)))
	}
	r.recordFailedPaths(many)
	if len(r.failedPaths) > 8 {
		t.Fatalf("failed paths should be capped at 8, got %d", len(r.failedPaths))
	}
}

func TestClipFailedPathsTruncatesAndCaps(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 300)
	out := clipFailedPaths([]string{long, "  ", "short"}, 6)
	if len(out) != 2 {
		t.Fatalf("blank entries should be dropped, got %d: %v", len(out), out)
	}
	if r := []rune(out[0]); len(r) != 181 || !strings.HasSuffix(out[0], "…") {
		t.Fatalf("long entry should be clipped to 180 runes + ellipsis, got %d runes", len([]rune(out[0])))
	}
	if got := clipFailedPaths([]string{"a", "b", "c"}, 2); len(got) != 2 {
		t.Fatalf("cap not applied: %v", got)
	}
}

func TestRecordFailedPathsKeepsNewestFirst(t *testing.T) {
	t.Parallel()
	r := &investigationRun{failedPaths: []string{"A", "B", "C", "D", "E", "F"}}
	r.recordFailedPaths([]string{"G", "H", "A"})
	if got := strings.Join(r.failedPaths, "|"); got != "G|H|A|B|C|D|E|F" {
		t.Fatalf("newest failures must lead and stay bounded, got %s", got)
	}
	if first := clipFailedPaths(r.failedPaths, 6); first[0] != "G" || first[1] != "H" {
		t.Fatalf("prefix readers must see the continuation's failures: %v", first)
	}
}

func TestExtractFailedPathsKeepsDistinctRedactedTargets(t *testing.T) {
	t.Parallel()
	msgs := []llm.ChatMessage{
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{
			{ID: "a", Name: "WebFetch", Arguments: `{"url":"https://user:pw@docs.example.test/guide?token=abc123"}`},
			{ID: "b", Name: "WebFetch", Arguments: `{"url":"https://docs.example.test/reference"}`},
			{ID: "c", Name: "Bash", Arguments: `{"cmd":"curl -H 'Authorization: Bearer s3cr3t' https://x.test/api?key=k9 --data password=hunter2"}`},
		}},
		llm.FromParts(llm.RoleUser, []llm.Part{
			llm.ToolResultText("a", "HTTP 404", true),
			llm.ToolResultText("b", "HTTP 404", true),
			llm.ToolResultText("c", "HTTP 401", true),
		}),
	}
	got := ExtractFailedPaths(msgs, 6)
	joined := strings.Join(got, "\n")
	if len(got) != 3 || !strings.Contains(joined, "docs.example.test/guide") || !strings.Contains(joined, "docs.example.test/reference") {
		t.Fatalf("distinct targets with the same error must stay distinct: %v", got)
	}
	for _, leak := range []string{"pw@", "abc123", "s3cr3t", "k9", "hunter2"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("handoff leaked %q: %v", leak, got)
		}
	}
}

func TestToolCallTargetDropsCommandCredentialsAndKeepsEscapedPath(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		`{"cmd":"curl -u admin:hunter2 https://x.test/api?k=1"}`:          "curl x.test/api",
		`{"cmd":"curl --user admin:hunter2 -H 'X-Token: zz' -d pass=qq"}`: "curl",
		`{"cmd":"/usr/bin/nmap -p 80 10.0.0.5"}`:                          "nmap 10.0.0.5",
		`{"url":"https://u:p@docs.example.test/docs/a%2Fb?x=1#f"}`:        "docs.example.test/docs/a%2Fb",
		`{"url":"https://docs.example.test/docs/a/b"}`:                    "docs.example.test/docs/a/b",
	}
	for in, want := range cases {
		if got := toolCallTarget([]byte(in)); got != want {
			t.Errorf("toolCallTarget(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestFailedPathsSinceIgnoresEarlierBranch(t *testing.T) {
	t.Parallel()
	turn := func(id, url, errText string) []llm.ChatMessage {
		return []llm.ChatMessage{
			{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: id, Name: "WebFetch", Arguments: `{"url":"` + url + `"}`}}},
			llm.FromParts(llm.RoleUser, []llm.Part{llm.ToolResultText(id, errText, true)}),
		}
	}
	old := turn("o", "https://old.test/x", "HTTP 500")
	msgs := append(append([]llm.ChatMessage(nil), old...), turn("n", "https://new.test/y", "HTTP 403")...)
	got := failedPathsSince(msgs, len(old), 6)
	if len(got) != 1 || !strings.Contains(got[0], "new.test/y") {
		t.Fatalf("only this run's failures should be distilled: %v", got)
	}
	if got := failedPathsSince(msgs[:1], len(old), 6); len(got) != 0 {
		t.Fatalf("shrunken transcript must not panic or invent failures: %v", got)
	}
}

func TestFinishPersistsFailedPathsWhenCancelled(t *testing.T) {
	t.Parallel()
	prior := &db.InvestigationProgress{RunID: "prior", Status: "continue", Summary: "已核对入口", NextAction: "核对异步结果", FailedPaths: []string{"[WebFetch old.test/x] HTTP 500"}}
	var saved []db.InvestigationProgress
	r := newInvestigationRun(db.IntentInvestigation{RunID: "current", Progress: prior}, func(saveCtx context.Context, value db.InvestigationProgress) error {
		if saveCtx.Err() != nil {
			t.Error("detached save must not inherit the pause cancellation")
		}
		saved = append(saved, value)
		return nil
	})
	r.recordFailedPaths([]string{"[WebFetch new.test/y] HTTP 403"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.finish(ctx, session.ReasonCompleted); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 1 {
		t.Fatalf("paused run must persist its failed paths exactly once, got %d saves", len(saved))
	}
	got := saved[0]
	if got.RunID != "current" || got.Summary != prior.Summary || got.NextAction != prior.NextAction {
		t.Fatalf("pause save must keep the last checkpoint and only patch failed_paths: %+v", got)
	}
	if strings.Join(got.FailedPaths, "|") != "[WebFetch new.test/y] HTTP 403|[WebFetch old.test/x] HTTP 500" {
		t.Fatalf("unexpected failed_paths: %v", got.FailedPaths)
	}
}
