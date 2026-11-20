package cliapp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
	"xbai/llm"
)

func writeFoldableSession(t *testing.T, st *state, id string, rounds int) []llm.ChatMessage {
	t.Helper()
	messages := []llm.ChatMessage{
		{Role: "system", Content: "frame"},
		{Role: "user", Content: "the original goal"},
	}
	for i := 0; i < rounds; i++ {
		messages = append(messages, llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("round-%02d ", i) + strings.Repeat("z", 400)})
	}
	record := xbai.SessionRecord{ID: id, Purpose: "xbai", Goal: "the original goal", Messages: messages, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	body, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.sessionDir, id+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return messages
}

func hasWorkingMemory(messages []llm.ChatMessage) int {
	count := 0
	for _, message := range messages {
		if message.Role == "system" && strings.Contains(message.Content, "[x-bai working memory]") {
			count++
		}
	}
	return count
}

// /compact used to only refresh the parallel runtime summary while the next
// turn kept seeding the model with the full saved transcript. It now folds the
// saved transcript itself, so the next turn really starts with headroom.
func TestExecuteChatCommandCompactFoldsSavedTranscript(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	st.cfg.LLM.MaxContextChars = 4000
	st.cfg.LLM.CompactionLLMSummary = false
	messages := writeFoldableSession(t, st, "fold-me", 40)
	before := agentloop.MessageChars(messages)

	var out bytes.Buffer
	app := &App{Out: &out}
	result, err := app.executeChatCommand(context.Background(), st, flags, "fold-me", "/compact")
	if err != nil || !result.Handled || result.SessionID != "fold-me" {
		t.Fatalf("compact result=%#v err=%v output=%q", result, err, out.String())
	}
	text := out.String()
	if !strings.Contains(text, "已压缩会话上下文") || !strings.Contains(text, "events=") || !strings.Contains(text, fmt.Sprintf("%d →", before)) {
		t.Fatalf("unexpected compact output: %q", text)
	}

	rec, err := xbai.LoadSession(st.sessionDir, "fold-me")
	if err != nil {
		t.Fatal(err)
	}
	after := agentloop.MessageChars(rec.Messages)
	if after >= before || after > 2000 {
		t.Fatalf("saved transcript not folded to target: before=%d after=%d", before, after)
	}
	if len(rec.Messages) < 3 || rec.Messages[0].Content != "frame" || rec.Messages[1].Content != "the original goal" {
		t.Fatalf("system frame or original goal lost: %+v", rec.Messages[:2])
	}
	if hasWorkingMemory(rec.Messages) != 1 {
		t.Fatalf("expected exactly one working memory message, got %d", hasWorkingMemory(rec.Messages))
	}
	if last := rec.Messages[len(rec.Messages)-1]; !strings.HasPrefix(last.Content, "round-39") {
		t.Fatalf("newest round was not kept verbatim: %q", last.Content[:min(len(last.Content), 40)])
	}
	if app.lastContextChars != after || app.contextLimitChars != 4000 {
		t.Fatalf("gauge not refreshed: used=%d limit=%d want used=%d limit=4000", app.lastContextChars, app.contextLimitChars, after)
	}

	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "fold-me", "/compact"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "会话上下文无需压缩") {
		t.Fatalf("second compaction should report nothing to fold: %q", out.String())
	}

	flags.json = true
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "fold-me", "/compact"); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Type         string `json:"type"`
		Changed      bool   `json:"changed"`
		BeforeChars  int    `json:"before_chars"`
		AfterChars   int    `json:"after_chars"`
		TargetChars  int    `json:"target_chars"`
		LimitChars   int    `json:"limit_chars"`
		SessionID    string `json:"session_id"`
		EventsFolded *int   `json:"compacted_events"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatalf("json output %q: %v", out.String(), err)
	}
	if event.Type != "chat_compacted" || event.Changed || event.BeforeChars != after || event.AfterChars != after || event.TargetChars != 2000 || event.LimitChars != 4000 || event.SessionID != "fold-me" || event.EventsFolded == nil {
		t.Fatalf("unexpected json event: %+v", event)
	}
}

// The runner reports mid-run compaction as an English metrics line. The
// interactive stream turns it into a Chinese notice with the fill level before
// and after, and refreshes the gauge without waiting for the run to finish.
func TestStepEmitterRendersCompactionNoticeAndRefreshesGauge(t *testing.T) {
	var out, errBuf bytes.Buffer
	app := &App{Out: &out, Err: &errBuf, contextLimitChars: 120000, lastContextChars: 118000}
	emit := app.stepEmitter(&flags{})

	emit(agentloop.Step{Kind: agentloop.StepUsage, Text: fmt.Sprintf(agentloop.CompactionNoticeFormat, 118000, 52000, 90, 31, 3200)})
	text := errBuf.String()
	if !strings.Contains(text, "上下文已自动压缩 98% → 43%") || !strings.Contains(text, "消息 90 → 31") || !strings.Contains(text, "工作记忆 3200 字符") {
		t.Fatalf("compaction notice not rendered: %q", text)
	}
	if strings.Contains(text, "compacted context:") {
		t.Fatalf("raw English notice leaked into the stream: %q", text)
	}
	if app.lastContextChars != 52000 {
		t.Fatalf("gauge not refreshed from the notice: %d", app.lastContextChars)
	}

	app.contextLimitChars = 0
	errBuf.Reset()
	emit(agentloop.Step{Kind: agentloop.StepUsage, Text: fmt.Sprintf(agentloop.CompactionNoticeFormat, 118000, 52000, 90, 31, 3200)})
	if !strings.Contains(errBuf.String(), "上下文已自动压缩 118000 → 52000 字符") {
		t.Fatalf("chars-only fallback missing when the budget is unknown: %q", errBuf.String())
	}

	// Token/cost telemetry is suppressed on the default stream and never
	// touches the gauge; /cost and --verbose remain the way to see it.
	errBuf.Reset()
	app.contextLimitChars = 120000
	app.lastContextChars = 777
	emit(agentloop.Step{Kind: agentloop.StepUsage, Text: "tokens input=10 output=5 total=15\n  workspace_read_file: calls=3"})
	if got := errBuf.String(); got != "" {
		t.Fatalf("telemetry should be hidden on the default stream, got %q", got)
	}
	if app.lastContextChars != 777 {
		t.Fatalf("ordinary usage line must not touch the gauge: %d", app.lastContextChars)
	}

	// Verbose exposes the full telemetry, per-tool breakdown included.
	verbose := &App{Out: &out, Err: &errBuf, verboseSteps: true, contextLimitChars: 120000}
	emitVerbose := verbose.stepEmitter(&flags{})
	errBuf.Reset()
	emitVerbose(agentloop.Step{Kind: agentloop.StepUsage, Text: "tokens input=10 output=5 total=15\n  workspace_read_file: calls=3"})
	if got := errBuf.String(); !strings.Contains(got, "· tokens input=10 output=5 total=15") || !strings.Contains(got, "workspace_read_file: calls=3") {
		t.Fatalf("verbose telemetry not shown in full: %q", got)
	}

	// The compaction notice survives even in verbose mode and still moves the
	// gauge, since it is the anti-amnesia signal rather than cost telemetry.
	errBuf.Reset()
	emitVerbose(agentloop.Step{Kind: agentloop.StepUsage, Text: fmt.Sprintf(agentloop.CompactionNoticeFormat, 118000, 52000, 90, 31, 3200)})
	if got := errBuf.String(); !strings.Contains(got, "上下文已自动压缩 98% → 43%") {
		t.Fatalf("verbose mode dropped the compaction notice: %q", got)
	}
	if verbose.lastContextChars != 52000 {
		t.Fatalf("verbose compaction notice must refresh the gauge: %d", verbose.lastContextChars)
	}
}

func TestParseCompactionNoticeRejectsOtherUsageLines(t *testing.T) {
	for _, text := range []string{"", "tokens: 10 in / 5 out", "compacted context: many chars", "compacted context: 1 -> 2 chars"} {
		if _, ok := parseCompactionNotice(text); ok {
			t.Fatalf("%q must not parse as a compaction notice", text)
		}
	}
	notice, ok := parseCompactionNotice("  " + fmt.Sprintf(agentloop.CompactionNoticeFormat, 5, 4, 3, 2, 1) + "\n")
	if !ok || notice != (compactionNotice{beforeChars: 5, afterChars: 4, beforeMessages: 3, afterMessages: 2, memoryChars: 1}) {
		t.Fatalf("round trip failed: ok=%v notice=%+v", ok, notice)
	}
}

func TestContextPercentClampsAndReportsUnknown(t *testing.T) {
	cases := []struct {
		used, limit int
		want        int
		ok          bool
	}{
		{0, 100000, 0, false},
		{100, 0, 0, false},
		{1, 100000, 1, true},
		{50, 100, 50, true},
		{100000, 100000, 100, true},
		{250000, 100000, 100, true},
	}
	for _, tc := range cases {
		got, ok := contextPercent(tc.used, tc.limit)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("contextPercent(%d, %d) = %d,%v want %d,%v", tc.used, tc.limit, got, ok, tc.want, tc.ok)
		}
	}
}
