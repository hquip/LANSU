package harness

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestInjectStateReminderReplacesPrevious(t *testing.T) {
	messages := []llm.ChatMessage{
		{Role: "system", Content: "s"},
		{Role: "user", Content: "goal"},
		{Role: "user", Content: stateReminderMarker + "\nold reminder"},
		{Role: "assistant", Content: "a"},
	}
	reminder := buildStateReminder("goal text", 10, 30, "todo (1): pending=1\n1. [ ] x", true)
	out := injectStateReminder(messages, reminder)
	if len(out) != 4 {
		t.Fatalf("old reminder must be removed and the new one appended: %#v", out)
	}
	count := 0
	for _, message := range out {
		if isStateReminder(message) {
			count++
		}
	}
	last := out[len(out)-1]
	if count != 1 || !isStateReminder(last) {
		t.Fatalf("exactly one reminder must exist and be last: %#v", out)
	}
	for _, want := range []string{"goal text", "1. [ ] x", "working memory", "step 10 of 30", "do not restart completed work"} {
		if !strings.Contains(last.Content, want) {
			t.Errorf("reminder lacks %q: %q", want, last.Content)
		}
	}
	if got := injectStateReminder(messages, ""); len(got) != 3 {
		t.Fatalf("empty reminder must only strip the old one: %#v", got)
	}
}

func TestRunnerStateReminderCadence(t *testing.T) {
	r := &Runner{}
	if r.stateReminder("g", 1, 30, false) != "" {
		t.Fatal("step 1 must not remind")
	}
	if r.stateReminder("g", 10, 30, false) == "" {
		t.Fatal("default cadence is every 10 steps")
	}
	if r.stateReminder("g", 7, 30, true) == "" {
		t.Fatal("compaction must trigger a reminder")
	}
	r.StateReminderEvery = -1
	if r.stateReminder("g", 10, 30, true) != "" {
		t.Fatal("negative cadence disables reminders")
	}
	r.StateReminderEvery = 3
	r.StateProvider = func() string { return "todo (1): pending=1" }
	if got := r.stateReminder("g", 6, 30, false); !strings.Contains(got, "todo (1)") {
		t.Fatalf("reminder lacks provider state: %q", got)
	}
}

// reminderProbeProvider records the transcript of every call and asks for a
// distinct tool call until `toolRounds` rounds have run.
type reminderProbeProvider struct {
	toolRounds int
	calls      [][]llm.ChatMessage
}

func (p *reminderProbeProvider) Complete(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
	p.calls = append(p.calls, cloneChatMessages(messages))
	n := len(p.calls)
	if n <= p.toolRounds {
		return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: fmt.Sprintf("c%d", n), Name: "probe", Arguments: fmt.Sprintf(`{"n":%d}`, n)}}}, nil
	}
	return &llm.Turn{Content: "DONE"}, nil
}

func TestRunnerInjectsTaskStateReminderOnCadence(t *testing.T) {
	provider := &reminderProbeProvider{toolRounds: 5}
	reg := NewRegistry()
	reg.Register(&testTool{name: "probe", effects: policy.Effects{policy.EffectRead}})
	runner := &Runner{
		Provider:           provider,
		Tools:              reg,
		MaxSteps:           10,
		StateReminderEvery: 2,
		StateProvider:      func() string { return "todo (2): pending=1 in_progress=1 completed=0" },
		Emit:               func(Step) {},
	}
	final, err := runner.Run(context.Background(), "system", "finish the migration", models.Scope{})
	if err != nil || final != "DONE" {
		t.Fatalf("run failed: final=%q err=%v", final, err)
	}
	if len(provider.calls) != 6 {
		t.Fatalf("expected 6 model calls, got %d", len(provider.calls))
	}
	for i, call := range provider.calls {
		step := i + 1
		count := 0
		for _, message := range call {
			if isStateReminder(message) {
				count++
			}
		}
		if count > 1 {
			t.Fatalf("step %d carries %d reminders, want at most one", step, count)
		}
		last := call[len(call)-1]
		if step%2 == 0 {
			if !isStateReminder(last) || !strings.Contains(last.Content, "finish the migration") || !strings.Contains(last.Content, "todo (2)") {
				t.Fatalf("step %d must end with a task-state reminder: %#v", step, last)
			}
		} else if step == 1 && count != 0 {
			t.Fatalf("step 1 must not carry a reminder: %#v", call)
		}
	}
	if call := provider.calls[1]; call[1].Role != "user" || call[1].Content != "finish the migration" {
		t.Fatalf("the goal must stay the first user message: %#v", call[1])
	}
}
