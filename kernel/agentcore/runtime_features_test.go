package agentcore

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"xbai/config"
	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/transcript"
)

type largeOutputFixture struct{ body string }

func (*largeOutputFixture) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "large_result", Parameters: map[string]any{"type": "object"}}
}
func (*largeOutputFixture) Active() bool { return false }
func (*largeOutputFixture) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead}
}
func (t *largeOutputFixture) Call(context.Context, string, scope.Scope) (string, error) {
	return t.body, nil
}

func TestRuntimeOutputReferencesSurviveSessionForkResume(t *testing.T) {
	root := t.TempDir()
	sessions := filepath.Join(root, "sessions")
	body := strings.Repeat("data line\n", 1200) + "OUTPUT_END"
	reg := harness.NewRegistry()
	reg.Register(&largeOutputFixture{body: body})
	turn := 0
	provider := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "large", Name: "large_result", Arguments: `{}`}}}, nil
		}
		return &llm.Turn{Content: "saved"}, nil
	})
	result := Engine{}.Run(context.Background(), Request{LLM: config.LLMConfig{Enabled: true, Model: "fixture"}, Provider: provider, Tools: reg, SystemPrompt: "system", Goal: "capture", DataDir: root, SessionDir: sessions, SessionID: "output.one"})
	if result.Err != nil {
		t.Fatal(result.Err)
	}
	id := ""
	for _, m := range result.Transcript {
		if match := regexp.MustCompile(`id=([a-f0-9]{32})`).FindStringSubmatch(m.Content); len(match) == 2 {
			id = match[1]
		}
	}
	if id == "" {
		t.Fatal("large output reference missing")
	}
	records, err := transcript.NewStore(filepath.Join(root, "transcripts")).Load("output.one", "")
	if err != nil {
		t.Fatal(err)
	}
	models := 0
	for _, record := range records {
		if record.Trace != nil && len(record.Trace.Messages) > 0 {
			models++
		}
	}
	if models < 2 {
		t.Fatal("model request trace missing")
	}
	turn = 0
	resumedProvider := llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "read", Name: "read_tool_output", Arguments: fmt.Sprintf(`{"id":%q,"offset":%d,"limit":100}`, id, len(body)-20)}}}, nil
		}
		if !strings.Contains(m[len(m)-1].Content, "OUTPUT_END") {
			t.Error("resume could not read inherited private output")
		}
		return &llm.Turn{Content: "restored"}, nil
	})
	resumed := Engine{}.Run(context.Background(), Request{LLM: config.LLMConfig{Enabled: true, Model: "fixture"}, Provider: resumedProvider, Tools: harness.NewRegistry(), SystemPrompt: "system", Goal: "read", DataDir: root, SessionDir: sessions, SessionID: "output.two", ResumeSessionID: "output.one"})
	if resumed.Err != nil {
		t.Fatal(resumed.Err)
	}
	saved, err := LoadSession(sessions, "output.two")
	if err != nil || len(saved.OutputSessions) != 1 || saved.OutputSessions[0] != "output.one" {
		t.Fatalf("output ancestry not saved: %+v %v", saved, err)
	}
}

func TestEngineMetricsIncludeChildrenAndSequentialBudgetReuse(t *testing.T) {
	var parents atomic.Int32
	provider := llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn := &llm.Turn{Content: "done", Usage: map[string]any{"prompt_tokens": 2, "completion_tokens": 1}}
		last := m[len(m)-1]
		if last.Role == "user" && last.Content == "leaf" {
			return turn, nil
		}
		if parents.Add(1) == 1 {
			turn.ToolCalls = []llm.ToolCall{{ID: "parallel", Name: "subagent_parallel", Arguments: `{"tasks":[{"name":"a","goal":"leaf"},{"name":"b","goal":"leaf"}]}`}}
			turn.Content = ""
		}
		return turn, nil
	})
	budget := &harness.Budget{MaxCalls: 10}
	root := t.TempDir()
	request := Request{LLM: config.LLMConfig{Enabled: true, Model: "fixture"}, Provider: provider, Tools: harness.NewRegistry(), SystemPrompt: "system", Goal: "root", Budget: budget, Subagents: true, MaxParallelSubagents: 2, DataDir: root, SessionID: "aggregate"}
	result := Engine{}.Run(context.Background(), request)
	if result.Err != nil {
		t.Fatal(result.Err)
	}
	if result.Metrics.ModelCalls != 4 || result.Metrics.Usage.Total != 12 || result.Metrics.Tools["subagent_parallel"].Calls != 1 {
		t.Fatalf("aggregate metrics %+v", result.Metrics)
	}
	request.SessionID = "aggregate-next"
	request.Subagents = false
	next := Engine{}.Run(context.Background(), request)
	if next.Err != nil || next.Metrics.ModelCalls != 1 || next.Metrics.Usage.Total != 3 || budget.Snapshot().Calls != 5 {
		t.Fatalf("reused budget double counted: %+v %v", next.Metrics, next.Err)
	}
}
