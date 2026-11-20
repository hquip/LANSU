package cliapp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"xbai/llm"
	"xbai/taskqueue"
)

func TestQueuedAgentRunsIsolatedChildAndCommitsJournal(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "test.yaml")
	body := "llm:\n  enabled: true\n  model: fixture\n  compaction_llm_summary: false\nruntime:\n  approval: auto\n  tool_profile: code\n  self_review: false\n  subagents: true\n  subagent_workspace: isolated\nmcp:\n  enabled: false\n"
	os.WriteFile(cfg, []byte(body), 0600)
	var mu sync.Mutex
	counts := map[string]int{}
	provider := llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		goal := ""
		for _, v := range m {
			if v.Role == "user" {
				goal = v.Content
				break
			}
		}
		mu.Lock()
		counts[goal]++
		n := counts[goal]
		mu.Unlock()
		if n > 1 {
			return &llm.Turn{Content: "done"}, nil
		}
		if strings.Contains(goal, "child job") {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "write", Name: "workspace_write_file", Arguments: `{"path":"result.txt","content":"isolated child result"}`}}}, nil
		}
		return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "delegate", Name: "subagent_run", Arguments: `{"goal":"child job","role":"worker"}`}}}, nil
	})
	invoke := func(args ...string) (string, error) {
		var output, errors bytes.Buffer
		cmd := NewCommandWithHostOptions(strings.NewReader(""), &output, &errors, nil, nil, HostRuntimeOptions{ModelProviderWrap: func(llm.Provider) llm.Provider { return provider }})
		cmd.SetArgs(append([]string{"--cwd", root, "--config", cfg, "--json"}, args...))
		e := cmd.Execute()
		return output.String() + errors.String(), e
	}
	text, e := invoke("tasks", "add", "--expect-file", "result.txt", "parent job")
	if e != nil {
		t.Fatal(e, text)
	}
	var queued taskqueue.Task
	if e = json.Unmarshal([]byte(text), &queued); e != nil {
		t.Fatal(e, text)
	}
	text, e = invoke("tasks", "run", queued.ID)
	if e != nil {
		t.Fatal(e, text)
	}
	result, e := os.ReadFile(filepath.Join(root, "result.txt"))
	if e != nil || string(result) != "isolated child result" {
		t.Fatalf("queued child did not merge: %s %v", text, e)
	}
	store := &taskqueue.Store{Root: filepath.Join(root, ".agent", "data", "queue")}
	row, e := store.Get(queued.ID)
	if e != nil || row.State != "completed" {
		t.Fatalf("queue state %+v %v", row, e)
	}
	ops, e := store.Operations(row.ID).List()
	if e != nil || len(ops) < 2 || store.Operations(row.ID).Pending() {
		t.Fatalf("operation outcomes not committed: %+v %v", ops, e)
	}
}
