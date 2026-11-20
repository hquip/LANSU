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

func TestWorkerContinuesIndependentTasksAndBlocksFailedDependencies(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "test.yaml")
	os.WriteFile(cfg, []byte("llm:\n  enabled: true\n  model: fixture\n  compaction_llm_summary: false\nruntime:\n  approval: auto\n  tool_profile: code\n  self_review: false\n  subagents: false\nmcp:\n  enabled: false\n"), 0600)
	workflow := filepath.Join(root, "workflow.json")
	os.WriteFile(workflow, []byte(`{"tasks":[{"id":"bad","goal":"bad","acceptance":{"files":[{"path":"missing.txt"}]}},{"id":"blocked","goal":"blocked","depends_on":["bad"],"acceptance":{"files":[{"path":"blocked.txt"}]}},{"id":"good","goal":"good","priority":-1,"acceptance":{"files":[{"path":"good.txt","contains":"verified"}]}}]}`), 0600)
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
		if goal == "blocked" {
			t.Error("failed dependency was executed")
		}
		if goal == "good" && n == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "write", Name: "workspace_write_file", Arguments: `{"path":"good.txt","content":"verified"}`}}}, nil
		}
		return &llm.Turn{Content: "done"}, nil
	})
	invoke := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		command := NewCommandWithHostOptions(strings.NewReader(""), &out, &errOut, nil, nil, HostRuntimeOptions{ModelProviderWrap: func(llm.Provider) llm.Provider { return provider }})
		command.SetArgs(append([]string{"--cwd", root, "--config", cfg, "--json"}, args...))
		e := command.Execute()
		return out.String(), e
	}
	text, e := invoke("tasks", "submit", workflow)
	if e != nil {
		t.Fatal(e, text)
	}
	var rows []taskqueue.Task
	if e = json.Unmarshal([]byte(text), &rows); e != nil {
		t.Fatal(e, text)
	}
	if _, e = invoke("tasks", "work", "--limit", "10", "--failure-policy", "continue"); e == nil {
		t.Fatal("aggregate acceptance failure hidden")
	}
	store := &taskqueue.Store{Root: filepath.Join(root, ".agent", "data", "queue")}
	bad, _ := store.Get(rows[0].ID)
	blocked, _ := store.Get(rows[1].ID)
	good, _ := store.Get(rows[2].ID)
	if bad.State != "failed" || blocked.State != "blocked" || good.State != "completed" || !good.Verified {
		t.Fatalf("worker policy bad=%s blocked=%s good=%s verified=%t", bad.State, blocked.State, good.State, good.Verified)
	}
}
