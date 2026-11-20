package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/claudesdk"
	"lansu/db"
	"xbai/transcript"
)

func delegationFixture(t *testing.T) (*Server, *db.Conversation, context.Context, context.CancelFunc) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := New(context.Background(), m, dir, m.dir, dir)
	t.Cleanup(func() { _ = m.Close(); s.Close() })
	for _, key := range []string{"delegation_parent", "delegation_worker"} {
		a, e := m.pg.CreateAgent(key, key, "")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = m.pg.DeleteAgent(a.Key) })
	}
	if err = m.pg.SetAgentDelegatable("delegation_worker", true); err != nil {
		t.Fatal(err)
	}
	if err = m.pg.AddAgentToToolBinding("delegation_parent", []string{"list_delegation_agents", "delegate_agent", "get_agent_result", "wait_agent_result"}); err != nil {
		t.Fatal(err)
	}
	c, err := m.pg.CreateConversation("delegation_parent", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(c.ID) })
	if err = os.MkdirAll(filepath.Join(m.dir, "sessions", s.convBusyKey(c.ID)), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return s, c, s.prepareDelegationContext(ctx, c), cancel
}

func TestAgentDelegationQueueIsVisibleAndCancellable(t *testing.T) {
	s, _, ctx, cancel := delegationFixture(t)
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 2) })
	s.delegationSlots <- struct{}{}
	s.delegationSlots <- struct{}{}
	job, err := s.startAgentDelegation(ctx, "delegation_worker", "native", "local queue fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := s.convBusyKey(job.ChildConversationID)
	s.chatMu.Lock()
	state := s.conversationRunStateLocked(key)
	cancellable := s.chatCancel[key] != nil
	s.chatMu.Unlock()
	if job.State != "queued" || state != "queued" || !cancellable {
		t.Fatalf("queue was not exposed: persisted=%s live=%s cancellable=%v", job.State, state, cancellable)
	}
	w := httptest.NewRecorder()
	s.pgListConversations(w, httptest.NewRequest(http.MethodGet, "/api/conversations", nil))
	var response struct {
		Conversations []conversationListItem `json:"conversations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range response.Conversations {
		if c.ID == job.ChildConversationID {
			found = c.Running && c.RunState == "queued"
		}
	}
	if !found {
		t.Fatal("conversation list presented a queued child as executing or idle")
	}
	request := httptest.NewRequest(http.MethodGet, "/api/conversations/child/messages?since=0", nil)
	request.SetPathValue("id", fmt.Sprint(job.ChildConversationID))
	w = httptest.NewRecorder()
	s.pgConversationMessages(w, request)
	var tail struct {
		Running  bool   `json:"running"`
		RunState string `json:"run_state"`
		Items    []struct {
			Kind string `json:"kind"`
		} `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tail); err != nil {
		t.Fatal(err)
	}
	progress := false
	for _, item := range tail.Items {
		progress = progress || item.Kind == "progress"
	}
	if !tail.Running || tail.RunState != "queued" || !progress {
		t.Fatalf("queue not visible in live messages: %+v", tail)
	}
	cancel()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, err := s.m.pg.AgentDelegation(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.chatMu.Lock()
		state = s.conversationRunStateLocked(key)
		_, stillQueued := s.chatQueued[key]
		_, stillCancellable := s.chatCancel[key]
		s.chatMu.Unlock()
		if row.State == "cancelled" && state == "idle" && !stillQueued && !stillCancellable {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("cancelling a queued delegation did not clear its live queue state")
}

func TestAgentDelegationParentCancellationCancelsChild(t *testing.T) {
	s, _, ctx, cancel := delegationFixture(t)
	started := make(chan struct{}, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer up.Close()
	cfg := agent.ConfigFrom("anthropic", "claude-sonnet-4-6", up.URL, "fixture-key", "")
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ca := agent.NewChatAgent(prov, cfg.Model, s.m.dir, nil, 200000)
	ca.SetNonStreaming(func() bool { return true })
	s.chatAgent = ca
	job, err := s.startAgentDelegation(ctx, "delegation_worker", "native", "wait for model", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("child model did not start")
	}
	cancel()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		job, err = s.m.pg.AgentDelegation(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.State == "cancelled" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("child did not cancel: %+v", job)
}

func delegationModelReply(w http.ResponseWriter, stream bool, name string, args any, text string) {
	content := map[string]any{"type": "text", "text": text}
	stop := "end_turn"
	if name != "" {
		content = map[string]any{"type": "tool_use", "id": "write-once", "name": name, "input": args}
		stop = "tool_use"
	}
	if !stream {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "fixture", "type": "message", "role": "assistant", "model": "claude-sonnet-4-6", "content": []any{content}, "stop_reason": stop, "usage": map[string]int{"input_tokens": 10, "output_tokens": 5}})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(kind string, value any) {
		raw, _ := json.Marshal(value)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, raw)
	}
	send("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "fixture", "type": "message", "role": "assistant", "model": "claude-sonnet-4-6", "content": []any{}, "usage": map[string]int{"input_tokens": 10}}})
	if name != "" {
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "tool_use", "id": "write-once", "name": name, "input": map[string]any{}}})
		raw, _ := json.Marshal(args)
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(raw)}})
	} else {
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]string{"type": "text_delta", "text": text}})
	}
	send("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	send("message_delta", map[string]any{"type": "message_delta", "delta": map[string]string{"stop_reason": stop}, "usage": map[string]int{"output_tokens": 5}})
	send("message_stop", map[string]string{"type": "message_stop"})
}

func TestAgentDelegationExecutorChoiceArtifactsAndCollectionGate(t *testing.T) {
	s, parent, ctx, _ := delegationFixture(t)
	requests := map[string]int{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream   bool            `json:"stream"`
			Messages json.RawMessage `json:"messages"`
			Tools    []struct {
				Name string `json:"name"`
			} `json:"tools"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			return
		}
		sid := r.Header.Get("X-Lansu-Session")
		requests[sid]++
		if requests[sid] == 1 {
			name := "Write"
			for _, tool := range body.Tools {
				if tool.Name == "mcp__lansu__Write" {
					name = tool.Name
				}
			}
			delegationModelReply(w, body.Stream, name, map[string]string{"file_path": "out.txt", "content": "delegated-artifact"}, "")
			return
		}
		delegationModelReply(w, body.Stream, "", nil, "child completed with artifact")
	}))
	defer up.Close()
	cfg := agent.ConfigFrom("anthropic", "claude-sonnet-4-6", up.URL, "fixture-key", "")
	cfg.SessionHeaderKey = "X-Lansu-Session"
	cfg.MaxTokens = 4096
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ca := agent.NewChatAgent(prov, cfg.Model, s.m.dir, transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts")), 200000)
	ca.SetNonStreaming(func() bool { return true })
	ca.SetMaxTokens(func() int { return 4096 })
	ca.SetClaudeSDK(cfg, nil, s.agentExecutor)
	ca.SetConversationHooks(s.delegationHooks)
	s.chatAgent = ca
	for _, executor := range []string{"native", "claude_sdk"} {
		t.Run(executor, func(t *testing.T) {
			if executor == "claude_sdk" {
				entry, node := os.Getenv("LANSU_TEST_CLAUDE_SDK_ENTRY"), os.Getenv("LANSU_TEST_CLAUDE_NODE")
				if entry == "" || node == "" {
					t.Skip("set installed official SDK paths")
				}
				_ = os.MkdirAll(filepath.Dir(claudesdk.ConfigPath(s.m.dir)), 0700)
				raw, _ := json.Marshal(claudesdk.Config{Node: node, SDKEntry: entry})
				_ = os.WriteFile(claudesdk.ConfigPath(s.m.dir), raw, 0600)
			}
			if err := s.m.pg.SetConversationDelegationExecutor(parent.ID, executor); err != nil {
				t.Fatal(err)
			}
			if _, err := s.startAgentDelegation(ctx, "delegation_worker", map[string]string{"native": "claude_sdk", "claude_sdk": "native"}[executor], "do work", nil, nil); err == nil {
				t.Fatal("model overrode user-selected executor")
			}
			job, err := s.startAgentDelegation(ctx, "delegation_worker", "agent", "Write out.txt with the required fixture and finish", nil, []string{"out.txt"})
			if err != nil {
				t.Fatal(err)
			}
			if job.Executor != executor {
				t.Fatalf("selected %s, got %s", executor, job.Executor)
			}
			hook := s.delegationHooks(ctx, s.convBusyKey(parent.ID), nil)
			if _, blocking, _ := hook.Stop(ctx, nil); len(blocking) == 0 {
				t.Fatal("coordinator finalized before collecting child result")
			}
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) {
				job, err = s.m.pg.AgentDelegation(job.ID)
				if err != nil {
					t.Fatal(err)
				}
				if job.State != "queued" && job.State != "running" {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if job.State != "completed" || job.Error != "" || !strings.Contains(job.Result, "child completed") {
				t.Fatalf("job=%+v", job)
			}
			artifact := filepath.Join(s.m.dir, "sessions", s.convBusyKey(parent.ID), "delegations", fmt.Sprint(job.ID), "out.txt")
			raw, err := os.ReadFile(artifact)
			if err != nil || string(raw) != "delegated-artifact" {
				t.Fatalf("artifact=%q err=%v", raw, err)
			}
			var receipts []struct {
				Path   string `json:"path"`
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			if err = json.Unmarshal(job.Artifacts, &receipts); err != nil || len(receipts) != 1 || receipts[0].Size != int64(len(raw)) || receipts[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
				t.Fatalf("delivery did not persist its byte hash: %+v %v", receipts, err)
			}
			result, err := s.readAgentResultTool(ctx, json.RawMessage(fmt.Sprintf(`{"delegation_id":%d}`, job.ID)), false)
			if err != nil || result.IsError {
				t.Fatalf("result=%+v %v", result, err)
			}
			if _, blocking, _ := hook.Stop(ctx, nil); len(blocking) > 0 {
				t.Fatalf("collected results still blocked completion: %v", blocking)
			}
		})
	}
}

func TestAgentDelegationRejectsCyclesDepthAndWorkspaceEscapes(t *testing.T) {
	s, parent, ctx, _ := delegationFixture(t)
	if _, err := s.startAgentDelegation(ctx, "delegation_parent", "native", "cycle", nil, nil); err == nil {
		t.Fatal("self delegation accepted")
	}
	frame := *ctx.Value(delegationContextKey{}).(*delegationContext)
	frame.Depth = 2
	if _, err := s.startAgentDelegation(context.WithValue(ctx, delegationContextKey{}, &frame), "delegation_worker", "native", "too deep", nil, nil); err == nil {
		t.Fatal("depth bound bypassed")
	}
	if _, err := s.startAgentDelegation(ctx, "delegation_worker", "native", "escape", []string{"../../config.json"}, nil); err == nil {
		t.Fatal("parent workspace escape accepted")
	}
	if err := s.m.pg.SetAgentDelegatable("delegation_worker", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.startAgentDelegation(ctx, "delegation_worker", "native", "not permitted", nil, nil); err == nil {
		t.Fatal("non-opt-in target accepted")
	}
	workspace := filepath.Join(s.m.dir, "sessions", s.convBusyKey(parent.ID))
	outside := filepath.Join(s.m.dir, "secret.txt")
	_ = os.WriteFile(outside, []byte("private"), 0600)
	link := filepath.Join(workspace, "link.txt")
	if os.Symlink(outside, link) == nil {
		if _, err := copyDelegationFile(workspace, "link.txt", workspace, "copied.txt"); err == nil {
			t.Fatal("symlink escape copied")
		}
	}
}
