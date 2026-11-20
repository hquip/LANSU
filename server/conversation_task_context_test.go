package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lansu/agent"
	"xbai/llm"
)

func TestConversationTaskContextIsSavedAndFormattedForDynamicSystem(t *testing.T) {
	s, conversation, _ := managedTaskFixture(t)
	background := "用户声明已获授权；目标 http://127.0.0.1:9/fixture；仅分析本地样例。"
	body, err := json.Marshal(map[string]string{"task_context": background})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(string(body)))
	req.SetPathValue("id", fmt.Sprint(conversation.ID))
	rec := httptest.NewRecorder()
	s.pgRenameConversation(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, err := s.m.pg.GetConversation(conversation.ID)
	if err != nil || saved == nil || saved.TaskContext != background {
		t.Fatalf("context did not survive reload: %v", err)
	}
	formatted := agent.FormatConversationTaskContext(saved.TaskContext)
	encoded, _ := json.Marshal(background)
	if !strings.Contains(formatted, string(encoded)) {
		t.Fatal("saved context was not encoded into the dynamic system block")
	}
	other, err := s.m.pg.CreateConversation("auto", "other fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteConversation(other.ID)
	if other.TaskContext != "" || agent.FormatConversationTaskContext(other.TaskContext) != "" {
		t.Fatal("context leaked into another conversation")
	}
}

func TestConversationMessagesSendCurrentBackgroundInSystemWithoutTranscriptDuplication(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	const first = "Offline document review. Reference: context-first."
	const second = "Offline document review. Reference: context-updated."
	received := make(chan llm.CompletionRequest, 4)
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, request llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		received <- request
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Review context received.")}), "end_turn", llm.TokenUsage{}, nil
	}})

	create := func(title, background string) int64 {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"agent_key": "auto", "title": title, "task_context": background})
		response := retestRequest(s.pgCreateConversation, http.MethodPost, 0, string(body))
		if response.Code != http.StatusOK {
			t.Fatalf("create = %d: %s", response.Code, response.Body)
		}
		var result struct {
			ID          int64  `json:"id"`
			TaskContext string `json:"task_context"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.ID == 0 || result.TaskContext != background {
			t.Fatalf("invalid create response: %s (%v)", response.Body, err)
		}
		t.Cleanup(func() { _ = s.m.pg.DeleteConversation(result.ID) })
		return result.ID
	}

	send := func(id int64, wantBackground, forbidBackground string) {
		t.Helper()
		const message = "Read the review context."
		body, _ := json.Marshal(map[string]string{"message": message})
		response := retestRequest(s.pgSendConversationMessage, http.MethodPost, id, string(body))
		if response.Code != http.StatusAccepted {
			t.Fatalf("send = %d: %s", response.Code, response.Body)
		}
		waitRetestIdle(t, s)
		select {
		case req := <-received:
			sys := strings.Join(req.System, "\n\n")
			if wantBackground == "" {
				if strings.Contains(sys, "【用户保存的本会话任务背景】") {
					t.Errorf("unexpected background block in system prompt: %q", sys)
				}
			} else {
				wantBlock := agent.FormatConversationTaskContext(wantBackground)
				if !strings.Contains(sys, wantBlock) {
					t.Errorf("system prompt missing current background %q", wantBackground)
				}
				if req.DynamicBoundary <= 0 || req.DynamicBoundary >= len(req.System) {
					t.Errorf("dynamic system boundary not set before background segment: boundary=%d len=%d", req.DynamicBoundary, len(req.System))
				}
			}
			if forbidBackground != "" && strings.Contains(sys, forbidBackground) {
				t.Errorf("stale background %q remained in system prompt", forbidBackground)
			}
			for _, m := range req.Messages {
				if strings.Contains(m.Text(), "【用户保存的本会话任务背景】") || (forbidBackground != "" && strings.Contains(m.Text(), forbidBackground)) {
					t.Errorf("background leaked or duplicated into persisted message history: %q", m.Text())
				}
			}
			if got := req.Messages[len(req.Messages)-1].Text(); got != message {
				t.Errorf("latest user message = %q, want %q", got, message)
			}
		default:
			t.Fatal("model did not receive a request")
		}
	}

	id := create("Background fixture", first)
	send(id, first, "")
	body, _ := json.Marshal(map[string]string{"task_context": second})
	response := retestRequest(s.pgRenameConversation, http.MethodPatch, id, string(body))
	if response.Code != http.StatusOK {
		t.Fatalf("update = %d: %s", response.Code, response.Body)
	}
	send(id, second, first)
	send(create("Separate fixture", ""), "", first)
	if len(received) != 0 {
		t.Fatal("unexpected extra model request")
	}
}
