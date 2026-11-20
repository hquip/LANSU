package session_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/session"
)

func TestThinkingOnlyAnthropicLengthStopRecoversThroughSession(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprint("streaming=", streaming), func(t *testing.T) {
			calls := 0
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var input map[string]any
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
					t.Error(err)
				}
				if calls == 2 {
					raw, _ := json.Marshal(input["messages"])
					if strings.Contains(string(raw), "unfinished-private-thought") || !strings.Contains(string(raw), "bounded output recovery") {
						t.Error("unfinished provider state was replayed or recovery context was lost")
					}
				}
				if !streaming {
					w.Header().Set("Content-Type", "application/json")
					if calls == 1 {
						fmt.Fprint(w, `{"id":"one","type":"message","role":"assistant","content":[{"type":"thinking","thinking":"unfinished-private-thought"}],"stop_reason":"max_tokens","usage":{"input_tokens":1,"output_tokens":8}}`)
					} else {
						fmt.Fprint(w, `{"id":"two","type":"message","role":"assistant","content":[{"type":"text","text":"final answer"}],"stop_reason":"end_turn","usage":{"input_tokens":2,"output_tokens":3}}`)
					}
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"fixture\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"usage\":{\"input_tokens\":1}}}\n\n")
				if calls == 1 {
					fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"unfinished-private-thought\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":8}}\n\n")
				} else {
					fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"final answer\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":3}}\n\n")
				}
				fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			}))
			defer endpoint.Close()
			model, err := llm.NewService(llm.ServiceConfig{Format: llm.FormatAnthropic, BaseURL: endpoint.URL, Model: "fixture", MaxRetries: -1})
			if err != nil {
				t.Fatal(err)
			}
			s := session.NewSession(session.Options{Provider: model, NonStreaming: !streaming, MaxTurns: 4, DisableBackgroundTasks: true})
			defer s.Close()
			progress, completed := 0, false
			for event, err := range s.Prompt(context.Background(), "finish the answer") {
				if err != nil {
					t.Fatal(err)
				}
				if event.Kind == session.KindProgress && strings.Contains(event.Text, "模型输出达到单次上限") {
					progress++
				}
				if event.Terminal != nil {
					completed = event.Terminal.Err == nil && event.Terminal.Text == "final answer" && event.Terminal.Usage.Output == 11
				}
			}
			if !completed || calls != 2 || progress != 1 {
				t.Fatalf("completed=%v calls=%d progress=%d", completed, calls, progress)
			}
		})
	}
}
