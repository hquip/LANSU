package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"xbai/config"
)

func TestReadSSEEventSizeLimit(t *testing.T) {
	part := strings.Repeat("x", maxSSEEventBytes/2-1)
	event := strings.Repeat("data: "+part+"\n", 2)

	t.Run("limit resets at event boundary", func(t *testing.T) {
		var names []string
		wantData := part + "\n" + part
		err := readSSE(strings.NewReader("event: first\n"+event+"\nevent: second\n"+event+"\n"), func(name, data string) error {
			names = append(names, name)
			if data != wantData {
				t.Errorf("event %q: got %d bytes or incorrect content, want %d bytes", name, len(data), len(wantData))
			}
			return nil
		})
		if err != nil || strings.Join(names, ",") != "first,second" {
			t.Fatalf("got events %v and error %v, want first and second without error", names, err)
		}
	})

	t.Run("unterminated event exceeds limit", func(t *testing.T) {
		err := readSSE(strings.NewReader(event+"data:\n"), func(name, data string) error {
			t.Errorf("unexpected dispatch of oversized event: %d bytes", len(data))
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "SSE event exceeds") {
			t.Fatalf("expected SSE event size error, got %v", err)
		}
	})
}

func TestSignedThinkingStreamIsRetainedWithoutDisplay(t *testing.T) {
	sse := strings.Join([]string{
		`data: {"type":"message_start","message":{"model":"m"}}`, "",
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`, "",
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"private thinking"}}`, "",
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"signed-value"}}`, "",
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"c","name":"read","input":{}}}`, "",
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}`, "",
		`data: {"type":"message_stop"}`, "", "",
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte(sse))
	}))
	defer srv.Close()
	cfg := config.LLMConfig{Provider: "anthropic", BaseURL: srv.URL, Model: "m", Stream: true}
	p := NewAnthropicProvider(cfg)
	var display string
	turn, e := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "read"}}, []ToolSpec{{Name: "read"}}, func(d StreamDelta) { display += d.Content })
	if e != nil {
		t.Fatal(e)
	}
	if display != "" || turn.Content != "" || len(turn.ToolCalls) != 1 {
		t.Fatal("thinking leaked or tool call lost")
	}
	items := replayProtocol(AssistantMessage(turn), "anthropic")
	if len(items) != 2 || items[0]["signature"] != "signed-value" || items[0]["thinking"] != "private thinking" {
		t.Fatalf("thinking blocks changed %+v", items)
	}
	message := AssistantMessage(turn)
	message.Content = "password=should-redact"
	SanitizeProtocol(&message, func(s string) string { return s })
	if message.Protocol != nil {
		t.Fatal("edited signed message was persisted")
	}
}

func TestGeminiSignatureAndThoughtParts(t *testing.T) {
	body := `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"thought":true,"text":"private"},{"functionCall":{"id":"c","name":"read","args":{}},"thoughtSignature":"gemini-sig"}]}}]}`
	turn, e := decodeGeminiTurn([]byte(body))
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.LLMConfig{Provider: "google", Model: "m"}
	bindProtocol(turn, cfg)
	_, contents := geminiContents(filterProtocol([]ChatMessage{AssistantMessage(turn), {Role: "tool", ToolCallID: "c", Content: "ok"}}, cfg))
	wire, _ := json.Marshal(contents)
	if turn.Content != "" || !strings.Contains(string(wire), `"thoughtSignature":"gemini-sig"`) || !strings.Contains(string(wire), `"name":"read"`) {
		t.Fatalf("Gemini protocol lost: %s", wire)
	}
}

func TestResponsesStreamRetainsEncryptedOutputItems(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		json.NewDecoder(r.Body).Decode(&payload)
		if payload["store"] != false {
			t.Error("stateless Responses request omitted store=false")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: " + `{"type":"response.completed","response":{"status":"completed","output":[{"type":"reasoning","id":"r","encrypted_content":"cipher"},{"type":"function_call","call_id":"c","name":"read","arguments":"{}"}]}}` + "\n\n"))
	}))
	defer srv.Close()
	p := NewOpenAICompatibleProvider(config.LLMConfig{Provider: "openai", Model: "m", BaseURL: srv.URL, Stream: true, WireAPI: "responses"})
	turn, e := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "read"}}, []ToolSpec{{Name: "read"}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	_, items := responsesToolInput([]ChatMessage{AssistantMessage(turn)})
	if len(items) != 2 || items[0]["encrypted_content"] != "cipher" {
		t.Fatalf("terminal stream discarded protocol %+v", items)
	}
}

func TestGeminiCumulativeChunkAddsSignatureWithoutDuplicatingCall(t *testing.T) {
	turn := &Turn{}
	var calls []ToolCall
	for _, body := range []string{`{"candidates":[{"content":{"parts":[{"functionCall":{"id":"c","name":"read","args":{}}}]}}]}`, `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"functionCall":{"id":"c","name":"read","args":{}},"thoughtSignature":"late"}]}}]}`} {
		var r geminiResponse
		if e := json.Unmarshal([]byte(body), &r); e != nil {
			t.Fatal(e)
		}
		if e := appendGeminiCandidates(turn, &calls, r.Candidates, nil); e != nil {
			t.Fatal(e)
		}
	}
	turn.ToolCalls = calls
	bindProtocol(turn, config.LLMConfig{Model: "m"})
	items := replayProtocol(AssistantMessage(turn), "gemini")
	if len(calls) != 1 || len(items) != 1 || items[0]["thoughtSignature"] != "late" {
		t.Fatal("late signature lost or call duplicated")
	}
}
