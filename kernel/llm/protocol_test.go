package llm

import (
	"encoding/json"
	"strings"
	"testing"
	"xbai/config"
)

func TestOpaqueProtocolRoundTripAndRouteIsolation(t *testing.T) {
	cfg := config.LLMConfig{Provider: "openai", Model: "m", BaseURL: "https://model.example/v1"}
	cases := []struct {
		format, body string
		decode       func([]byte) (*Turn, error)
	}{
		{"responses", `{"status":"completed","output":[{"type":"reasoning","id":"r","encrypted_content":"cipher"},{"type":"function_call","call_id":"c","name":"read","arguments":"{}"}]}`, decodeResponsesTurn},
		{"anthropic", `{"stop_reason":"tool_use","content":[{"type":"thinking","thinking":"private","signature":"sig"},{"type":"tool_use","id":"c","name":"read","input":{}}]}`, decodeAnthropicTurn},
		{"gemini", `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"private","thought":true},{"functionCall":{"name":"read","args":{}},"thoughtSignature":"sig"}]}}]}`, decodeGeminiTurn},
		{"chat", `{"choices":[{"message":{"content":"visible","reasoning_content":"private"},"finish_reason":"stop"}]}`, decodeChatTurn},
	}
	for _, c := range cases {
		t.Run(c.format, func(t *testing.T) {
			turn, err := c.decode([]byte(c.body))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(turn.Content, "private") {
				t.Fatal("opaque reasoning leaked into display")
			}
			bindProtocol(turn, cfg)
			m := AssistantMessage(turn)
			raw, _ := json.Marshal(m)
			var restored ChatMessage
			if err = json.Unmarshal(raw, &restored); err != nil {
				t.Fatal(err)
			}
			items := replayProtocol(filterProtocol([]ChatMessage{restored}, cfg)[0], c.format)
			if len(items) == 0 {
				t.Fatal("provider blocks lost after persistence")
			}
			other := cfg
			other.BaseURL = "https://other.example/v1"
			if filterProtocol([]ChatMessage{restored}, other)[0].Protocol != nil {
				t.Fatal("protocol leaked across endpoint")
			}
			other = cfg
			other.Model = "different"
			if filterProtocol([]ChatMessage{restored}, other)[0].Protocol != nil {
				t.Fatal("protocol leaked across model")
			}
			restored.Content += " rewritten"
			if replayProtocol(restored, c.format) != nil {
				t.Fatal("stale signature survived edit")
			}
			copy := CloneMessages([]ChatMessage{m})
			copy[0].Protocol.Items[0][0] = '!'
			if m.Protocol.Items[0][0] == '!' {
				t.Fatal("clone aliases opaque storage")
			}
		})
	}
}

func TestProtocolWirePayloadUsesOriginalBlocks(t *testing.T) {
	cfg := config.LLMConfig{Provider: "anthropic", Model: "m"}
	turn, _ := decodeAnthropicTurn([]byte(`{"content":[{"type":"thinking","thinking":"private","signature":"unaltered"},{"type":"tool_use","id":"c","name":"read","input":{}}]}`))
	bindProtocol(turn, cfg)
	p := anthropicPayload(cfg, []ChatMessage{AssistantMessage(turn), {Role: "tool", ToolCallID: "c", Content: "ok"}}, nil)
	b, _ := json.Marshal(p)
	if !strings.Contains(string(b), `"signature":"unaltered"`) {
		t.Fatalf("signed thinking missing: %s", b)
	}
	turn, _ = decodeResponsesTurn([]byte(`{"status":"completed","output":[{"type":"reasoning","encrypted_content":"cipher"},{"type":"function_call","call_id":"c","name":"read","arguments":"{}"}]}`))
	bindProtocol(turn, cfg)
	_, items := responsesToolInput([]ChatMessage{AssistantMessage(turn)})
	if len(items) != 2 || items[0]["type"] != "reasoning" {
		t.Fatal("Responses output order changed")
	}
}
