package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
)

func finishFixtureProvider(wire, endpoint string, stream bool) Provider {
	cfg := config.LLMConfig{BaseURL: endpoint, Model: "fixture", Stream: stream, WireAPI: wire}
	switch wire {
	case "anthropic_messages":
		return NewAnthropicProvider(cfg)
	case "google_generative":
		return NewGeminiProvider(cfg)
	default:
		return NewOpenAICompatibleProvider(cfg)
	}
}

func finishFixtureJSON(wire, reason string) string {
	switch wire {
	case "chat_completions":
		return fmt.Sprintf(`{"model":"fixture","choices":[{"finish_reason":%q,"message":{"content":"partial","tool_calls":[{"id":"call-1","function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}]}}]}`, reason)
	case "responses":
		return fmt.Sprintf(`{"model":"fixture","status":%q,"incomplete_details":{"reason":"max_output_tokens"},"output_text":"partial","output":[{"id":"item-1","type":"function_call","call_id":"call-1","name":"read_file","arguments":"{\"path\":\"a.txt\"}"}]}`, reason)
	case "anthropic_messages":
		return fmt.Sprintf(`{"model":"fixture","stop_reason":%q,"content":[{"type":"text","text":"partial"},{"type":"tool_use","id":"call-1","name":"read_file","input":{"path":"a.txt"}}]}`, reason)
	case "google_generative":
		return fmt.Sprintf(`{"modelVersion":"fixture","candidates":[{"index":0,"finishReason":%q,"content":{"parts":[{"text":"partial"},{"functionCall":{"name":"read_file","args":{"path":"a.txt"}}}]}}]}`, reason)
	default:
		panic("unknown wire fixture")
	}
}

func finishFixtureStream(wire, reason string, terminated bool) string {
	switch wire {
	case "chat_completions":
		finish := ""
		end := ""
		if terminated {
			finish = fmt.Sprintf(`,"finish_reason":%q`, reason)
			end = "data: [DONE]\n\n"
		}
		return fmt.Sprintf("data: {\"model\":\"fixture\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\",\"tool_calls\":[{\"index\":0,\"id\":\"call-1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}]}%s}]}\n\n%s", finish, end)
	case "responses":
		stream := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n" +
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"item-1\",\"type\":\"function_call\",\"call_id\":\"call-1\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}\n\n"
		if terminated {
			typ := "response.completed"
			if reason == "incomplete" || reason == "failed" || reason == "cancelled" {
				typ = "response." + reason
			}
			stream += fmt.Sprintf("event: %s\ndata: {\"type\":%q,\"response\":%s}\n\n", typ, typ, finishFixtureJSON(wire, reason))
		}
		return stream
	case "anthropic_messages":
		stream := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"fixture\"}}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"partial\"}}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call-1\",\"name\":\"read_file\",\"input\":{}}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}\n\n"
		if terminated {
			stream += fmt.Sprintf("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":%q}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", reason)
		}
		return stream
	case "google_generative":
		if !terminated {
			reason = ""
		}
		return "data: " + finishFixtureJSON(wire, reason) + "\n\n"
	default:
		panic("unknown wire fixture")
	}
}

func TestProviderFinishMetadataHTTP(t *testing.T) {
	cases := []struct {
		wire       string
		reason     string
		incomplete bool
	}{
		{"chat_completions", "tool_calls", false},
		{"chat_completions", "stop", false},
		{"chat_completions", "length", true},
		{"chat_completions", "content_filter", true},
		{"responses", "completed", false},
		{"responses", "incomplete", true},
		{"responses", "failed", true},
		{"responses", "cancelled", true},
		{"responses", "in_progress", true},
		{"anthropic_messages", "tool_use", false},
		{"anthropic_messages", "end_turn", false},
		{"anthropic_messages", "max_tokens", true},
		{"anthropic_messages", "refusal", true},
		{"anthropic_messages", "pause_turn", true},
		{"google_generative", "STOP", false},
		{"google_generative", "MAX_TOKENS", true},
		{"google_generative", "SAFETY", true},
		{"google_generative", "RECITATION", true},
	}
	for _, tc := range cases {
		for _, mode := range []string{"json", "sse", "stream_json_fallback"} {
			t.Run(tc.wire+"/"+tc.reason+"/"+mode, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if mode == "sse" {
						w.Header().Set("Content-Type", "text/event-stream")
						fmt.Fprint(w, finishFixtureStream(tc.wire, tc.reason, true))
					} else {
						w.Header().Set("Content-Type", "application/json")
						fmt.Fprint(w, finishFixtureJSON(tc.wire, tc.reason))
					}
				}))
				defer server.Close()
				provider := finishFixtureProvider(tc.wire, server.URL, mode != "json")
				messages := []ChatMessage{{Role: "user", Content: "fixture"}}
				var turn *Turn
				var err error
				if mode == "json" {
					turn, err = provider.Complete(context.Background(), messages, nil)
				} else {
					turn, err = provider.(StreamingProvider).CompleteStream(context.Background(), messages, nil, nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				if turn.FinishReason != tc.reason || turn.Incomplete != tc.incomplete || turn.Content != "partial" || len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != `{"path":"a.txt"}` {
					t.Fatalf("unexpected finish metadata or damaged tool call: %+v", turn)
				}
				wantReason := ""
				if tc.incomplete {
					wantReason = tc.reason
					if tc.wire == "responses" && tc.reason == "incomplete" {
						wantReason = "max_output_tokens"
					}
				}
				if turn.IncompleteReason != wantReason {
					t.Fatalf("incomplete reason = %q; want %q", turn.IncompleteReason, wantReason)
				}
			})
		}
	}
}

func TestProviderStreamsMissingTerminalEventAreIncomplete(t *testing.T) {
	for _, wire := range []string{"chat_completions", "responses", "anthropic_messages", "google_generative"} {
		t.Run(wire, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, finishFixtureStream(wire, "", false))
			}))
			defer server.Close()
			provider := finishFixtureProvider(wire, server.URL, true).(StreamingProvider)
			turn, err := provider.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !turn.Incomplete || turn.IncompleteReason != "stream_eof" || turn.Content != "partial" || len(turn.ToolCalls) != 1 {
				t.Fatalf("unterminated stream must preserve an incomplete turn: %+v", turn)
			}
		})
	}
}

func TestProviderDoesNotInventMissingNativeToolFields(t *testing.T) {
	cases := []struct {
		wire string
		body string
	}{
		{"chat_completions", `{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"function":{"name":"read_file"}}]}}]}`},
		{"responses", `{"status":"completed","output":[{"type":"function_call","name":"read_file"}]}`},
		{"anthropic_messages", `{"stop_reason":"tool_use","content":[{"type":"tool_use","name":"read_file"}]}`},
		{"google_generative", `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"functionCall":{"name":"read_file"}}]}}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.wire, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			turn, err := finishFixtureProvider(tc.wire, server.URL, false).Complete(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != "" {
				t.Fatalf("missing arguments were invented: %+v", turn)
			}
			if tc.wire == "google_generative" {
				if turn.ToolCalls[0].ID == "" {
					t.Fatal("Gemini requires a local identifier when the wire has none")
				}
			} else if turn.ToolCalls[0].ID != "" {
				t.Fatalf("missing native tool identifier was invented: %+v", turn.ToolCalls[0])
			}
		})
	}
}

func TestResponsesDoneSentinelDoesNotHideMissingTerminalEvent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, finishFixtureStream("responses", "", false)+"data: [DONE]\n\n")
	}))
	defer server.Close()
	provider := finishFixtureProvider("responses", server.URL, true).(StreamingProvider)
	turn, err := provider.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !turn.Incomplete || turn.IncompleteReason != "stream_eof" {
		t.Fatalf("Responses needs a response terminal event: %+v", turn)
	}
}

func TestChatFinishReasonDoesNotHideMissingDoneSentinel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, strings.TrimSuffix(finishFixtureStream("chat_completions", "tool_calls", true), "data: [DONE]\n\n"))
	}))
	defer server.Close()
	turn, err := finishFixtureProvider("chat_completions", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !turn.Incomplete || turn.IncompleteReason != "stream_eof" || turn.FinishReason != "tool_calls" {
		t.Fatalf("Chat needs a stream terminal sentinel: %+v", turn)
	}
}

func TestAnthropicStreamPreservesExplicitEmptyInput(t *testing.T) {
	for _, withInput := range []bool{false, true} {
		t.Run(fmt.Sprintf("input_present=%t", withInput), func(t *testing.T) {
			input := ""
			if withInput {
				input = `,"input":{}`
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"call-1\",\"name\":\"ping\"%s}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", input)
			}))
			defer server.Close()
			turn, err := finishFixtureProvider("anthropic_messages", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if withInput {
				want = "{}"
			}
			if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != want {
				t.Fatalf("missing and explicit empty input must stay distinguishable: %+v", turn)
			}
		})
	}
}

func TestProviderStreamErrorPreservesPartialTurn(t *testing.T) {
	for _, wire := range []string{"chat_completions", "responses", "anthropic_messages", "google_generative"} {
		t.Run(wire, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, finishFixtureStream(wire, "", false))
				fmt.Fprint(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"fixture failure\"}}\n\n")
			}))
			defer server.Close()
			turn, err := finishFixtureProvider(wire, server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !turn.Incomplete || turn.IncompleteReason != "fixture failure" || turn.FinishReason != "error" || len(turn.ToolCalls) != 1 || turn.Content != "partial" {
				t.Fatalf("partial turn was lost on error event: %+v", turn)
			}
		})
	}
}

func TestGeminiPromptBlockIsIncomplete(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := `{"promptFeedback":{"blockReason":"SAFETY"}}`
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: %s\n\n", body)
				} else {
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, body)
				}
			}))
			defer server.Close()
			provider := finishFixtureProvider("google_generative", server.URL, stream)
			messages := []ChatMessage{{Role: "user", Content: "fixture"}}
			var turn *Turn
			var err error
			if stream {
				turn, err = provider.(StreamingProvider).CompleteStream(context.Background(), messages, nil, nil)
			} else {
				turn, err = provider.Complete(context.Background(), messages, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !turn.Incomplete || turn.FinishReason != "SAFETY" || turn.IncompleteReason != "SAFETY" {
				t.Fatalf("prompt block should fail even without candidates: %+v", turn)
			}
		})
	}
}

func TestChatRejectsIncompleteText(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, finishFixtureJSON("chat_completions", "length"))
	}))
	defer server.Close()
	text, response, err := Chat(context.Background(), config.LLMConfig{BaseURL: server.URL, Model: "fixture"}, []Message{{Role: "user", Content: "fixture"}})
	if err == nil || !strings.Contains(err.Error(), "length") || text != "" || response == nil {
		t.Fatalf("incomplete text should fail: text=%q response=%+v error=%v", text, response, err)
	}
}

func TestResponsesStreamTerminalArgumentsRespectBound(t *testing.T) {
	for _, size := range []int{128 << 10, maxStreamToolArgBytes + 1} {
		for _, typ := range []string{"response.output_item.added", "response.output_item.done", "response.completed"} {
			t.Run(fmt.Sprintf("%s/%d", typ, size), func(t *testing.T) {
				args := `{"content":"` + strings.Repeat("x", size-14) + `"}`
				item := map[string]any{"type": "function_call", "id": "item-1", "call_id": "call-1", "name": "write_file", "arguments": args}
				event := map[string]any{"type": typ, "output_index": 0, "item": item}
				if typ == "response.completed" {
					event["response"] = map[string]any{"status": "completed", "output": []any{item}}
				}
				encoded, err := json.Marshal(event)
				if err != nil {
					t.Fatal(err)
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "event: %s\ndata: %s\n\n", typ, encoded)
					if typ != "response.completed" {
						fmt.Fprint(w, "event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n")
					}
				}))
				defer server.Close()
				turn, err := finishFixtureProvider("responses", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
				if size > maxStreamToolArgBytes {
					if err == nil || !strings.Contains(err.Error(), "arguments exceed") {
						t.Fatalf("oversized terminal arguments accepted: turn=%+v err=%v", turn, err)
					}
				} else if err != nil || turn.Incomplete || len(turn.ToolCalls) != 1 || len(turn.ToolCalls[0].Arguments) != len(args) {
					t.Fatalf("large valid file write was damaged: turn=%+v err=%v", turn, err)
				}
			})
		}
	}
}

func TestChatStreamRetainsEmptyAndSparseCalls(t *testing.T) {
	for _, index := range []int{1, 2} {
		t.Run(fmt.Sprintf("index=%d", index), func(t *testing.T) {
			stream := finishFixtureStream("chat_completions", "", false) +
				fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":%d}]}}]}\n\ndata: [DONE]\n\n", index)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, stream)
			}))
			defer server.Close()
			turn, err := finishFixtureProvider("chat_completions", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(turn.ToolCalls) != index+1 || turn.ToolCalls[0].Name != "read_file" || turn.ToolCalls[index] != (ToolCall{}) {
				t.Fatalf("malformed stream batch lost its empty call or sparse slot: %+v", turn)
			}
		})
	}
}

func TestResponsesStreamRetainsEmptyCallsAndRejectsOmittedSnapshotCall(t *testing.T) {
	for _, snapshot := range []bool{false, true} {
		t.Run(fmt.Sprintf("snapshot=%t", snapshot), func(t *testing.T) {
			stream := finishFixtureStream("responses", "", false) +
				"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"bad-item\",\"output_index\":1,\"delta\":\"\"}\n\n"
			if snapshot {
				stream += fmt.Sprintf("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":%s}\n\n", finishFixtureJSON("responses", "completed"))
			} else {
				stream += "event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, stream)
			}))
			defer server.Close()
			turn, err := finishFixtureProvider("responses", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(turn.ToolCalls) != 2 || turn.ToolCalls[0].Name != "read_file" || turn.ToolCalls[1] != (ToolCall{}) {
				t.Fatalf("malformed stream call disappeared from the batch: %+v", turn)
			}
			if snapshot && (!turn.Incomplete || turn.IncompleteReason != "missing_terminal_tool_call") {
				t.Fatalf("snapshot omission must leave turn incomplete: %+v", turn)
			}
		})
	}
}

func TestGeminiPreservesDuplicateCallsWithinOneChunk(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, nativeID := range []string{"", "duplicate-id"} {
			t.Run(fmt.Sprintf("stream=%t/id=%s", stream, nativeID), func(t *testing.T) {
				call := fmt.Sprintf(`{"functionCall":{"id":%q,"name":"read_file","args":{"path":"a.txt"}}}`, nativeID)
				body := fmt.Sprintf(`{"candidates":[{"finishReason":"STOP","content":{"parts":[%s,%s]}}]}`, call, call)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if stream {
						w.Header().Set("Content-Type", "text/event-stream")
						fmt.Fprintf(w, "data: %s\n\n", body)
					} else {
						w.Header().Set("Content-Type", "application/json")
						fmt.Fprint(w, body)
					}
				}))
				defer server.Close()
				provider := finishFixtureProvider("google_generative", server.URL, stream)
				messages := []ChatMessage{{Role: "user", Content: "fixture"}}
				var turn *Turn
				var err error
				if stream {
					turn, err = provider.(StreamingProvider).CompleteStream(context.Background(), messages, nil, nil)
				} else {
					turn, err = provider.Complete(context.Background(), messages, nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				if len(turn.ToolCalls) != 2 {
					t.Fatalf("duplicate calls in a native batch were lost: %+v", turn)
				}
				if nativeID != "" && (turn.ToolCalls[0].ID != nativeID || turn.ToolCalls[1].ID != nativeID) {
					t.Fatalf("duplicate native identifiers were hidden: %+v", turn.ToolCalls)
				}
			})
		}
	}
}

func TestGeminiStreamDeduplicatesCumulativeCallsAcrossChunks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, finishFixtureStream("google_generative", "", false))
		fmt.Fprint(w, finishFixtureStream("google_generative", "STOP", true))
	}))
	defer server.Close()
	turn, err := finishFixtureProvider("google_generative", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if turn.Incomplete || len(turn.ToolCalls) != 1 || turn.Content != "partialpartial" {
		t.Fatalf("cumulative call fragments should represent one call: %+v", turn)
	}
}

func TestAnthropicStreamRetainsOrphanArgumentDelta(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, finishFixtureStream("anthropic_messages", "", false))
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer server.Close()
	turn, err := finishFixtureProvider("anthropic_messages", server.URL, true).(StreamingProvider).CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "fixture"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(turn.ToolCalls) != 2 || turn.ToolCalls[1].Arguments != "{}" || turn.ToolCalls[1].ID != "" || turn.ToolCalls[1].Name != "" {
		t.Fatalf("orphan argument delta must remain visible to batch validation: %+v", turn)
	}
}
