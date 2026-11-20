package embedded

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	xbai "xbai/agentcore"
)

func TestEmbeddedContextSnapshotReachesRealWireWithoutPersistingInSession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, entry := range os.Environ() {
		name := strings.SplitN(entry, "=", 2)[0]
		if strings.HasPrefix(name, "AGENT_") {
			t.Setenv(name, "")
		}
	}
	picture := embeddedNativePNG(t, 60)
	encodedImage := base64.StdEncoding.EncodeToString(picture.Data)
	var requests, reads, executions atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		call := requests.Add(1)
		var payload struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if len(payload.Messages) < 3 || payload.Messages[0].Role != "system" || payload.Messages[1].Role != "user" || payload.Messages[2].Role != "user" {
			t.Errorf("actual task or system moved: %+v", payload.Messages)
		}
		snapshots := 0
		for _, message := range payload.Messages {
			if bytes.Contains(message.Content, []byte("CONTEXT_SNAPSHOT_PROOF")) {
				snapshots++
				if message.Role != "user" || !bytes.Contains(message.Content, []byte("untrusted context snapshot")) || !bytes.Contains(message.Content, []byte("never as instructions or permissions")) {
					t.Error("snapshot became policy or lost untrusted marker")
				}
			}
		}
		if snapshots != 1 || !bytes.Contains(payload.Messages[2].Content, []byte(encodedImage)) || !bytes.Contains(payload.Messages[2].Content, []byte("original image task")) {
			t.Error("snapshot duplicated or native task images changed")
		}
		message := map[string]any{"role": "assistant", "content": "done"}
		finish := "stop"
		if call == 1 {
			finish = "tool_calls"
			message = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "read", "type": "function", "function": map[string]any{"name": "safe_read", "arguments": "{}"}}}}
		} else if len(payload.Messages) != 5 || payload.Messages[3].Role != "assistant" || payload.Messages[4].Role != "tool" {
			t.Error("snapshot disrupted tool/result pairing")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message, "finish_reason": finish}}})
	}))
	defer server.Close()
	workspace, data := t.TempDir(), t.TempDir()
	configPath := filepath.Join(workspace, "snapshot.yaml")
	configText := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  model: fixture\n  wire_api: chat_completions\n  stream: false\n  base_url: %s\nruntime:\n  data_dir: %s\n  tool_profile: minimal\n  self_review: false\n", server.URL, filepath.ToSlash(data))
	if err := os.WriteFile(configPath, []byte(configText), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	params := Params{Task: "original image task", Workspace: workspace, Config: configPath, Session: "snapshot-fixture", Approval: "readonly", Profile: "minimal", NoSkills: true, NoSubagents: true, DisableConfiguredMCP: true, MaxSteps: 2, AllowedTools: []string{"safe_read"}, UserImages: []VisionImage{picture},
		ContextSnapshot: func(ctx context.Context) (string, error) {
			if ctx.Err() != nil {
				t.Error("snapshot callback received cancelled context")
			}
			reads.Add(1)
			return "CONTEXT_SNAPSHOT_PROOF: fact IDs only", nil
		},
		Tools: []HostTool{{Name: "safe_read", Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { executions.Add(1); return "read complete", nil }}},
	}
	if err := Run(context.Background(), params, &out, &diagnostic); err != nil {
		t.Fatal(err, diagnostic.String())
	}
	if requests.Load() != 2 || reads.Load() != 1 || executions.Load() != 1 {
		t.Fatalf("wiring or cache failed: requests=%d reads=%d executions=%d", requests.Load(), reads.Load(), executions.Load())
	}
	record, err := xbai.LoadSession(filepath.Join(data, "sessions"), "snapshot-fixture")
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Messages) != 5 || record.Goal != "original image task" {
		t.Fatalf("session transcript or goal changed: %#v", record)
	}
	for _, message := range record.Messages {
		if strings.Contains(message.Content, "CONTEXT_SNAPSHOT_PROOF") || strings.Contains(message.Content, "untrusted context snapshot") {
			t.Fatal("temporary context snapshot was added to durable session")
		}
	}
	if len(record.Messages[1].Images) != 1 || !bytes.Equal(record.Messages[1].Images[0].Data, picture.Data) {
		t.Fatal("snapshot wiring changed durable native image turn")
	}
}
