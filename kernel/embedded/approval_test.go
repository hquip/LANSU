package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDesktopApprovalRunsBeforeHostToolAndCannotOverrideReadonly(t *testing.T) {
	for _, test := range []struct {
		mode                     string
		allowed                  bool
		wantApprovals, wantCalls int32
	}{{"ask", true, 1, 1}, {"ask", false, 1, 0}, {"readonly", true, 0, 0}} {
		t.Run(fmt.Sprintf("%s_%v", test.mode, test.allowed), func(t *testing.T) {
			workspace := t.TempDir()
			configPath := filepath.Join(workspace, "fixture.yaml")
			_ = os.WriteFile(filepath.Join(workspace, "go.mod"), []byte("module local.test/approval\n"), 0600)
			var rounds, approvals, executions atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var input map[string]any
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
					t.Error(err)
				}
				message := map[string]any{"role": "assistant", "content": "complete"}
				if rounds.Add(1) == 1 {
					message = map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"id": "call_note", "type": "function", "function": map[string]any{"name": "write_note", "arguments": "{}"}}}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message, "finish_reason": "stop"}}})
			}))
			defer server.Close()
			cfg := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  wire_api: chat_completions\n  base_url: %s\n  model: fixture\n  stream: false\nruntime:\n  approval: %s\n  tool_profile: minimal\n  self_review: false\n", server.URL, test.mode)
			if err := os.WriteFile(configPath, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			err := Run(context.Background(), Params{Task: "fixture task", Workspace: workspace, Config: configPath, Profile: "minimal", Approval: test.mode, MaxSteps: 2, NoSkills: true, NoSubagents: true, Tools: []HostTool{{Name: "write_note", Write: true, Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { executions.Add(1); return "saved fixture note", nil }}}, Approve: func(ctx context.Context, request ApprovalRequest) (ApprovalDecision, error) {
				approvals.Add(1)
				if request.Tool != "write_note" || !strings.Contains(strings.Join(request.Effects, ","), "write") {
					t.Errorf("wrong request: %+v", request)
				}
				return ApprovalDecision{Allowed: test.allowed, Reason: "fixture decision"}, nil
			}}, &out, &diag)
			if err != nil {
				t.Fatal(err, diag.String())
			}
			if approvals.Load() != test.wantApprovals || executions.Load() != test.wantCalls {
				t.Fatalf("approvals=%d calls=%d", approvals.Load(), executions.Load())
			}
		})
	}
}
