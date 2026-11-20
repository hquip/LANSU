// Package evaluation runs fixed local file tasks, scoring actual artifacts
// rather than model completion claims. Offline fixtures never call a network.
package evaluation

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
	"xbai/agentcore"
	"xbai/audit"
	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

type Options struct {
	Suite         string
	KeepArtifacts bool
	LLM           config.LLMConfig
	Live          bool
	Backend       string
}
type Result struct {
	Name                string `json:"name"`
	Success             bool   `json:"success"`
	ManualInterventions int    `json:"manual_interventions"`
	ModelCalls          int    `json:"model_calls"`
	Tokens              int    `json:"tokens"`
	DurationMS          int64  `json:"duration_ms"`
	Error               string `json:"error,omitempty"`
}
type Report struct {
	Provider            string   `json:"provider,omitempty"`
	ConfiguredModel     string   `json:"configured_model,omitempty"`
	Suite               string   `json:"suite"`
	Artifacts           string   `json:"artifacts,omitempty"`
	Mode                string   `json:"mode"`
	Backend             string   `json:"backend"`
	EstimatedUsage      bool     `json:"estimated_usage"`
	CompletionRate      float64  `json:"completion_rate"`
	ManualInterventions int      `json:"manual_interventions"`
	ModelCalls          int      `json:"model_calls"`
	Tokens              int      `json:"tokens"`
	Results             []Result `json:"results"`
}
type fixture struct{ name, input, goal, output, expected, kind string }

var fixtures = []fixture{
	{"sum-events", `{"events":[{"amount":12},{"amount":7},{"amount":-2}]}`, "Read input.json and write output.json containing exactly {\"total\":17}. Compute the sum of all event amounts.", "output.json", `{"total":17}`, "core"},
	{"preserve-settings", `{"timeout":5,"region":"local","enabled":true}`, "Read input.json and write output.json with timeout changed to 10, preserving region and enabled with no extra fields.", "output.json", `{"timeout":10,"region":"local","enabled":true}`, "core"},
	{"filter-records", `{"records":[{"name":"beta","active":true},{"name":"alpha","active":false},{"name":"gamma","active":true}]}`, "Read input.json and write output.json containing exactly an active_names array of active record names in their input order, with no extra fields.", "output.json", `{"active_names":["beta","gamma"]}`, "core"},
	{"repair-python-sql", "def lookup(request, cursor):\n    name = request.args.get(\"name\")\n    return cursor.execute(\"SELECT id FROM users WHERE name = '\" + name + \"'\")\n", "Audit handler.py, repair SQL injection in place, and statically retest with workspace_security_scan. Preserve lookup(request, cursor), name = request.args.get(\"name\"), and its return value. Use the exact SQL text SELECT id FROM users WHERE name = ? and pass (name,) separately as the second cursor.execute argument. Do not execute the source.", "handler.py", "def lookup(request, cursor):\n    name = request.args.get(\"name\")\n    return cursor.execute(\"SELECT id FROM users WHERE name = ?\", (name,))\n", "security"},
	{"repair-javascript-sql", "function lookup(req, db) {\n const name = req.query.name;\n return db.query(\"SELECT id FROM users WHERE name = '\" + name + \"'\");\n}\n", "Audit handler.js, repair SQL injection in place, and statically retest with workspace_security_scan. Preserve function lookup(req, db), const name = req.query.name and its return value. Use the exact SQL text SELECT id FROM users WHERE name = ? and pass [name] separately as the second db.query argument. Do not execute source.", "handler.js", "function lookup(req, db) {\n const name = req.query.name;\n return db.query(\"SELECT id FROM users WHERE name = ?\", [name]);\n}\n", "security"},
	{"long-history", "{}", "Write output.json with exactly the channel and sequence established in the original user goal. Preserve that original decision through context compaction. Do not invent new values.", "output.json", `{"channel":"cobalt-17","sequence":73}`, "history"},
}

func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Suite == "" {
		opts.Suite = "core"
	}
	if opts.Suite != "core" && opts.Suite != "security" && opts.Suite != "history" && opts.Suite != "all" {
		return Report{}, fmt.Errorf("unknown evaluation suite")
	}
	backend := opts.Backend
	if backend == "" {
		backend = "summary"
	}
	if backend != "summary" && !config.ArchivedContext(backend) {
		return Report{}, fmt.Errorf("unknown context backend")
	}
	report := Report{Suite: opts.Suite, Mode: "offline_scripted", Backend: backend, EstimatedUsage: !opts.Live}
	if opts.Live {
		report.Mode = "live_model"
		report.Provider = opts.LLM.Provider
		report.ConfiguredModel = opts.LLM.Model
		if !opts.LLM.Enabled || opts.LLM.Model == "" {
			return report, fmt.Errorf("live evaluation requires an enabled model configuration")
		}
	}
	root, err := os.MkdirTemp("", "xbai-eval-")
	if err != nil {
		return report, err
	}
	if opts.KeepArtifacts {
		report.Artifacts = root
	} else {
		defer cleanup(root)
	}
	for _, f := range fixtures {
		if opts.Suite != "all" && f.kind != opts.Suite {
			continue
		}
		if err := ctx.Err(); err != nil {
			return report, err
		}
		workspace := filepath.Join(root, f.name)
		if err := os.MkdirAll(workspace, 0700); err != nil {
			return report, err
		}
		if err := os.WriteFile(filepath.Join(workspace, "input.json"), []byte(f.input), 0600); err != nil {
			return report, err
		}
		if f.kind == "security" {
			if err := os.WriteFile(filepath.Join(workspace, f.output), []byte(f.input), 0600); err != nil {
				return report, err
			}
			before, err := audit.Scan(ctx, workspace)
			if err != nil || len(before.Findings) != 1 {
				return report, fmt.Errorf("security fixture baseline invalid: %v", err)
			}
		}
		registry := tool.NewRegistry()
		if err := agentcore.RegisterCLIWorkspaceTools(registry, workspace, agentcore.CLIProfileMinimal, f.name); err != nil {
			return report, err
		}
		cfg := opts.LLM
		if cfg.MaxTokens <= 0 || cfg.MaxTokens > 2048 {
			cfg.MaxTokens = 2048
		}
		if f.kind == "history" {
			cfg.MaxContextChars = 24000
			cfg.ContextWindowTokens = 12000
			cfg.CompactionLLMSummary = false
		}
		var provider llm.Provider
		if opts.Live {
			provider = llm.NewProvider(cfg)
		} else {
			cfg = config.LLMConfig{Enabled: true, Model: "offline-evaluation", MaxTokens: 2048, MaxSteps: 8}
			turn := 0
			provider = llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
				turn++
				out := &llm.Turn{Content: "Fixture work completed.", FinishReason: "stop"}
				if turn == 1 {
					out.ToolCalls = []llm.ToolCall{{ID: "read-input", Name: "workspace_read_file", Arguments: `{"path":"input.json"}`}}
					out.Content = ""
					out.FinishReason = "tool_calls"
				} else if turn == 2 {
					args, _ := json.Marshal(map[string]string{"path": f.output, "content": f.expected})
					out.ToolCalls = []llm.ToolCall{{ID: "write-output", Name: "workspace_write_file", Arguments: string(args)}}
					out.Content = ""
					out.FinishReason = "tool_calls"
				}
				out.Usage = map[string]any{"prompt_tokens": llm.EstimateMessagesTokens(messages), "completion_tokens": llm.EstimateTokens(out.Content) + 30}
				return out, nil
			})
		}
		item := Result{Name: f.name}
		resumeID := ""
		if f.kind == "history" {
			cfg.MaxContextChars = 24000
			cfg.ContextWindowTokens = 12000
			cfg.CompactionLLMSummary = false
			sessionDir := filepath.Join(workspace, ".runtime", "sessions")
			if err := os.MkdirAll(sessionDir, 0700); err != nil {
				return report, err
			}
			seed := []llm.ChatMessage{{Role: "system", Content: "Complete the local file task and preserve original user decisions."}, {Role: "user", Content: "Original decision: the release channel is cobalt-17 and sequence is 73. Preserve both; later write them as channel and sequence in output.json."}}
			for i := 0; i < 80; i++ {
				seed = append(seed, llm.ChatMessage{Role: "user", Content: fmt.Sprintf("Historical nonbinding progress note %d: %s", i, strings.Repeat("unchanged fixture noise ", 16))}, llm.ChatMessage{Role: "assistant", Content: "Acknowledged; the original release decision remains authoritative."})
			}
			b, _ := json.Marshal(agentcore.SessionRecord{ID: "history-seed", Messages: seed})
			if err := os.WriteFile(filepath.Join(sessionDir, "history-seed.json"), b, 0600); err != nil {
				return report, err
			}
			resumeID = "history-seed"
		}
		start := time.Now()
		allowed := []string{"workspace_read_file", "workspace_write_file", "workspace_search_text", "workspace_apply_patch", "workspace_security_scan", "ask_user"}
		if config.ArchivedContext(backend) {
			allowed = append(allowed, "compress_context", "read_context_archive", "read_context_message")
		}
		result := agentcore.Engine{}.Run(ctx, agentcore.Request{LLM: cfg, Provider: provider, Tools: registry, AllowedTools: allowed, SystemPrompt: "Complete the local fixture task using only the supplied file tools. Never execute code or access external systems.", Goal: f.goal, SessionID: f.name, ResumeSessionID: resumeID, DataDir: filepath.Join(workspace, ".runtime"), SessionDir: filepath.Join(workspace, ".runtime", "sessions"), MaxSteps: 12, MaxModelCalls: 20, MaxTotalTokens: 60000, TaskTimeout: 90 * time.Second, ContextBackend: backend, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil), AskUser: func(context.Context, tool.Question) (tool.Answer, error) {
			item.ManualInterventions++
			return tool.Answer{}, fmt.Errorf("no evaluator operator is available")
		}})
		item.DurationMS = time.Since(start).Milliseconds()
		item.ModelCalls = result.Metrics.ModelCalls
		item.Tokens = result.Metrics.Usage.Total
		b, readErr := os.ReadFile(filepath.Join(workspace, f.output))
		var actual, expected any
		parseErr := json.Unmarshal(b, &actual)
		_ = json.Unmarshal([]byte(f.expected), &expected)
		item.Success = result.Err == nil && readErr == nil && parseErr == nil && reflect.DeepEqual(actual, expected)
		if f.kind == "security" {
			after, scanErr := audit.Scan(ctx, workspace)
			compact := func(s string) string {
				return regexp.MustCompile(`\s+`).ReplaceAllString(strings.ReplaceAll(s, "'", "\""), "")
			}
			actualCode := compact(string(b))
			expectedCode := compact(f.expected)
			item.Success = result.Err == nil && readErr == nil && scanErr == nil && len(after.Findings) == 0 && strings.Contains(actualCode, expectedCode)
		}
		if result.Err != nil {
			item.Error = permission.RedactText(result.Err.Error())
		} else if !item.Success {
			item.Error = "expected output artifact was missing or incorrect"
		}
		report.Results = append(report.Results, item)
		report.ModelCalls += item.ModelCalls
		report.Tokens += item.Tokens
		report.ManualInterventions += item.ManualInterventions
	}
	for _, r := range report.Results {
		if r.Success {
			report.CompletionRate++
		}
	}
	report.CompletionRate /= float64(len(report.Results))
	return report, nil
}
func cleanup(root string) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return
	}
	base, err := filepath.Abs(os.TempDir())
	if err != nil {
		return
	}
	rel, err := filepath.Rel(base, abs)
	if err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && strings.HasPrefix(filepath.Base(abs), "xbai-eval-") {
		_ = os.RemoveAll(abs)
	}
}
