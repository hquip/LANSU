package cliapp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentloop "xbai/harness"
	"xbai/llm"
	"xbai/review"
)

func TestRunFinalizationRequiresCompletedOrStepLimitedRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"completed", nil, true},
		{"step limited", agentloop.ErrMaxSteps, true},
		{"unavailable", &llm.HTTPFailure{Status: 503}, false},
		{"invalid output", agentloop.ErrIncompleteModelOutput, false},
		{"canceled", context.Canceled, false},
		{"deadline", context.DeadlineExceeded, false},
		{"canceled step limit", errors.Join(agentloop.ErrMaxSteps, context.Canceled), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := runReadyForFinalization(tc.err); got != tc.want {
				t.Fatalf("finalization eligibility for %v = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

type reviewFinalizationProvider struct {
	calls         int
	reviewerFails bool
}

func (p *reviewFinalizationProvider) Complete(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
	p.calls++
	if p.calls == 1 {
		return &llm.Turn{Content: "Completed fixture investigation."}, nil
	}
	if p.reviewerFails {
		return nil, llm.FinalModelFailure(&llm.HTTPFailure{Status: 503, Detail: "Service temporarily unavailable"})
	}
	return &llm.Turn{Content: `{"pass":false,"summary":"Actionable fixture finding.","findings":[{"severity":"high","issue":"Fixture requires repair","evidence":"main.go:1"}]}`}, nil
}

func TestCompletedSecurityRunFinalizesDespiteRequiredReviewFailure(t *testing.T) {
	for _, command := range []string{"pentest", "code-audit"} {
		for _, reviewerFails := range []bool{false, true} {
			name := command + "/findings"
			if reviewerFails {
				name = command + "/reviewer unavailable"
			}
			t.Run(name, func(t *testing.T) {
				workspace := t.TempDir()
				configPath := filepath.Join(workspace, "config.yaml")
				if err := os.WriteFile(configPath, []byte(`llm:
  enabled: true
  provider: openai
  model: completed-fixture
  stream: false
runtime:
  self_review: true
  review_required: true
  review_iterations: 1
  review_verify: false
memory:
  dir: ""
`), 0o600); err != nil {
					t.Fatal(err)
				}
				provider := &reviewFinalizationProvider{reviewerFails: reviewerFails}
				var out, errOut strings.Builder
				cmd := NewCommandWithHostOptions(strings.NewReader(""), &out, &errOut, nil, nil, HostRuntimeOptions{
					ModelProviderObserve: func(llm.Provider) llm.Provider { return provider },
				})
				cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--json", "--session", "session-completed-security", command, "inspect authorized fixture"})
				err := cmd.Execute()
				if reviewerFails {
					var status *llm.HTTPFailure
					if !errors.As(err, &status) || status.Status != 503 {
						t.Fatalf("required review failure lost: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
					}
				} else if !errors.Is(err, review.ErrUnresolvedFindings) {
					t.Fatalf("required finding failure lost: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
				}
				if provider.calls != 2 {
					t.Fatalf("model calls = %d, want main and reviewer", provider.calls)
				}
				var result map[string]json.RawMessage
				decoder := json.NewDecoder(strings.NewReader(out.String()))
				for decoder.More() {
					var event map[string]json.RawMessage
					if err := decoder.Decode(&event); err != nil {
						t.Fatal(err)
					}
					if string(event["type"]) == `"result"` {
						result = event
					}
				}
				var report struct{ JSON string }
				if command == "pentest" {
					var artifacts pentestRunArtifacts
					if err := json.Unmarshal(result["pentest"], &artifacts); err != nil {
						t.Fatalf("missing pentest finalization: %v\nstdout=%s", err, out.String())
					}
					if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete || len(artifacts.Gate.Issues) == 0 {
						t.Fatalf("required review skipped coverage gate: err=%v artifacts=%+v", err, artifacts)
					}
					report.JSON = artifacts.Report.JSON
				} else if err := json.Unmarshal(result["security_report"], &report); err != nil {
					t.Fatalf("missing code audit finalization: %v\nstdout=%s", err, out.String())
				}
				if report.JSON == "" {
					t.Fatalf("report path missing: %s", out.String())
				}
				if _, err := os.Stat(report.JSON); err != nil {
					t.Fatalf("completed security work not archived: %v", err)
				}
			})
		}
	}
}

type unavailableRunProvider struct {
	calls int
}

func (p *unavailableRunProvider) Complete(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
	p.calls++
	return nil, llm.FinalModelFailure(&llm.HTTPFailure{Status: 503, Detail: "Service temporarily unavailable"})
}

func TestFailedModelRunDoesNotCreateReviewOrSecurityFindings(t *testing.T) {
	for _, tc := range []struct {
		name           string
		command        string
		previousReview bool
	}{
		{name: "run", command: "run"},
		{name: "pentest", command: "pentest"},
		{name: "code-audit", command: "code-audit"},
		{name: "previous review", command: "run", previousReview: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			const sessionID = "session-unavailable-fixture"
			if tc.previousReview {
				reviewDir := filepath.Join(workspace, ".agent", "data", "reviews")
				if err := os.MkdirAll(reviewDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(reviewDir, sessionID+"-previous.json"), []byte(`{"pass":false,"summary":"previous turn finding"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			configPath := filepath.Join(workspace, "config.yaml")
			configBody := `llm:
  enabled: true
  provider: openai
  model: unavailable-fixture
  stream: false
runtime:
  self_review: true
  review_required: true
  review_iterations: 1
  review_verify: false
  telemetry: true
memory:
  dir: ""
`
			if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
				t.Fatal(err)
			}
			provider := &unavailableRunProvider{}
			var out, errOut strings.Builder
			cmd := NewCommandWithHostOptions(strings.NewReader(""), &out, &errOut, nil, nil, HostRuntimeOptions{
				ModelProviderObserve: func(llm.Provider) llm.Provider { return provider },
			})
			cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--json", "--session", sessionID, tc.command, "inspect authorized fixture"})
			err := cmd.Execute()
			var status *llm.HTTPFailure
			if !errors.As(err, &status) || status.Status != 503 {
				t.Fatalf("primary model failure was replaced: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
			}
			if provider.calls != 1 {
				t.Fatalf("failed model run invoked post-processing model: calls=%d", provider.calls)
			}
			var result map[string]json.RawMessage
			decoder := json.NewDecoder(strings.NewReader(out.String()))
			for decoder.More() {
				var event map[string]json.RawMessage
				if err := decoder.Decode(&event); err != nil {
					t.Fatal(err)
				}
				var kind string
				_ = json.Unmarshal(event["type"], &kind)
				if kind == "self_review" || kind == "self_review_result" || kind == "self_review_step" {
					t.Fatalf("failed run emitted a self-review event: %s", out.String())
				}
				if kind == "result" {
					result = event
				}
			}
			if result == nil || string(result["final"]) != `""` || !strings.Contains(string(result["error"]), "503") {
				t.Fatalf("failed run result did not preserve primary failure: %s", out.String())
			}
			for _, field := range []string{"self_review", "self_review_error", "pentest", "security_report"} {
				if _, present := result[field]; present {
					t.Fatalf("failed run generated %s: %s", field, out.String())
				}
			}
			for _, name := range []string{"reviews", "security"} {
				if name == "reviews" && tc.previousReview {
					entries, err := os.ReadDir(filepath.Join(workspace, ".agent", "data", name))
					if err != nil || len(entries) != 1 || entries[0].Name() != sessionID+"-previous.json" {
						t.Fatalf("failed run modified previous review artifacts: %v %v", entries, err)
					}
					continue
				}
				if _, err := os.Stat(filepath.Join(workspace, ".agent", "data", name)); !os.IsNotExist(err) {
					t.Fatalf("failed run created misleading %s artifacts: %v", name, err)
				}
			}
		})
	}
}
