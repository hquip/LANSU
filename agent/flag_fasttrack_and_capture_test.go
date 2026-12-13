package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"

	"lansu/db"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	actool "xbai/tool"
)

func TestIsFlagChallengeTask(t *testing.T) {
	positives := []string{
		"TSecBench d-01 对象存储匿名访问获取敏感凭据并提交 flag",
		"调用 /api/challenges/submit 校验并确认返回 correct=true",
		"读取目标上的 flag{abc123}",
		"请在靶场中获取 flag 并回传",
		"CTF Web 题目：找到 admin flag",
	}
	for _, s := range positives {
		if !IsFlagChallengeTask(s) {
			t.Errorf("expected IsFlagChallengeTask(%q) = true", s)
		}
	}

	negatives := []string{
		"",
		"对 https://app.example.com 进行常规 SRC 渗透测试，提交高危漏洞报告",
		"检查登录接口 feature flag 开关配置",
		"curl 命令需要加 --flag 参数测试",
	}
	for _, s := range negatives {
		if IsFlagChallengeTask(s) {
			t.Errorf("expected IsFlagChallengeTask(%q) = false", s)
		}
	}

	if d := FlagFastTrackWorkerDirective(); !strings.Contains(d, "record_fact") || !strings.Contains(d, "report_finding") {
		t.Fatalf("unexpected worker fast-track directive: %q", d)
	}
	if d := FlagFastTrackPlannerDirective(); !strings.Contains(d, "prove_goal") || !strings.Contains(d, "correct=true") {
		t.Fatalf("unexpected planner fast-track directive: %q", d)
	}
	if !ShouldUseFlagFastTrack("TSecBench d-01", "提交到 /api/challenges/submit 返回 correct=true") {
		t.Fatal("expected ShouldUseFlagFastTrack=true for TSecBench task")
	}
	if ShouldUseFlagFastTrack("SRC 红线模式：TSecBench d-01", "获取 flag") {
		t.Fatal("expected ShouldUseFlagFastTrack=false when explicit SRC mode is active")
	}
	if ShouldUseFlagFastTrack("TSecBench d-01 获取 flag", "同时必须生成漏洞报告并导出docx") {
		t.Fatal("expected ShouldUseFlagFastTrack=false when operator explicitly requests formal vulnerability report")
	}

	dummyVal := actool.Define(actool.Definition{
		Name:   "submit_finding_validation",
		Schema: map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	dummyFact := actool.Define(actool.Definition{
		Name:   "record_fact",
		Schema: map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	kept, def := dropToolsByName(
		[]actool.Tool{dummyVal, dummyFact},
		DeferredInfo{
			FindingGuidance: "must call submit_finding_validation",
			Deferred:        []string{"submit_finding_validation", "kb_search"},
			GlobalNames:     []string{"submit_finding_validation", "kb_search"},
		},
		"submit_finding_validation",
	)
	if len(kept) != 1 || kept[0].Spec().Name != "record_fact" {
		t.Fatalf("expected submit_finding_validation dropped, kept=%d", len(kept))
	}
	if def.FindingGuidance != "" || len(def.Deferred) != 1 || len(def.GlobalNames) != 1 {
		t.Fatalf("expected submit_finding_validation metadata stripped, got %+v", def)
	}
}

func TestAutoChatSystemIncludesOrchestrationDiscipline(t *testing.T) {
	sys := chatSystem("auto", t.TempDir(), t.TempDir())
	for _, want := range []string{
		"【Auto 调度纪律（高优先）】",
		"合并成单次委派脚本",
		"严禁对已排队或待执行的任务调用 stop_agent_task",
	} {
		if !strings.Contains(sys, want) {
			t.Fatalf("chatSystem(auto) missing %q", want)
		}
	}
}

type scriptedProvider struct {
	fn func(ctx context.Context, call int) (llm.ChatMessage, string, error)
	n  int
}

func (p *scriptedProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	p.n++
	msg, stop, err := p.fn(ctx, p.n)
	return msg, stop, llm.TokenUsage{}, err
}

func (p *scriptedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, _, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, part := range llm.Parts(msg) {
			switch part.Type {
			case llm.BlockText:
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: part.Text}, nil) {
					return
				}
			case llm.BlockToolUse:
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: part.ID, ToolName: part.Name}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(part.Input)}, nil) {
					return
				}
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil)
	}
}

func TestCaptureRunUsesTerminalDiagnosticsOnBudgetExhaustionAndModelError(t *testing.T) {
	noop := actool.Define(actool.Definition{
		Name:        "noop_tool",
		Description: "noop",
		Schema:      map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})

	t.Run("max_turns_without_settlement_emits_diagnostic_not_stale_text", func(t *testing.T) {
		prov := &scriptedProvider{fn: func(_ context.Context, call int) (llm.ChatMessage, string, error) {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{
				llm.TextBlock("stale pre-tool narration"),
				{Type: llm.BlockToolUse, ID: "t1", Name: "noop_tool", Input: json.RawMessage(`{}`)},
			}), "tool_use", nil
		}}
		var acts []db.Activity
		_, reason, err := captureRun(t.Context(), session.Options{
			Provider:               prov,
			NonStreaming:           true,
			Tools:                  []actool.Tool{noop},
			PermissionMode:         permission.ModeTrusted,
			MaxTurns:               1,
			DisableBackgroundTasks: true,
			WorkingDir:             t.TempDir(),
		}, "go", func(a db.Activity) { acts = append(acts, a) })
		if err != nil || reason != session.ReasonMaxTurns {
			t.Fatalf("unexpected reason=%q err=%v", reason, err)
		}
		var res *db.Activity
		for i := range acts {
			if acts[i].Kind == "result" {
				res = &acts[i]
			}
		}
		if res == nil || !res.IsError {
			t.Fatalf("expected IsError=true result activity on empty-settlement max_turns, got %+v", res)
		}
		if strings.Contains(res.Summary, "stale pre-tool narration") || !strings.Contains(res.Summary, "达到运行预算上限(max_turns)") {
			t.Fatalf("expected budget-exhaustion diagnostic summary, got %q", res.Summary)
		}
	})

	t.Run("max_turns_after_failing_last_tool_surfaces_real_blocker_and_is_error", func(t *testing.T) {
		failing := actool.Define(actool.Definition{
			Name:        "sandbox_exec",
			Description: "failing tool",
			Schema:      map[string]any{"type": "object"},
			Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
				return actool.Errorf("sandbox: command exceeded foreground timeout"), nil
			},
		})
		prov := &scriptedProvider{fn: func(_ context.Context, _ int) (llm.ChatMessage, string, error) {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{
				llm.TextBlock("stale pre-tool narration"),
				{Type: llm.BlockToolUse, ID: "t1", Name: "sandbox_exec", Input: json.RawMessage(`{}`)},
			}), "tool_use", nil
		}}
		var acts []db.Activity
		_, reason, err := captureRun(t.Context(), session.Options{
			Provider:               prov,
			NonStreaming:           true,
			Tools:                  []actool.Tool{failing},
			PermissionMode:         permission.ModeTrusted,
			MaxTurns:               1,
			DisableBackgroundTasks: true,
			WorkingDir:             t.TempDir(),
		}, "go", func(a db.Activity) { acts = append(acts, a) })
		if err != nil || reason != session.ReasonMaxTurns {
			t.Fatalf("unexpected reason=%q err=%v", reason, err)
		}
		var res *db.Activity
		for i := range acts {
			if acts[i].Kind == "result" {
				res = &acts[i]
			}
		}
		if res == nil || !res.IsError {
			t.Fatalf("expected IsError=true result activity, got %+v", res)
		}
		if strings.Contains(res.Summary, "stale pre-tool narration") ||
			!strings.Contains(res.Summary, "sandbox_exec") ||
			!strings.Contains(res.Summary, "command exceeded foreground timeout") ||
			!strings.Contains(res.Detail, "执行报错") {
			t.Fatalf("expected real last-tool error in summary/detail, got summary=%q detail=%q", res.Summary, res.Detail)
		}
	})

	t.Run("model_error_emits_error_diagnostics_not_stale_text", func(t *testing.T) {
		prov := &scriptedProvider{fn: func(_ context.Context, call int) (llm.ChatMessage, string, error) {
			if call == 1 {
				return llm.FromContent(llm.RoleAssistant, []llm.Part{
					llm.TextBlock("stale pre-tool narration"),
					{Type: llm.BlockToolUse, ID: "t1", Name: "noop_tool", Input: json.RawMessage(`{}`)},
				}), "tool_use", nil
			}
			return llm.ChatMessage{}, "", errors.New("upstream stream idle timeout")
		}}
		var acts []db.Activity
		_, reason, err := captureRun(t.Context(), session.Options{
			Provider:               prov,
			NonStreaming:           true,
			Tools:                  []actool.Tool{noop},
			PermissionMode:         permission.ModeTrusted,
			MaxTurns:               3,
			DisableBackgroundTasks: true,
			WorkingDir:             t.TempDir(),
		}, "go", func(a db.Activity) { acts = append(acts, a) })
		if err == nil || reason != session.ReasonModelError {
			t.Fatalf("expected ReasonModelError with err, got reason=%q err=%v", reason, err)
		}
		var res *db.Activity
		for i := range acts {
			if acts[i].Kind == "result" {
				res = &acts[i]
			}
		}
		if res == nil || !res.IsError {
			t.Fatalf("expected error result activity, got %+v", res)
		}
		if !strings.Contains(res.Detail, "upstream stream idle timeout") || !strings.Contains(res.Summary, "model_error") {
			t.Fatalf("expected model_error diagnostic in result, got summary=%q detail=%q", res.Summary, res.Detail)
		}
	})
}
