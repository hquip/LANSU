package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/tool"
)

func TestActivityDispatcherDrainsCriticalRecordsBeyondOldHardLimit(t *testing.T) {
	var logs bytes.Buffer
	prior := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prior)

	entered, blocked := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(blocked) })
	defer release()
	var emitted []string
	d := newActivityDispatcher(func(a db.Activity) {
		if a.Summary == "blocker" {
			close(entered)
			<-blocked
		}
		emitted = append(emitted, a.Summary)
	})
	d.send(db.Activity{Kind: "text", Summary: "blocker"})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("emitter did not start")
	}

	wantEmitted := []string{"blocker"}
	const backlog = 3 * captureEmitQueueSize
	for i := 0; i < backlog; i++ {
		summary := fmt.Sprintf("result-%d", i)
		d.send(db.Activity{Kind: "result", Summary: summary})
		wantEmitted = append(wantEmitted, summary)
	}
	d.send(db.Activity{Kind: "progress", IsError: true, Summary: "critical progress error"})
	d.send(db.Activity{Kind: "progress", Summary: "discardable progress"})
	d.send(db.Activity{Kind: "text", Summary: "discardable text", Detail: "not for the operational log"})
	d.send(db.Activity{Kind: "approval", Summary: "approval"})
	wantEmitted = append(wantEmitted, "critical progress error", "approval")

	release()
	d.closeAndDrain()
	select {
	case <-d.done:
	default:
		t.Fatal("emitter did not finish draining")
	}
	log.SetOutput(prior)
	if !slices.Equal(emitted, wantEmitted) {
		t.Fatalf("expected %d events in original order, got %d", len(wantEmitted), len(emitted))
	}
	if d.droppedTransient != 1 || d.droppedNormal != 1 || d.droppedCritical != 0 {
		t.Fatalf("wrong drop counters: transient=%d normal=%d critical=%d", d.droppedTransient, d.droppedNormal, d.droppedCritical)
	}
	got := logs.String()
	for _, want := range []string{
		fmt.Sprintf(`kind="text" reason=queue_full depth=%d dropped=1`, backlog+1),
		"合并/丢弃临时进度 1，丢弃普通活动 1，丢弃关键活动 0",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "not for the operational log") {
		t.Fatal("activity detail leaked into the operational log")
	}
}

func TestCaptureRunDoesNotBlockModelCallOnStalledProgressEmit(t *testing.T) {
	progressEntered := make(chan struct{})
	releaseEmit := make(chan struct{})
	modelCalled := make(chan struct{})
	var once sync.Once

	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		close(modelCalled)
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}}

	var mu sync.Mutex
	var got []db.Activity
	done := make(chan error, 1)
	go func() {
		text, _, err := captureRun(context.Background(), session.Options{
			Provider:               provider,
			MaxTurns:               1,
			DisableBackgroundTasks: true,
		}, "hello", func(a db.Activity) {
			if a.Kind == "progress" {
				once.Do(func() { close(progressEntered) })
				<-releaseEmit
			}
			mu.Lock()
			got = append(got, a)
			mu.Unlock()
		})
		if err == nil && text != "ok" {
			t.Errorf("unexpected text=%q", text)
		}
		done <- err
	}()

	select {
	case <-progressEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pre-model progress emit")
	}
	// While progress emit is STILL blocked (simulating stalled PostgreSQL), the
	// model request MUST fire immediately.
	select {
	case <-modelCalled:
	case <-time.After(500 * time.Millisecond):
		close(releaseEmit)
		t.Fatal("model call was blocked by stalled progress activity emit")
	}
	close(releaseEmit)
	if err := <-done; err != nil {
		t.Fatalf("captureRun failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	hasResult := false
	for _, a := range got {
		if a.Kind == "result" {
			hasResult = true
		}
	}
	if !hasResult {
		t.Fatalf("expected result activity to drain after emit unblocked, got %+v", got)
	}
}

func TestCaptureRunExitsWhenEmitRemainsWedged(t *testing.T) {
	prev := captureEmitDrainTimeout
	captureEmitDrainTimeout = 80 * time.Millisecond
	defer func() { captureEmitDrainTimeout = prev }()

	releaseEmit := make(chan struct{})
	defer close(releaseEmit)

	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "fast"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}}

	start := time.Now()
	text, _, err := captureRun(context.Background(), session.Options{
		Provider:               provider,
		MaxTurns:               1,
		DisableBackgroundTasks: true,
	}, "hi", func(db.Activity) {
		<-releaseEmit
	})
	elapsed := time.Since(start)
	if err != nil || text != "fast" {
		t.Fatalf("text=%q err=%v", text, err)
	}
	if elapsed > time.Second {
		t.Fatalf("captureRun hung waiting for wedged emit: elapsed=%s", elapsed)
	}
}

func TestCaptureRunObserverRunsSynchronouslyWhileEmitBlocks(t *testing.T) {
	releaseEmit := make(chan struct{})
	var sawToolResult atomic.Bool
	var turn atomic.Int32

	echo := tool.Define(tool.Definition{
		Name:   "echo",
		Schema: map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("pong"), nil
		},
	})
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		if turn.Add(1) == 1 {
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "echo"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		if !sawToolResult.Load() {
			t.Error("synchronous observer did not see tool_result before turn 2 model call")
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}}

	s := session.NewSession(session.Options{
		Provider:               provider,
		Tools:                  []tool.Tool{echo},
		PermissionMode:         permission.ModeTrusted,
		MaxTurns:               3,
		DisableBackgroundTasks: true,
	})
	defer s.Close()

	prev := captureEmitDrainTimeout
	captureEmitDrainTimeout = 100 * time.Millisecond
	defer func() { captureEmitDrainTimeout = prev }()

	_, _, err := captureRunSessionWithObserver(context.Background(), s, "go", func(a db.Activity) {
		if a.Kind == "tool_result" && a.ToolUseID == "t1" {
			sawToolResult.Store(true)
		}
	}, func(db.Activity) {
		<-releaseEmit
	})
	close(releaseEmit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !sawToolResult.Load() {
		t.Fatal("observer never observed tool_result")
	}
}

func TestConfigNewProviderExposesRouteBudgets(t *testing.T) {
	cfg := Config{
		Format:         llm.FormatOpenAI,
		Model:          "gpt-4o-mini",
		BaseURL:        "http://127.0.0.1:1",
		APIKey:         "k",
		ContextWindowK: 64,
		MaxTokens:      2048,
		Stream:         true,
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}
	rb, ok := prov.(llm.RouteBudgeter)
	if !ok {
		t.Fatal("provider built by Config.NewProvider must implement llm.RouteBudgeter")
	}
	budgets := rb.RouteBudgets()
	if len(budgets) != 1 || budgets[0].Model != "gpt-4o-mini" || budgets[0].ContextWindowTokens != 64000 || budgets[0].MaxTokens != 2048 {
		t.Fatalf("unexpected budgets: %+v", budgets)
	}
}

func TestActivityDispatcherDrainTimeoutShedsNonCriticalAheadOfCritical(t *testing.T) {
	prev := captureEmitDrainTimeout
	captureEmitDrainTimeout = 40 * time.Millisecond
	defer func() { captureEmitDrainTimeout = prev }()

	entered := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var emitted []string
	d := newActivityDispatcher(func(a db.Activity) {
		if a.Summary == "blocker" {
			close(entered)
			<-release
		}
		mu.Lock()
		emitted = append(emitted, a.Summary)
		mu.Unlock()
	})
	d.send(db.Activity{Kind: "text", Summary: "blocker"})
	<-entered

	d.send(db.Activity{Kind: "progress", Summary: "stale-progress"})
	d.send(db.Activity{Kind: "text", Summary: "stale-text"})
	d.send(db.Activity{Kind: "result", Summary: "final-result"})
	d.send(db.Activity{Kind: "approval", Summary: "final-approval"})

	// Drain hits timeout -> sheds stale-progress and stale-text so critical items flush next.
	d.closeAndDrain()
	close(release)
	select {
	case <-d.done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not finish after release")
	}

	mu.Lock()
	got := append([]string(nil), emitted...)
	mu.Unlock()
	want := []string{"blocker", "final-result", "final-approval"}
	if !slices.Equal(got, want) {
		t.Fatalf("expected non-critical backlog shed on timeout: got=%v want=%v", got, want)
	}
}

func TestCaptureRunStreamsThinkingProgressDuringLongReasoning(t *testing.T) {
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "step 1 analyzing target "}, nil) {
			return
		}
		time.Sleep(streamPartialInterval + 40*time.Millisecond)
		if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "step 2 drafting plan"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "final answer"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}}
	var mu sync.Mutex
	var progressSummaries []string
	text, _, err := captureRun(context.Background(), session.Options{
		Provider:               provider,
		MaxTurns:               1,
		DisableBackgroundTasks: true,
	}, "hi", func(a db.Activity) {
		if a.Kind == "progress" {
			mu.Lock()
			progressSummaries = append(progressSummaries, a.Summary)
			mu.Unlock()
		}
	})
	if err != nil {
		t.Fatalf("captureRun failed: %v", err)
	}
	if text != "final answer" {
		t.Fatalf("unexpected text: %q", text)
	}
	mu.Lock()
	defer mu.Unlock()
	sawThinkingProgress := false
	for _, s := range progressSummaries {
		if strings.HasPrefix(s, "思考中（") {
			sawThinkingProgress = true
			break
		}
	}
	if !sawThinkingProgress {
		t.Fatalf("expected live thinking progress update, got %v", progressSummaries)
	}
}
