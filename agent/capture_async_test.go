package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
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

func TestActivityDispatcherReportsEveryCriticalOverflowDrop(t *testing.T) {
	var logs bytes.Buffer
	prior := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prior)

	d := &activityDispatcher{notify: make(chan struct{}, 1)}
	for i := 0; i < maxCriticalOverflow-1; i++ {
		d.send(db.Activity{Kind: "result"})
	}
	d.send(db.Activity{Kind: "progress", IsError: true})
	d.send(db.Activity{Kind: "progress"})
	d.send(db.Activity{Kind: "text"})
	d.send(db.Activity{Kind: "approval", Detail: "not for the operational log"})
	d.send(db.Activity{Kind: "result"})

	log.SetOutput(prior)
	if len(d.items) != maxCriticalOverflow || !d.items[len(d.items)-1].IsError {
		t.Fatal("critical records should use reserved overflow and must not be evicted")
	}
	if d.droppedTransient != 1 || d.droppedNormal != 1 || d.droppedCritical != 2 {
		t.Fatalf("wrong drop counters: transient=%d normal=%d critical=%d", d.droppedTransient, d.droppedNormal, d.droppedCritical)
	}
	got := logs.String()
	for _, want := range []string{
		fmt.Sprintf(`kind="text" reason=queue_full depth=%d dropped=1`, maxCriticalOverflow),
		fmt.Sprintf(`kind="approval" reason=queue_full depth=%d dropped=1`, maxCriticalOverflow),
		fmt.Sprintf(`kind="result" reason=queue_full depth=%d dropped=2`, maxCriticalOverflow),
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
