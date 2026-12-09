package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/llmpool"
	"lansu/llmrec"
	"lansu/sidequestion"
	"xbai/llm"
)

type stallingSQLConnector struct{}

func (stallingSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return stallingSQLConn{}, nil
}
func (stallingSQLConnector) Driver() driver.Driver { return nil }

type stallingSQLConn struct{}

func (stallingSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (stallingSQLConn) Close() error                        { return nil }
func (stallingSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("begin without context") }

func (stallingSQLConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stallingSQLConn) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func newStallingServerForTaskLLM(t *testing.T) *Server {
	t.Helper()
	raw := sql.OpenDB(stallingSQLConnector{})
	t.Cleanup(func() { _ = raw.Close() })
	return &Server{
		m: &Manager{
			pg:    &db.DB{DB: raw},
			tasks: map[string]*Task{},
		},
	}
}

func TestTaskLLMRuntimeRoutingAndFailoverHonorDBDeadline(t *testing.T) {
	prev := taskLLMDBTimeout
	taskLLMDBTimeout = 60 * time.Millisecond
	defer func() { taskLLMDBTimeout = prev }()

	srv := newStallingServerForTaskLLM(t)
	rt := &taskLLMRuntime{s: srv, taskID: "1", agentKey: "worker"}

	// 1. Stream() routing query (GetTaskContext) must abort at taskLLMDBTimeout.
	start := time.Now()
	_, err := collectTaskLLMStream(rt.Stream(context.Background(), llm.CompletionRequest{}))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stream() err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Stream() routing stalled on DB: %s", elapsed)
	}

	// 2. Caller cancellation shorter than taskLLMDBTimeout aborts immediately.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, _, _, err = rt.Complete(ctx, llm.CompletionRequest{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Complete() err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Complete() routing ignored caller deadline: %s", elapsed)
	}

	// 3. Failover exhaustion hook (BeginTx) honors taskLLMDBTimeout.
	hooks := rt.streamHooks(context.Background())
	start = time.Now()
	_, err = hooks.exhaust(taskLLMSelection{profileID: 9, revision: 1}, errors.New("insufficient_quota"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exhaust() err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("exhaust() failover stalled on DB: %s", elapsed)
	}

	// 4. Pinned worker cache-miss ProfileByIDContext honors taskLLMDBTimeout.
	pin := int64(42)
	pinned := &taskLLMRuntime{s: srv, taskID: "1", agentKey: "worker", pinProfileID: &pin}
	_, err = pinned.currentContext(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pinned currentContext() err = %v, want context.DeadlineExceeded", err)
	}
}

func TestHostProviderWrappersAndTaskRuntimeForwardRouteBudgets(t *testing.T) {
	prev := taskLLMDBTimeout
	taskLLMDBTimeout = 40 * time.Millisecond
	defer func() { taskLLMDBTimeout = prev }()

	baseCfg := agent.Config{
		Format:         llm.FormatOpenAI,
		Model:          "gpt-4o",
		BaseURL:        "http://127.0.0.1:1",
		APIKey:         "k1",
		ContextWindowK: 128,
		MaxTokens:      4096,
		Stream:         true,
	}
	baseProv, err := baseCfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var wrapped llm.RequestProvider = llmrec.Wrap(baseProv, nil, "gpt-4o", "primary", "", "", func() bool { return false })
	wrapped = sidequestion.Bind(wrapped, sidequestion.Model{Model: "gpt-4o", WindowTokens: 128000})

	rb, ok := wrapped.(llm.RouteBudgeter)
	if !ok {
		t.Fatal("wrapped llmrec + sidequestion provider must implement llm.RouteBudgeter")
	}
	gotWrapped := rb.RouteBudgets()
	if len(gotWrapped) != 1 || gotWrapped[0].Model != "gpt-4o" || gotWrapped[0].ContextWindowTokens != 128000 || gotWrapped[0].MaxTokens != 4096 {
		t.Fatalf("unexpected wrapped budgets: %+v", gotWrapped)
	}

	// Verify taskLLMRuntime falls back to global llmpool.Pool route budgets cleanly.
	pool := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "p1", Model: "gpt-4o", WindowTokens: 128000, MaxTokens: 4096, Prov: wrapped},
		{ID: 2, Name: "p2", Model: "gpt-4o-mini", WindowTokens: 32000, MaxTokens: 1024},
	}, llmpool.NewRegistry(nil, nil))
	srv := &Server{
		m:       &Manager{tasks: map[string]*Task{}},
		llmOn:   true,
		llmProv: pool,
		llmCfg:  baseCfg,
	}
	rt := &taskLLMRuntime{s: srv, taskID: "1", agentKey: "worker"}
	got := rt.RouteBudgets()
	if len(got) != 2 || got[0].ContextWindowTokens != 128000 || got[1].ContextWindowTokens != 32000 || got[1].MaxTokens != 1024 {
		t.Fatalf("unexpected taskLLMRuntime pool budgets: %+v", got)
	}
}
