package dispatch

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"xbai/config"
	"xbai/llm"
)

func TestNestedWaitYieldsSingleAgentSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := New(Limits{Agents: 1, Models: 1}, t.TempDir())
	ctx = WithRuntime(ctx, r)
	ctx, root, e := r.Enter(ctx, "root", "", "root", "controller", "")
	if e != nil {
		t.Fatal(e)
	}
	defer root.End(nil)
	e = Suspend(ctx, func() error {
		childCtx, child, e := r.Enter(ctx, "child", "root", "child", "worker", "")
		if e != nil {
			return e
		}
		defer child.End(nil)
		return Suspend(childCtx, func() error {
			_, grandchild, e := r.Enter(childCtx, "grandchild", "child", "grandchild", "worker", "")
			if e != nil {
				return e
			}
			grandchild.End(nil)
			return nil
		})
	})
	if e != nil {
		t.Fatal(e)
	}
	if s := Snapshot(ctx); s.PeakAgents != 1 || s.Nodes != 3 {
		t.Fatalf("nested pool exceeded cap %+v", s)
	}
}
func TestTargetedCancellationAndStaleRequestGeneration(t *testing.T) {
	r := New(Limits{Agents: 3}, t.TempDir())
	ctx := WithRuntime(context.Background(), r)
	ctx, root, e := r.Enter(ctx, "root", "", "root", "controller", "")
	if e != nil {
		t.Fatal(e)
	}
	defer root.End(nil)
	childCtx, child, e := r.Enter(ctx, "child", "root", "child", "worker", "")
	if e != nil {
		t.Fatal(e)
	}
	siblingCtx, sibling, e := r.Enter(ctx, "sibling", "root", "sibling", "worker", "")
	if e != nil {
		t.Fatal(e)
	}
	defer sibling.End(nil)
	external := &Registry{Root: r.Registry.Root}
	if e = external.Cancel("child"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-childCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("cancel marker not observed")
	}
	if siblingCtx.Err() != nil || ctx.Err() != nil {
		t.Fatal("target cancellation propagated to unrelated agents")
	}
	child.End(context.Canceled)
	reused, reusedLease, e := r.Enter(ctx, "child", "root", "reused in tree", "worker", "")
	if e != nil {
		t.Fatal(e)
	}
	time.Sleep(180 * time.Millisecond)
	if reused.Err() != nil {
		t.Fatal("old cancellation request affected same-runtime reuse")
	}
	reusedLease.End(nil)
	r2 := New(Limits{}, r.Registry.Root)
	next, nextLease, e := r2.Enter(WithRuntime(context.Background(), r2), "child", "", "resumed", "worker", "")
	if e != nil {
		t.Fatal(e)
	}
	defer nextLease.End(nil)
	time.Sleep(180 * time.Millisecond)
	if next.Err() != nil {
		t.Fatal("stale cancellation request cancelled a new generation")
	}
}
func TestGlobalModelAndEndpointAdmission(t *testing.T) {
	var active, peak atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		v := active.Add(1)
		for {
			old := peak.Load()
			if v <= old || peak.CompareAndSwap(old, v) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		active.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`)
	}))
	defer srv.Close()
	r := New(Limits{Models: 2, PerEndpoint: 1}, "")
	ctx := WithRuntime(context.Background(), r)
	provider := llm.NewProvider(config.LLMConfig{Provider: "openai_compatible", Model: "fixture", BaseURL: srv.URL, MaxTokens: 10})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			callCtx, release, e := Model(ctx)
			if e != nil {
				t.Error(e)
				return
			}
			defer release()
			if _, e = provider.Complete(callCtx, []llm.ChatMessage{{Role: "user", Content: "fixture"}}, nil); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if peak.Load() != 1 || Snapshot(ctx).PeakModels != 2 {
		t.Fatalf("admission broken http=%d resources=%+v", peak.Load(), Snapshot(ctx))
	}
}

func TestAgentRegistrationLeaseProtectsActiveMetadata(t *testing.T) {
	root := t.TempDir()
	one := New(Limits{}, root)
	ctx, lease, e := one.Enter(WithRuntime(context.Background(), one), "same", "", "one", "controller", "")
	if e != nil {
		t.Fatal(e)
	}
	defer lease.End(nil)
	before, _ := one.Registry.Get("same")
	two := New(Limits{}, root)
	if _, _, e = two.Enter(WithRuntime(context.Background(), two), "same", "", "two", "controller", ""); e == nil {
		t.Fatal("second runtime overwrote a live agent identity")
	}
	external := &Registry{Root: root}
	after, e := external.Get("same")
	if e != nil || after.Generation != before.Generation {
		t.Fatal("live metadata changed after failed registration")
	}
	if e = external.Cancel("same"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("active agent cancellation lost after registration race")
	}
}

func TestContinuousAdmissionReusesCompletedNodeBudget(t *testing.T) {
	r := New(Limits{Agents: 1, MaxNodes: 1, Continuous: true}, "")
	ctx := WithRuntime(context.Background(), r)
	for i := 0; i < 100; i++ {
		_, lease, err := r.Enter(ctx, "resumed-session", "", "session", "host", "")
		if err != nil {
			t.Fatalf("admission %d: %v", i, err)
		}
		if _, _, err := r.Enter(ctx, "other", "", "other", "host", ""); err == nil {
			t.Fatal("outstanding node limit bypassed")
		}
		lease.End(nil)
		lease.End(nil)
	}
	if s := Snapshot(ctx); s.Nodes != 100 || s.ActiveAgents != 0 || s.PeakAgents != 1 {
		t.Fatalf("stats=%+v", s)
	}
}
