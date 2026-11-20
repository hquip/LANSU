package operation

import (
	"errors"
	"testing"
	"xbai/llm"
)

func TestCommittedResultReplayAndUncertainReconciliation(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	if _, e, replay := s.Begin("session", "c", "write", `{"path":"a"}`, "scope"); e != nil || replay {
		t.Fatal(e)
	}
	restarted := &Store{Root: s.Root}
	if _, e, _ := restarted.Begin("session", "c", "write", `{"path":"a"}`, "scope"); !errors.Is(e, ErrUncertain) {
		t.Fatal("in-flight side effect replayed")
	}
	if e := s.Finish("session", "c", "observed", nil); e != nil {
		t.Fatal(e)
	}
	out, e, replay := restarted.Begin("session", "c", "write", `{"path":"a"}`, "scope")
	if e != nil || !replay || out != "observed" {
		t.Fatal("committed result lost")
	}
	if _, e, _ := s.Begin("session", "c", "write", `{"path":"b"}`, "scope"); e == nil {
		t.Fatal("call identity reused for different action")
	}
	s.Begin("session", "next", "exec", `{}`, "scope")
	s.Finish("session", "next", "", errors.New("connection interrupted"))
	if !s.Pending() {
		t.Fatal("ambiguous failure was treated as safe")
	}
	if e = s.Reconcile("session", "next", "not-executed", ""); e != nil {
		t.Fatal(e)
	}
	if _, e, _ = s.Begin("session", "next", "exec", `{}`, "scope"); e != nil {
		t.Fatal(e)
	}
}
func TestRecoverPendingAssistantExchange(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	scope := map[string]string{"domain": "fixture"}
	s.Begin("s", "c", "write", `{}`, ScopeDigest(scope))
	s.Finish("s", "c", "saved", nil)
	m := []llm.ChatMessage{{Role: "user", Content: "goal"}, {Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "c", Name: "write", Arguments: `{}`}}}}
	recovered, e := s.RecoverMessages("s", m, scope)
	if e != nil || len(recovered) != 3 || recovered[2].Content != "saved" {
		t.Fatal("committed tool result not reconstructed")
	}
	m[1].ToolCalls[0].ID = "missing"
	if _, e = s.RecoverMessages("s", m, scope); !errors.Is(e, ErrUncertain) {
		t.Fatal("missing operation was assumed unexecuted")
	}
}
