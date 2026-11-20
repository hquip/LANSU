package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lansu/claudesdk"
)

func TestClaudeSDKExecutorConfigPersistsAndRejectsInvalidRoles(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	root := t.TempDir()
	s := New(context.Background(), m, root, m.dir, root)
	defer func() { _ = m.Close(); s.Close() }()
	a, err := m.pg.CreateAgent("sdk_config_fixture", "SDK config fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteAgent(a.Key)
	if a.Executor != "native" {
		t.Fatalf("new agent default=%q", a.Executor)
	}
	stub := filepath.Join(root, "dependency")
	if err = os.WriteFile(stub, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(claudesdk.ConfigPath(m.dir)), 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(claudesdk.Config{Node: stub, SDKEntry: stub})
	if err = os.WriteFile(claudesdk.ConfigPath(m.dir), raw, 0600); err != nil {
		t.Fatal(err)
	}
	put := func(key, body string) int {
		r := httptest.NewRequest("PUT", "/", strings.NewReader(body))
		r.SetPathValue("key", key)
		w := httptest.NewRecorder()
		s.pgSaveAgentConfig(w, r)
		return w.Code
	}
	if code := put(a.Key, `{"executor":"claude_sdk","max_turns":12}`); code != 200 {
		t.Fatalf("SDK selection=%d", code)
	}
	saved, err := m.pg.GetAgentByKey(a.Key)
	if err != nil || saved.Executor != "claude_sdk" {
		t.Fatalf("SDK config lost: %+v %v", saved, err)
	}
	if code := put(a.Key, `{"run_seconds":900}`); code != 200 {
		t.Fatal(code)
	}
	saved, _ = m.pg.GetAgentByKey(a.Key)
	if saved.Executor != "claude_sdk" {
		t.Fatal("partial update reset executor")
	}
	if code := put(a.Key, `{"executor":"unknown","max_turns":99}`); code != 400 {
		t.Fatal("unknown executor accepted")
	}
	saved, _ = m.pg.GetAgentByKey(a.Key)
	if saved.MaxTurns != 12 {
		t.Fatal("invalid executor request partially updated role")
	}
	if code := put("worker", `{"executor":"claude_sdk"}`); code != 400 {
		t.Fatal("task worker accepted chat-only executor")
	}
	if code := put(a.Key, `{"executor":"native"}`); code != 200 {
		t.Fatal(code)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.SetPathValue("key", a.Key)
	w := httptest.NewRecorder()
	s.pgGetAgent(w, r)
	var out struct {
		Agent struct {
			Executor string `json:"executor"`
		} `json:"agent"`
	}
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Agent.Executor != "native" {
		t.Fatal("executor missing from role DTO")
	}
}
