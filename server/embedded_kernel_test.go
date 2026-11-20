package server

import (
	"context"
	"encoding/json"
	"lansu/db"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"xbai/dispatch"
	session "xbai/session"
)

func TestEmbeddedKernelDiagnostic(t *testing.T) {
	recorder := httptest.NewRecorder()
	(&Server{}).agentRuntime(recorder, httptest.NewRequest("GET", "/api/agent-runtime", nil))
	var value map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if value["agent_backend"] != session.NativeBackend || value["agent_source"] != "embedded:kernel" {
		t.Fatalf("diagnostic=%v", value)
	}
}
func TestTaskSessionsShareContinuousNativeAdmission(t *testing.T) {
	e := &Engine{runtimes: map[string]*taskRuntime{}}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := e.registerTaskRoutines(parent, "task", 3)
	second := e.registerTaskRoutines(parent, "task", 1)
	defer first.wg.Done()
	defer first.wg.Done()
	defer first.wg.Done()
	defer second.wg.Done()
	runtime := dispatch.FromContext(first.ctx)
	if first != second || runtime == nil || runtime != dispatch.FromContext(second.ctx) || !runtime.Limits.Continuous || runtime.Limits.Agents != 3 {
		t.Fatal("task sessions do not share native admission")
	}
}

func TestEmbeddedKernelDiagnosticRequiresAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name             string
		gate, jwt, basic bool
		want             int
	}{
		{name: "anonymous", want: 401}, {name: "jwt", jwt: true, want: 200},
		{name: "basic only", gate: true, basic: true, want: 401},
		{name: "gate missing", gate: true, jwt: true, want: 401},
		{name: "both", gate: true, jwt: true, basic: true, want: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := basicAuthTestServer(t)
			if tc.gate {
				saveBasicAuthForTest(s, `{"enabled":true,"username":"entry","password":"test-pass"}`)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/agent-runtime", nil)
			if tc.basic {
				req.SetBasicAuth("entry", "test-pass")
			}
			if tc.jwt {
				token, err := signJWT(s.jwtKey)
				if err != nil {
					t.Fatal(err)
				}
				if tc.basic {
					req.AddCookie(&http.Cookie{Name: "lansu_token", Value: token})
				} else {
					req.Header.Set("Authorization", "Bearer "+token)
				}
			}
			recorder := httptest.NewRecorder()
			s.Handler().ServeHTTP(recorder, req)
			if recorder.Code != tc.want {
				t.Fatalf("status=%d want=%d", recorder.Code, tc.want)
			}
			var body map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if tc.want != 200 && body["agent_backend"] != nil {
				t.Fatal("unauthorized backend disclosure")
			}
		})
	}
}

func TestNativeSessionCancellationIsGenerationBound(t *testing.T) {
	s, _ := basicAuthTestServer(t)
	runtime := dispatch.New(dispatch.Limits{Agents: 1}, "")
	ctx, lease, err := runtime.Enter(context.Background(), "session", "", "session", "host", "")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.End(nil)
	s.nativeSessions.Store("session", nativeSessionReference{runtime: runtime, seen: time.Now()})
	record, _ := runtime.Registry.Get("session")
	token, _ := signJWT(s.jwtKey)
	for _, tc := range []struct {
		generation string
		status     int
	}{{"stale", 409}, {record.Generation, 200}} {
		req := httptest.NewRequest("POST", "/api/agent-runtime/sessions/session/cancel", strings.NewReader(`{"generation":"`+tc.generation+`"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		s.Handler().ServeHTTP(response, req)
		if response.Code != tc.status {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if tc.status == 409 && ctx.Err() != nil {
			t.Fatal("stale cancellation killed current run")
		}
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("cancellation not delivered")
	}
}
func TestRuntimeSettingsRejectInvalidBeforePersisting(t *testing.T) {
	s, _ := basicAuthTestServer(t)
	token, _ := signJWT(s.jwtKey)
	req := httptest.NewRequest("PUT", "/api/agent-runtime/settings", strings.NewReader(`{"max_depth":99}`))
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, req)
	if response.Code != 400 {
		t.Fatalf("invalid runtime accepted: %d %s", response.Code, response.Body.String())
	}
}
func TestManagerShutdownDrainsRegisteredTaskOwners(t *testing.T) {
	m := &Manager{}
	e := NewEngine(nil)
	rt := e.registerTaskRoutines(context.Background(), "shutdown", 1)
	done := make(chan struct{})
	runTaskRoutine(rt, func(ctx context.Context) { <-ctx.Done(); close(done) })
	m.OnShutdown(e.Shutdown)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m.Close()
	select {
	case <-done:
	default:
		t.Fatal("manager closed before task owner drained")
	}
	if !e.stopped.Load() {
		t.Fatal("shutdown left task admission open")
	}
}

func TestRuntimeSettingsAndGeminiProfilePersist(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skip("requires isolated test database")
	}
	t.Cleanup(func() { m.Close() })
	s, _ := basicAuthTestServer(t)
	s.m = m
	old, had, err := m.pg.GetSetting(nativeRuntimeSetting)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = m.pg.SetSetting(nativeRuntimeSetting, old)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, nativeRuntimeSetting)
		}
	})
	cfg := session.DefaultRuntimeOptions()
	cfg.MaxDepth = 3
	cfg.Subagents = false
	body, _ := json.Marshal(cfg)
	token, _ := signJWT(s.jwtKey)
	req := httptest.NewRequest("PUT", "/api/agent-runtime/settings", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, req)
	if response.Code != 200 {
		t.Fatalf("save status=%d: %s", response.Code, response.Body.String())
	}
	reloaded, err := s.resolveAgentRuntime(context.Background())
	if err != nil || reloaded.MaxDepth != 3 || reloaded.Subagents {
		t.Fatalf("runtime not persisted: %+v %v", reloaded, err)
	}
	profile := &db.LLMProfile{Name: "native-gemini-integration", Format: "gemini", Model: "gemini-test", APIKey: "test-key", Streaming: true}
	id, err := m.pg.SaveProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	saved, err := m.pg.ProfileByID(id)
	if err != nil || saved == nil || saved.Format != "gemini" {
		t.Fatalf("Gemini profile not persisted: %v", err)
	}
}

func TestNativeContextSettingPrefersNewKeyAndReadsLegacy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skip("requires isolated test database")
	}
	t.Cleanup(func() { m.Close() })
	keys := []string{settingAdaptiveContext, settingNoaCompaction}
	for _, key := range keys {
		value, had, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if had {
				_ = m.pg.SetSetting(key, value)
			} else {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		})
	}
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAdaptiveContext)
	if err := m.pg.SetBool(settingNoaCompaction, true); err != nil {
		t.Fatal(err)
	}
	if !m.AdaptiveContextEnabled() {
		t.Fatal("legacy preference ignored")
	}
	if err := m.SetAdaptiveContext(false); err != nil {
		t.Fatal(err)
	}
	if m.AdaptiveContextEnabled() {
		t.Fatal("legacy preference overrode native setting")
	}
}
