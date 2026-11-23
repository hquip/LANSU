package server

import (
	"context"
	"encoding/json"
	"lansu/agent"
	"lansu/mobile"
	"lansu/mobileengine/embedded"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"xbai/scope"
)

func TestAndroidTaskAPIAndAgentOwnership(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, finding, request := trafficEvidenceServer(t)
	s.androidAnalyzer.Execute = func(ctx context.Context, req embedded.Request) (embedded.Result, error) {
		return embedded.Execute(ctx, req, nil)
	}
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil || f.TaskID == nil {
		t.Fatal("task missing", err)
	}
	taskID := *f.TaskID
	id := strconv.FormatInt(taskID, 10)
	workspace := filepath.Join(s.m.dir, "tasks", id, "uploads")
	os.MkdirAll(workspace, 0700)
	input, err := os.ReadFile(filepath.Join("..", "mobile", "engine", "testdata", "a2dp.Vol_137.apk"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(workspace, "sample.apk"), input, 0600)
	path := "/api/tasks/" + id + "/android/analyze"
	response := request("POST", path, `{"action":"inspect","path":"uploads/sample.apk","limit":2}`)
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	var report mobile.Report
	if err = json.Unmarshal(response.Body.Bytes(), &report); err != nil || report.Result.Package != "a2dp.Vol" || len(report.Result.Classes) != 2 {
		t.Fatal("bad API metadata", err)
	}
	if _, err = os.Stat(filepath.Join(s.m.dir, "tasks", id, report.ReportFile)); err != nil {
		t.Fatal("report not owned by task", err)
	}
	for _, body := range []string{
		`{"action":"inspect","path":"../outside.apk"}`,
		`{"action":"inspect","path":"uploads/sample.apk","task_id":999999}`,
	} {
		if r := request("POST", path, body); r.Code == 200 {
			t.Fatal("invalid input accepted", r.Body.String())
		}
	}
	tools := s.androidTools()
	if len(tools) != 5 {
		t.Fatal("missing native tools")
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	for _, definition := range tools {
		if definition.Spec().Name != "android_get_class" {
			continue
		}
		args := `{"path":"uploads/sample.apk","class":"a2dp.Vol.BuildConfig"}`
		body, err := definition.Call(ctx, args, scope.Scope{})
		if err != nil || !strings.Contains(body, "class BuildConfig") {
			t.Fatal("Agent did not execute real embedded decompilation", err, body)
		}
		if _, err = definition.Call(context.Background(), args, scope.Scope{}); err == nil {
			t.Fatal("unowned Agent call accepted")
		}
		other := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID + 999999})
		if _, err = definition.Call(other, args, scope.Scope{}); err == nil {
			t.Fatal("another task read source")
		}
	}
	if s.engine.inflightCount(id) != 0 {
		t.Fatal("analysis left task operation registered")
	}
	// Native tools participate in the existing DB binding/disable filter.
	row, err := s.m.pg.GetTool("android_get_class")
	if err != nil || row == nil {
		t.Fatal("native tool not registered", err)
	}
	bindings, _ := json.Marshal(row.Agents)
	savedAndroidSkills := map[int64][]string{}
	for _, key := range []string{"worker", "pentest"} {
		if a, _ := s.m.pg.GetAgentByKey(key); a != nil {
			if names, err := s.m.pg.AgentSkillNames(a.ID); err == nil {
				savedAndroidSkills[a.ID] = names
			}
		}
	}
	t.Cleanup(func() {
		s.m.pg.UpdateTool(row.Key, row.Description, row.Schema, bindings, row.Enabled)
		for agentID, names := range savedAndroidSkills {
			_ = s.m.pg.SetAgentSkillVisibility(agentID, names)
		}
	})
	if err = s.m.pg.UpdateTool(row.Key, "custom description", row.Schema, bindings, false); err != nil {
		t.Fatal(err)
	}
	if err = ConfigureAndroidTools(s.m.pg); err != nil {
		t.Fatal(err)
	}
	after, _ := s.m.pg.GetTool(row.Key)
	if after.Enabled || after.Description != "custom description" {
		t.Fatal("registration overwrote user settings")
	}
	for _, definition := range agent.ToolResolve(ctx, "worker", tools) {
		if definition.Spec().Name == row.Key {
			t.Fatal("disabled native tool remained callable")
		}
	}
}
func TestAndroidSessionUsesCurrentConversationWorkspace(t *testing.T) {
	root := t.TempDir()
	s := &Server{m: &Manager{dir: root}}
	s.androidAnalyzer.Execute = func(ctx context.Context, req embedded.Request) (embedded.Result, error) {
		return embedded.Execute(ctx, req, nil)
	}
	workspace := filepath.Join(root, "sessions", "conv-test", "uploads")
	os.MkdirAll(workspace, 0700)
	input, err := os.ReadFile(filepath.Join("..", "mobile", "engine", "testdata", "Test.dex"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(workspace, "sample.dex"), input, 0600)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-test"})
	report, err := s.runAndroidAnalysis(ctx, mobile.Request{Action: "inspect", Path: "uploads/sample.dex"})
	if err != nil || report.Result.Total < 1 {
		t.Fatal("conversation analysis failed", err)
	}
	if _, err = os.Stat(filepath.Join(root, "sessions", "conv-test", report.ReportFile)); err != nil {
		t.Fatal(err)
	}
	other := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "../conv-test"})
	if _, err = s.runAndroidAnalysis(other, mobile.Request{Action: "inspect", Path: "uploads/sample.dex"}); err == nil {
		t.Fatal("session traversal accepted")
	}
}
