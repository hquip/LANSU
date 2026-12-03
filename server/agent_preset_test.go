package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lansu/claudesdk"
	"lansu/db"
)

// No Server.New or Manager startup is needed: importing a preset must be tested
// without restoring tasks, starting services, or calling a model provider.
func agentPresetFixture(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("LANSU_PG_DSN")
	if dsn == "" {
		t.Skip("set LANSU_PG_DSN to an isolated test database")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal("open preset test database:", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	const marker = "agent.packaged_preset.v1"
	before, exists, err := pg.GetSetting(marker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if exists {
			_ = pg.SetSetting(marker, before)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, marker)
		}
	})
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, marker); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, dir: t.TempDir()}, skillDir: t.TempDir()}
	stub := filepath.Join(s.m.dir, "sdk-dependency")
	writeAgentPresetFile(t, stub, "fixture; never executed")
	raw, err := json.Marshal(claudesdk.Config{Node: stub, SDKEntry: stub})
	if err != nil {
		t.Fatal(err)
	}
	writeAgentPresetFile(t, claudesdk.ConfigPath(s.m.dir), string(raw))
	return s
}

func writeAgentPresetFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func agentPresetCleanupAgent(t *testing.T, s *Server, key string) {
	t.Helper()
	t.Cleanup(func() {
		_ = s.m.pg.RemoveAgentFromToolBindings(key)
		_ = s.m.pg.DeleteAgent(key)
	})
}

func agentPresetAgent(t *testing.T, s *Server, key string) *db.Agent {
	t.Helper()
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		t.Fatalf("agent %s missing: %v", key, err)
	}
	return a
}

func TestAgentPresetFreshBootstrapAndRestartPreservesUIEdits(t *testing.T) {
	s := agentPresetFixture(t)
	pg := s.m.pg
	for _, key := range []string{"preset_controller", "preset_execution", "preset_review", "preset_existing"} {
		agentPresetCleanupAgent(t, s, key)
	}
	existing, err := pg.CreateAgent("preset_existing", "Existing", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pg.SavePrompt(existing.ID, "Keep source. Replace OLD.", "fixture", "test"); err != nil {
		t.Fatal(err)
	}
	const toolKey = "preset_fixture_tool"
	if err = pg.SeedTool(toolKey, "fixture", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["worker","preset_existing"]`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, toolKey) })
	writeAgentPresetFile(t, filepath.Join(s.skillDir, "preset-fixture", "SKILL.md"), "fixture skill")
	dir := t.TempDir()
	writeAgentPresetFile(t, filepath.Join(dir, "controller.md"), "Coordinate at {{.Now}}.")
	path := filepath.Join(dir, "preset.json")
	writeAgentPresetFile(t, path, `{
		"name":"fixture",
		"agents":{
			"preset_controller":{"name":"SDK controller","description":"coordinate","config":{"executor":"claude_sdk","delegatable":false,"max_turns":0,"run_seconds":0,"web_search":false,"interactive_shell":false},"prompt_file":"controller.md","visibility":{"mcp":[],"skill":[]},"tools":["preset_fixture_tool"]},
			"preset_execution":{"name":"Execution","config":{"executor":"native","delegatable":true,"max_turns":25,"run_seconds":900,"web_search":true,"interactive_shell":true},"prompt_append":"Deliver artifacts.","visibility":{"mcp":["browser"],"skill":["preset-fixture"]},"tools":["preset_fixture_tool","preset_fixture_tool"]},
			"preset_review":{"name":"Review","config":{"executor":"claude_sdk","delegatable":true},"tools":[]},
			"preset_existing":{"prompt_append":"Append contract.","prompt_replacements":[{"from":"OLD","to":"NEW"}]}
		},
		"wrapup":{"agent_keys":["preset_controller","preset_execution","preset_review"],"max_turns":8,"prompt":"Report actual state."}
	}`)
	if err = s.ApplyAgentPreset(path); err != nil {
		t.Fatal(err)
	}
	controller := agentPresetAgent(t, s, "preset_controller")
	if controller.Builtin || controller.Role != "assistant" || controller.Executor != "claude_sdk" || controller.Delegatable || controller.MaxTurns != 0 || controller.RunSecs != 0 || controller.WebSearch || controller.InteractiveShell || controller.Description != "coordinate" {
		t.Fatalf("controller config: %+v", controller)
	}
	execution := agentPresetAgent(t, s, "preset_execution")
	if execution.Executor != "native" || !execution.Delegatable || execution.MaxTurns != 25 || execution.RunSecs != 900 || !execution.WebSearch || !execution.InteractiveShell {
		t.Fatalf("execution config: %+v", execution)
	}
	review := agentPresetAgent(t, s, "preset_review")
	if review.Executor != "claude_sdk" || !review.Delegatable {
		t.Fatalf("review config: %+v", review)
	}
	for _, a := range []*db.Agent{controller, execution, review} {
		if a.WrapupPrompt != "Report actual state." || a.WrapupMaxTurns != 8 {
			t.Fatalf("wrapup for %s: %+v", a.Key, a)
		}
	}
	tool, err := pg.GetTool(toolKey)
	if err != nil || !slices.Equal(tool.Agents, []string{"worker", "preset_existing", "preset_controller", "preset_execution"}) {
		t.Fatalf("tool bindings=%+v err=%v", tool, err)
	}
	visible, err := pg.AgentVisible(execution.ID, "mcp")
	if err != nil || len(visible) != 1 {
		t.Fatalf("execution MCP=%v err=%v", visible, err)
	}
	skills, err := pg.SkillAgents("preset-fixture")
	if err != nil || !slices.Contains(skills, execution.ID) {
		t.Fatalf("execution skills=%v err=%v", skills, err)
	}
	prompt, err := pg.CurrentPrompt(existing.ID)
	if err != nil || prompt != "Keep source. Replace NEW.\n\nAppend contract." {
		t.Fatalf("existing prompt=%q err=%v", prompt, err)
	}
	if err = pg.SetAgentMaxTurns(controller.Key, 71); err != nil {
		t.Fatal(err)
	}
	if err = pg.SetAgentExecutor(controller.Key, "native"); err != nil {
		t.Fatal(err)
	}
	if _, err = pg.SavePrompt(controller.ID, "UI prompt", "UI edit", "test"); err != nil {
		t.Fatal(err)
	}
	if err = pg.SetAgentWrapupPrompt(controller.Key, "UI wrapup"); err != nil {
		t.Fatal(err)
	}
	if err = pg.SetAgentVisibilityKind(execution.ID, "mcp", nil); err != nil {
		t.Fatal(err)
	}
	if err = pg.SetAgentSkillVisibility(execution.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err = pg.RemoveAgentFromTool(controller.Key, toolKey); err != nil {
		t.Fatal(err)
	}
	versions, err := pg.ListPromptVersions(controller.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ApplyAgentPreset(path); err != nil {
		t.Fatal(err)
	}
	controller = agentPresetAgent(t, s, controller.Key)
	prompt, err = pg.CurrentPrompt(controller.ID)
	afterVersions, versionErr := pg.ListPromptVersions(controller.ID)
	if err != nil || versionErr != nil || controller.MaxTurns != 71 || controller.Executor != "native" || controller.WrapupPrompt != "UI wrapup" || prompt != "UI prompt" || len(afterVersions) != len(versions) {
		t.Fatalf("restart overwrote UI edits: agent=%+v prompt=%q versions=%d/%d err=%v/%v", controller, prompt, len(versions), len(afterVersions), err, versionErr)
	}
	visible, err = pg.AgentVisible(execution.ID, "mcp")
	skills, skillErr := pg.SkillAgents("preset-fixture")
	tool, toolErr := pg.GetTool(toolKey)
	if err != nil || skillErr != nil || toolErr != nil || len(visible) != 0 || slices.Contains(skills, execution.ID) || slices.Contains(tool.Agents, controller.Key) {
		t.Fatalf("restart overwrote binding edits: mcp=%v skills=%v tool=%+v errors=%v/%v/%v", visible, skills, tool, err, skillErr, toolErr)
	}
}

func TestAgentPresetContentChangesReapply(t *testing.T) {
	s := agentPresetFixture(t)
	const key = "preset_content"
	agentPresetCleanupAgent(t, s, key)
	dir := t.TempDir()
	path, promptPath := filepath.Join(dir, "preset.json"), filepath.Join(dir, "prompt.md")
	writeAgentPresetFile(t, promptPath, "Version one.")
	body := `{"name":"content fixture","agents":{"preset_content":{"name":"Content fixture","config":{"max_turns":5},"prompt_file":"prompt.md"}}}`
	writeAgentPresetFile(t, path, body)
	if err := s.ApplyAgentPreset(path); err != nil {
		t.Fatal(err)
	}
	first, _, err := s.m.pg.GetSetting("agent.packaged_preset.v1")
	if err != nil || len(first) != 64 {
		t.Fatalf("marker=%q err=%v", first, err)
	}
	writeAgentPresetFile(t, promptPath, "Version two.")
	if err := s.ApplyAgentPreset(path); err != nil {
		t.Fatal(err)
	}
	a := agentPresetAgent(t, s, key)
	prompt, err := s.m.pg.CurrentPrompt(a.ID)
	second, _, markerErr := s.m.pg.GetSetting("agent.packaged_preset.v1")
	if err != nil || markerErr != nil || prompt != "Version two." || second == first {
		t.Fatalf("prompt file change not applied: prompt=%q markers=%q/%q err=%v/%v", prompt, first, second, err, markerErr)
	}
	writeAgentPresetFile(t, path, strings.Replace(body, `"max_turns":5`, `"max_turns":9`, 1))
	if err := s.ApplyAgentPreset(path); err != nil {
		t.Fatal(err)
	}
	if a = agentPresetAgent(t, s, key); a.MaxTurns != 9 {
		t.Fatalf("preset JSON change not applied: %+v", a)
	}
}

func TestAgentPresetRejectsInvalidConfigBeforeWrites(t *testing.T) {
	s := agentPresetFixture(t)
	for _, key := range []string{"preset_aa_valid", "preset_zz_invalid"} {
		agentPresetCleanupAgent(t, s, key)
	}
	cases := map[string]string{
		"negative turns":    `"preset_zz_invalid":{"name":"Invalid","config":{"max_turns":-1}}`,
		"negative seconds":  `"preset_zz_invalid":{"name":"Invalid","config":{"run_seconds":-1}}`,
		"unknown executor":  `"preset_zz_invalid":{"name":"Invalid","config":{"executor":"unknown"}}`,
		"missing name":      `"preset_zz_invalid":{"config":{"max_turns":3}}`,
		"blank name":        `"preset_zz_invalid":{"name":"  "}`,
		"missing tool":      `"preset_zz_invalid":{"name":"Invalid","tools":["preset_missing_tool"]}`,
		"missing MCP":       `"preset_zz_invalid":{"name":"Invalid","visibility":{"mcp":["preset-missing-mcp"]}}`,
		"missing skill":     `"preset_zz_invalid":{"name":"Invalid","visibility":{"skill":["preset-missing-skill"]}}`,
		"skill traversal":   `"preset_zz_invalid":{"name":"Invalid","visibility":{"skill":["../escape"]}}`,
		"prompt traversal":  `"preset_zz_invalid":{"name":"Invalid","prompt_file":"../escape.md"}`,
		"missing prompt":    `"preset_zz_invalid":{"name":"Invalid","prompt_file":"missing.md"}`,
		"empty replacement": `"preset_zz_invalid":{"name":"Invalid","prompt_replacements":[{"from":"","to":"bad"}]}`,
		"template syntax":   `"preset_zz_invalid":{"name":"Invalid","prompt_append":"{{if}}"}`,
		"template variable": `"preset_zz_invalid":{"name":"Invalid","prompt_append":"{{.UnknownVariable}}"}`,
		"builtin executor":  `"worker":{"config":{"executor":"claude_sdk"}}`,
		"fixed delegation":  `"worker":{"config":{"delegatable":true}}`,
		"invalid key":       `"Invalid-Key":{"name":"Invalid"}`,
	}
	for name, badAgent := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "preset.json")
			writeAgentPresetFile(t, path, `{"agents":{"preset_aa_valid":{"name":"Must not be created"},`+badAgent+`}}`)
			if err := s.ApplyAgentPreset(path); err == nil {
				t.Fatal("invalid preset accepted")
			}
			assertAgentPresetNotApplied(t, s)
		})
	}
	for name, body := range map[string]string{
		"malformed JSON":  `{`,
		"empty agents":    `{"agents":{}}`,
		"negative wrapup": `{"agents":{"preset_aa_valid":{"name":"Valid"}},"wrapup":{"agent_keys":["preset_aa_valid"],"max_turns":-1}}`,
		"unknown wrapup":  `{"agents":{"preset_aa_valid":{"name":"Valid"}},"wrapup":{"agent_keys":["preset_missing"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "preset.json")
			writeAgentPresetFile(t, path, body)
			if err := s.ApplyAgentPreset(path); err == nil {
				t.Fatal("invalid preset accepted")
			}
			assertAgentPresetNotApplied(t, s)
		})
	}
	t.Run("missing SDK runtime", func(t *testing.T) {
		if err := os.Remove(claudesdk.ConfigPath(s.m.dir)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "preset.json")
		writeAgentPresetFile(t, path, `{"agents":{"preset_aa_valid":{"name":"Valid"},"preset_zz_invalid":{"name":"SDK","config":{"executor":"claude_sdk"}}}}`)
		if err := s.ApplyAgentPreset(path); err == nil {
			t.Fatal("missing SDK runtime accepted")
		}
		assertAgentPresetNotApplied(t, s)
	})
}

func assertAgentPresetNotApplied(t *testing.T, s *Server) {
	t.Helper()
	for _, key := range []string{"preset_aa_valid", "preset_zz_invalid"} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a != nil {
			t.Fatalf("invalid preset partly created %s: %+v err=%v", key, a, err)
		}
	}
	if marker, found, err := s.m.pg.GetSetting("agent.packaged_preset.v1"); err != nil || found {
		t.Fatalf("invalid preset wrote marker=%q found=%v err=%v", marker, found, err)
	}
}

func TestAgentPresetRejectsOversizedFiles(t *testing.T) {
	// File errors are rejected before touching the database.
	s := &Server{}
	dir := t.TempDir()
	path := filepath.Join(dir, "preset.json")
	writeAgentPresetFile(t, path, strings.Repeat(" ", (1<<20)+1))
	if err := s.ApplyAgentPreset(path); err == nil || !strings.Contains(err.Error(), "exceeds 1 MiB") {
		t.Fatalf("oversized preset error=%v", err)
	}
	writeAgentPresetFile(t, filepath.Join(dir, "prompt.md"), strings.Repeat("x", (256<<10)+1))
	writeAgentPresetFile(t, path, `{"agents":{"preset_large":{"name":"Large","prompt_file":"prompt.md"}}}`)
	if err := s.ApplyAgentPreset(path); err == nil || !strings.Contains(err.Error(), "exceeds 256 KiB") {
		t.Fatalf("oversized prompt error=%v", err)
	}
}

func TestCollaborationStablePresetRetainsSpecialistAndReviewTools(t *testing.T) {
	td := t.TempDir()
	m, err := NewManager(td, "")
	if err != nil {
		t.Skipf("isolated postgres unavailable (%v)", err)
	}
	defer m.Close()

	stub := filepath.Join(td, "sdk-dependency")
	writeAgentPresetFile(t, stub, "fixture; never executed")
	raw, err := json.Marshal(claudesdk.Config{Node: stub, SDKEntry: stub})
	if err != nil {
		t.Fatal(err)
	}
	writeAgentPresetFile(t, claudesdk.ConfigPath(td), string(raw))

	skillDir, err := filepath.Abs(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(context.Background(), m, skillDir, td, td)
	defer s.Close()

	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key='agent.packaged_preset.v1'`)
	presetPath := filepath.Join("..", "deploy", "agent-modes", "collaboration-stable.json")
	if err := s.ApplyAgentPreset(presetPath); err != nil {
		t.Fatalf("apply collaboration-stable.json: %v", err)
	}

	wantBindings := map[string][]string{
		"analyze_js_files":              {"js_analyst"},
		"inspect_js_material":           {"js_analyst"},
		"publish_material_analysis":     {"js_analyst", "component_analyst"},
		"wxapkg_unpack":                 {"js_analyst", "component_analyst"},
		"wxapkg_read":                   {"js_analyst", "component_analyst"},
		"get_agent_task_review_context": {"review_assistant"},
		"record_agent_task_review":      {"review_assistant"},
	}
	for toolKey, agents := range wantBindings {
		row, err := m.pg.GetTool(toolKey)
		if err != nil || row == nil {
			t.Fatalf("get tool %s: row=%+v err=%v", toolKey, row, err)
		}
		for _, agentKey := range agents {
			if !slices.Contains(row.Agents, agentKey) {
				t.Fatalf("preset stripped %s from %s: got %v", toolKey, agentKey, row.Agents)
			}
		}
	}
}
