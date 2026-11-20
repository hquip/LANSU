package server

import (
	"context"
	"encoding/json"
	"lansu/agent"
	"os"
	"testing"
)

func TestReportTemplateMigrationRemovesCatalogAndPreservesCustomPrompt(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	reporter, err := pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil {
		t.Fatal("reporter missing", err)
	}
	pg.SeedTool("research_report_templates", "retired", json.RawMessage("{}"), json.RawMessage(`["reporter"]`))
	pg.Exec("INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES($1,'src-report-template',true) ON CONFLICT DO NOTHING", reporter.ID)
	if _, err = pg.ResetPromptToDefault(reporter.ID, agent.ReporterLegacyPrompt); err != nil {
		t.Fatal(err)
	}
	if err = ConfigureResearchWorkflow(pg); err != nil {
		t.Fatal(err)
	}
	old, err := pg.GetTool("research_report_templates")
	if err != nil || old != nil {
		t.Fatal("old catalog still advertised", err)
	}
	var count int
	if err = pg.QueryRowContext(context.Background(), "SELECT count(*) FROM agent_skill_visibility WHERE skill_name='src-report-template'").Scan(&count); err != nil || count != 0 {
		t.Fatal("retired skill binding survived", err)
	}
	current, _ := pg.CurrentPrompt(reporter.ID)
	if current != agent.ReporterDefaultPrompt {
		t.Fatal("default reporter was not migrated")
	}
	for _, name := range []string{"research_get_report_template", "prepare_report_template", "export_finding_docx"} {
		entry, err := pg.GetTool(name)
		if err != nil || entry == nil || !contains(entry.Agents, "reporter") {
			t.Fatal("new report workflow tool unavailable", name, err)
		}
	}
	custom := "自定义报告语气与业务要求"
	pg.ResetPromptToDefault(reporter.ID, custom)
	t.Cleanup(func() { pg.ResetPromptToDefault(reporter.ID, agent.ReporterDefaultPrompt) })
	if err = ConfigureResearchWorkflow(pg); err != nil {
		t.Fatal(err)
	}
	current, _ = pg.CurrentPrompt(reporter.ID)
	if current != custom {
		t.Fatal("custom reporter prompt overwritten")
	}
}
