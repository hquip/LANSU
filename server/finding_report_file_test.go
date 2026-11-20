package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lansu/agent"
	"xbai/scope"
	"xbai/tool"
)

func TestFindingReportFileReadsLongUTF8AndConfinesPaths(t *testing.T) {
	directory := t.TempDir()
	ctx := tool.WithExecutionContext(context.Background(), &tool.ExecutionContext{WorkingDir: directory})
	content := "# 漏洞报告\n" + strings.Repeat("实际证据、结果与修复建议。\n", 2000)
	file := filepath.Join(directory, "report.md")
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.md", file} {
		got, err := findingReportText(ctx, nil, name)
		if err != nil || got != content {
			t.Fatalf("long UTF-8 report changed: bytes=%d error=%v", len(got), err)
		}
	}
	outside := filepath.Join(t.TempDir(), "other-task.md")
	if err := os.WriteFile(outside, []byte("outside current run"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{outside, "../other-task.md", ".", "missing.md"} {
		if _, err := findingReportText(ctx, nil, name); err == nil {
			t.Errorf("accepted invalid report_file %q", name)
		}
	}
	if _, err := findingReportText(context.Background(), nil, file); err == nil {
		t.Fatal("read a file without a current working directory")
	}
	if err := os.Symlink(outside, filepath.Join(directory, "escape.md")); err == nil {
		if _, err := findingReportText(ctx, nil, "escape.md"); err == nil {
			t.Fatal("followed a report symlink outside the run directory")
		}
	}
}

func TestFindingReportFileRejectsIncompleteOrAmbiguousContent(t *testing.T) {
	directory := t.TempDir()
	ctx := tool.WithExecutionContext(context.Background(), &tool.ExecutionContext{WorkingDir: directory})
	text := "# Valid report"
	for _, input := range []struct {
		inline *string
		file   string
	}{{nil, ""}, {&text, "report.md"}} {
		if _, err := findingReportText(ctx, input.inline, input.file); err == nil {
			t.Fatal("accepted missing or conflicting report sources")
		}
	}
	for _, content := range []string{" \n\t", "\xff", strings.Repeat("x", maxFindingReportBytes+1)} {
		if _, err := findingReportText(ctx, &content, ""); err == nil {
			t.Fatal("accepted invalid inline report")
		}
		if err := os.WriteFile(filepath.Join(directory, "invalid.md"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := findingReportText(ctx, nil, "invalid.md"); err == nil {
			t.Fatal("accepted an invalid report file")
		}
	}
}

func TestFindingReportFileSaveKeepsVersionChecksAndInlineCompatibility(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, finding, _ := trafficEvidenceServer(t)
	stored, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil || stored == nil || stored.NodeID == nil {
		t.Fatal("missing fixture finding", err)
	}
	directory := t.TempDir()
	ctx := tool.WithExecutionContext(context.Background(), &tool.ExecutionContext{WorkingDir: directory})
	content := "# 已核实的报告\n" + strings.Repeat("本段引用已保存的真实证据。\n", 2000)
	file := filepath.Join(directory, "report.md")
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	row, err := s.m.pg.GetTool("update_finding_report")
	if err != nil || row == nil {
		t.Fatal("missing persisted report tool schema", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(row.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	definition := agent.DecorateTool(s.toolUpdateFindingReport(), row.Description, schema)
	call := func(fields map[string]any) (string, error) {
		fields["finding_id"] = *stored.NodeID
		body, _ := json.Marshal(fields)
		return definition.Call(ctx, string(body), scope.Scope{})
	}
	result, err := call(map[string]any{"report_file": "report.md", "evidence_version": stored.EvidenceVersion})
	if err != nil || !strings.Contains(result, fmt.Sprintf("sha256=%x", sha256.Sum256([]byte(content)))) {
		t.Fatalf("file report save failed: %s %v", result, err)
	}
	read := func() string {
		t.Helper()
		var report string
		if err := s.m.pg.QueryRow("SELECT report FROM findings WHERE id=$1", stored.ID).Scan(&report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	if read() != content {
		t.Fatal("saved long report differs from its source file")
	}
	if _, err := s.m.pg.Exec("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", stored.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("stale report"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := call(map[string]any{"report_file": "report.md", "evidence_version": stored.EvidenceVersion}); err == nil || read() != content {
		t.Fatal("a stale file report overwrote the saved report", err)
	}
	if _, err := call(map[string]any{"report": "# Short inline report", "evidence_version": stored.EvidenceVersion + 1}); err != nil || read() != "# Short inline report" {
		t.Fatal("inline report compatibility failed", err)
	}
}

func TestFindingReportFileSchemaMigrationPreservesCustomSettings(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, _, _ := trafficEvidenceServer(t)
	original, err := s.m.pg.GetTool("update_finding_report")
	if err != nil || original == nil {
		t.Fatal(err)
	}
	agents, _ := json.Marshal(original.Agents)
	defer s.m.pg.Exec("UPDATE tools SET schema=$1,description=$2,enabled=$3,agents=$4 WHERE key='update_finding_report'", string(original.Schema), original.Description, original.Enabled, string(agents))
	for _, required := range [][]string{{"finding_id", "report"}, {"finding_id", "review_tag"}} {
		schema := s.toolUpdateFindingReport().Spec().Parameters
		delete(schema["properties"].(map[string]any), "report_file")
		schema["required"] = required
		body, _ := json.Marshal(schema)
		if _, err := s.m.pg.Exec("UPDATE tools SET schema=$1,description='custom report instructions',enabled=false,agents='[\"worker\"]' WHERE key='update_finding_report'", string(body)); err != nil {
			t.Fatal(err)
		}
		s.seedFindingReportFileTool()
		s.seedFindingReportFileTool()
		row, _ := s.m.pg.GetTool("update_finding_report")
		var got struct {
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
		}
		if err := json.Unmarshal(row.Schema, &got); err != nil {
			t.Fatal(err)
		}
		want := required
		if slices.Contains(required, "report") {
			want = []string{"finding_id"}
		}
		if len(got.Properties["report_file"]) == 0 || !slices.Equal(got.Required, want) || row.Enabled || row.Description != "custom report instructions" || !slices.Equal(row.Agents, []string{"worker"}) {
			t.Fatal("report file migration changed user tool settings", row)
		}
	}
}
