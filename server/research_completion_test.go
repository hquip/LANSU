package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"lansu/agent"
	"lansu/apitest"
	"lansu/db"
	"lansu/research"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAPITestRestrictionAndJournalCloseCannotBypass(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	s.m.pg.SeedTool("mcp__apitest__httpRaw", "fixture", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["worker"]`))
	s.m.pg.SeedTool("mcp__apitest__queryPostgres", "fixture", json.RawMessage(`{"type":"object"}`), json.RawMessage(`[]`))
	for _, test := range []struct {
		restriction string
		httpAllowed bool
		invalid     bool
	}{{`["httpRaw","queryPostgres"]`, true, false}, {`[]`, false, false}, {"invalid", false, true}} {
		env, _ := json.Marshal(map[string]string{"LANSU_APITEST_MANAGED": "1", "LANSU_APITEST_DATA_DIR": s.m.dir, "LANSU_APITEST_ALLOWED_TOOLS": test.restriction})
		prepared, err := prepareAPITestContext(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: task.ID}), s.m.pg, &db.MCPServer{Name: "apitest", Env: env}, "worker")
		if test.invalid {
			if err == nil {
				t.Fatal("invalid allowlist accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if apiTestToolVisible(prepared, "mcp__apitest__queryPostgres") || apiTestToolVisible(prepared, "mcp__apitest__httpRaw") != test.httpAllowed {
			t.Fatal("allowlist expanded role")
		}
	}
	change := map[string]any{"change_id": "invalid-journal", "service": "fixture", "account": "owned", "resource": "local", "action": "simulate", "before_state": "absent", "billing": map[string]any{"mode": "free"}, "cleanup": map[string]any{"steps": []any{"remove"}, "verification": "check absence"}}
	if _, err := ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "invalid", "", change, nil); err == nil {
		t.Fatal("invalid action accepted")
	}
	var count int
	s.m.pg.QueryRow("SELECT count(*) FROM research_items WHERE task_id=$1 AND item_key='invalid-journal'", task.ID).Scan(&count)
	if count != 0 {
		t.Fatal("invalid action persisted plan")
	}
	change["change_id"] = "close-journal"
	plan, err := ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "record", "", change, nil)
	if err != nil {
		t.Fatal(err)
	}
	command := verificationExecution(t, s, task.ExplorationID, "cleanup-fixture", "Bash", "removed local fixture")
	var commandID float64
	fmt.Sscan(command, &commandID)
	patch := map[string]any{"operation_status": "closed", "command_ids": []any{commandID}, "observed": "fixture removed"}
	if _, err = ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "update", plan.Key, nil, patch); err == nil {
		t.Fatal("closed without billing check")
	}
	patch["cleanup"] = map[string]any{"status": "closed", "remaining_billing": "yes"}
	if _, err = ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "update", plan.Key, nil, patch); err == nil {
		t.Fatal("remaining billing ignored")
	}
	patch["cleanup"] = map[string]any{"status": "closed", "remaining_billing": "no"}
	closed, err := ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "update", plan.Key, nil, patch)
	if err != nil || closed.Payload.State != "closed" {
		t.Fatal("valid cleanup rejected", err)
	}
	closed.Payload.RemainingBilling = ""
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "service_change", closed.Key, closed.Version, closed.Payload); err == nil {
		t.Fatal("generic ledger bypassed cleanup")
	}
}
func TestAPITestCachedRegistrationAndRuntimeState(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, _, _ := trafficEvidenceServer(t)
	os.MkdirAll(filepath.Dir(apitest.ConfigPath(s.m.dir)), 0700)
	write := func(enabled bool) {
		body, _ := json.Marshal(apitest.Config{Node: "missing-node", Python: "missing-python", Enabled: enabled})
		if err := os.WriteFile(apitest.ConfigPath(s.m.dir), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(false)
	start := time.Now()
	if err := ConfigureAPITest(s.m.pg, s.m.dir, "nonexistent-executable"); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("registration waited for process")
	}
	rows, _ := s.m.pg.ListMCP()
	var row *db.MCPServer
	for _, r := range rows {
		if r.Name == "apitest" {
			row = r
			break
		}
	}
	if row == nil {
		t.Fatal("disabled runtime disappeared")
	}
	originalEnabled := row.Enabled
	status := s.apiRuntimeStatus()
	if status.State != "disabled" || status.EffectiveEnabled {
		t.Fatal("disabled runtime reported active")
	}
	row.Enabled = false
	s.m.pg.SaveMCP(row)
	if err := ConfigureAPITest(s.m.pg, s.m.dir, "still-nonexistent"); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.m.pg.ListMCP()
	for _, r := range rows {
		if r.ID == row.ID && r.Enabled {
			t.Fatal("explicit MCP disable lost")
		}
	}
	write(true)
	s.apiRuntime.Lock()
	s.apiRuntime.health = apiRuntimeHealth{State: "ready"}
	s.apiRuntime.Unlock()
	if s.apiRuntimeStatus().EffectiveEnabled {
		t.Fatal("disabled MCP reported effective")
	}
	row.Enabled = originalEnabled
	s.m.pg.SaveMCP(row)
	s.startAPITestHealthCheck()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.apiRuntime.RLock()
		probing := s.apiRuntime.probing
		s.apiRuntime.RUnlock()
		if !probing {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.apiRuntimeStatus().State != "unavailable" {
		t.Fatal("failed protocol probe reported ready")
	}
}
func TestResearchDOCXGateAndTaskBoundary(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, request := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	taskID := *finding.TaskID
	if _, err := s.exportFindingWord(ctx, taskID, finding.ID); err == nil {
		t.Fatal("candidate exported")
	}
	// Direct fixture setup exercises export gates; confirmation itself has independent workflow tests.
	s.m.pg.Exec("UPDATE findings SET verification_state='confirmed',verification_version=3,report='fixture report',report_verification_version=2,report_evidence_version=evidence_version WHERE id=$1", finding.ID)
	if _, err := s.exportFindingWord(ctx, taskID, finding.ID); err == nil {
		t.Fatal("stale report exported")
	}
	s.m.pg.Exec("UPDATE findings SET report_verification_version=verification_version WHERE id=$1", finding.ID)
	workspace := filepath.Join(s.m.dir, "tasks", fmt.Sprint(taskID))
	os.MkdirAll(workspace, 0700)
	var picture bytes.Buffer
	png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 8, 4)))
	if err := os.WriteFile(filepath.Join(workspace, "proof.png"), picture.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	for _, section := range research.ReportSections {
		body.WriteString("## " + section + "\n本地测试夹具。\n")
		if strings.Contains(section, "POC") {
			body.WriteString("### 步骤 1：本地夹具\n实际执行记录。\n![夹具图片](proof.png)\n")
		}
	}
	s.m.pg.Exec("UPDATE findings SET report=$2 WHERE id=$1", finding.ID, body.String())
	result, err := s.exportFindingWord(ctx, taskID, finding.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(result["sha256"].(string)) != 64 || result["submitted"] != false {
		t.Fatal("invalid artifact receipt")
	}
	if _, err = os.Stat(filepath.Join(s.m.dir, filepath.FromSlash(result["workspace_path"].(string)))); err != nil {
		t.Fatal(err)
	}
	if _, err = s.exportFindingWord(ctx, taskID+100000, finding.ID); err == nil {
		t.Fatal("foreign task report exported")
	}
	for _, path := range []string{"../foreign.png", "https://external.example/proof.png", "missing.png"} {
		s.m.pg.Exec("UPDATE findings SET report=$2 WHERE id=$1", finding.ID, strings.ReplaceAll(body.String(), "proof.png", path))
		if _, err = s.exportFindingWord(ctx, taskID, finding.ID); err == nil {
			t.Fatal("unsafe or missing image accepted", path)
		}
	}
	response := request("GET", "/api/research/capabilities", "")
	if response.Code != 200 || strings.Contains(response.Body.String(), "DNSLOG_API_KEY") {
		t.Fatal("capability response", response.Code)
	}
	template := request("GET", "/api/research/report-template", "")
	if template.Code != 200 || !strings.Contains(template.Body.String(), "vuln-report-skill") {
		t.Fatal("current template API", template.Code)
	}
	download := request("GET", "/api/research/report-template.docx", "")
	expected, _ := research.ReportTemplateBytes()
	if download.Code != 200 || !bytes.Equal(download.Body.Bytes(), expected) {
		t.Fatal("template download differs from pinned original")
	}
	if request("GET", "/api/research/templates", "").Code != 404 {
		t.Fatal("retired template catalog route still exists")
	}
	response = request("POST", fmt.Sprintf("/api/tasks/%d/findings/%d/docx", taskID, finding.ID), "")
	if response.Code != 409 {
		t.Fatal("invalid report API status", response.Code)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/research/capabilities", nil)
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("unauthenticated capabilities allowed", w.Code)
	}
}
