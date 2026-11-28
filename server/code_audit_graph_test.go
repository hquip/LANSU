package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/db"
)

func TestCodeAuditCallGraphCrossFileReachabilityAndAuthCoverage(t *testing.T) {
	srcDir := t.TempDir()
	files := map[string]string{
		"api/router.go": `package api
import "net/http"
import "demo/service"

func RequireAuth(next http.HandlerFunc) http.HandlerFunc { return next }

type ReportController struct{ svc *service.ReportService }

func (c *ReportController) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/export", c.Export)
	mux.HandleFunc("POST /api/v1/admin/export", RequireAuth(c.AdminExport))
}

func (c *ReportController) Export(w http.ResponseWriter, r *http.Request) {
	c.svc.Generate(r.URL.Query().Get("fmt"))
}

func (c *ReportController) AdminExport(w http.ResponseWriter, r *http.Request) {
	c.svc.GenerateAdmin(r.URL.Query().Get("fmt"))
}
`,
		"service/report.go": `package service
import "demo/util"

type ReportService struct{}

func (s *ReportService) Generate(fmtStr string) error {
	return util.RunExportShell(fmtStr)
}

func (s *ReportService) GenerateAdmin(fmtStr string) error {
	return util.RunAdminShell(fmtStr)
}
`,
		"util/exec.go": `package util
import "os/exec"

func RunExportShell(arg string) error {
	return exec.Command("sh", "-c", "report "+arg).Run()
}

func RunAdminShell(arg string) error {
	return exec.Command("sh", "-c", "admin-report "+arg).Run()
}

func DeadHelper(arg string) error {
	return exec.Command("sh", "-c", "cleanup "+arg).Run()
}
`,
		"java/OrderController.java": `package com.demo;
@RequestMapping("/api/orders")
public class OrderController {
    @GetMapping("/search")
    public String search(String kw) {
        return orderService.queryOrders(kw);
    }
}
`,
		"java/OrderService.java": `package com.demo;
public class OrderService {
    public String queryOrders(String kw) {
        return stmt.executeQuery("SELECT * FROM orders WHERE name='" + kw + "'");
    }
}
`,
	}

	var relFiles []string
	for rel, content := range files {
		relFiles = append(relFiles, rel)
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cg := buildCodeAuditCallGraph(srcDir, relFiles)
	sum := cg.Summary()
	if sum.RoutesCount < 3 || sum.CrossFileEdgesCount < 3 {
		t.Fatalf("expected >=3 routes and >=3 cross-file edges, got %+v", sum)
	}

	// 1. Unprotected 3-hop Go cross-file chain: POST /api/v1/export -> Export -> Generate -> RunExportShell
	tr1 := cg.TraceHit("util/exec.go", 5)
	if !tr1.Reachable || !tr1.MultiFileChain || tr1.EntryMethod != "POST" || tr1.EntryRoute != "/api/v1/export" {
		t.Fatalf("unexpected unprotected Go trace: %+v", tr1)
	}
	if tr1.AuthCoverage != "missing" {
		t.Fatalf("expected AuthCoverage=missing on /api/v1/export, got %s", tr1.AuthCoverage)
	}
	if len(tr1.CallChain) != 3 {
		t.Fatalf("expected 3-hop call chain, got %v", tr1.CallChain)
	}
	if !strings.Contains(tr1.CrossFileSnippets, "ReportController.Export") || !strings.Contains(tr1.CrossFileSnippets, "ReportService.Generate") {
		t.Fatalf("expected cross-file caller snippets, got: %s", tr1.CrossFileSnippets)
	}

	// 2. Protected 3-hop Go cross-file chain wrapped in RequireAuth
	tr2 := cg.TraceHit("util/exec.go", 9)
	if !tr2.Reachable || tr2.EntryRoute != "/api/v1/admin/export" || tr2.AuthCoverage != "protected" || tr2.AuthMiddleware != "RequireAuth" {
		t.Fatalf("unexpected protected Go trace: %+v", tr2)
	}

	// 3. Unreachable dead helper function
	tr3 := cg.TraceHit("util/exec.go", 13)
	if tr3.Reachable {
		t.Fatalf("DeadHelper should not be reachable from HTTP entry points: %+v", tr3)
	}

	// 4. Cross-file Java Spring route -> service sink
	trJava := cg.TraceHit("java/OrderService.java", 4)
	if !trJava.Reachable || !trJava.MultiFileChain || trJava.EntryMethod != "GET" || trJava.EntryRoute != "/api/orders/search" || trJava.AuthCoverage != "missing" {
		t.Fatalf("unexpected Java cross-file trace: %+v", trJava)
	}
}

func TestCodeAuditScanCallGraphAPIAndPromoteAuthGap(t *testing.T) {
	srv, _, _ := managedTaskFixture(t)
	srv.jwtKey = []byte("test-code-audit-graph-jwt-32bytes")
	h := srv.Handler()
	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(req *http.Request) *httptest.ResponseRecorder {
		req.Header.Set("Authorization", "Bearer "+tok)
		if req.Header.Get("Content-Type") == "" && req.Body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	task, err := srv.m.CreateTaskWithOptions("Graybox Target", "Verify source sink promotion", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	fmt.Sscanf(task.ID, "%d", &taskID)

	srcDir := t.TempDir()
	files := map[string]string{
		"api/router.go": `package api
import "net/http"
import "demo/svc"

func Bind(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/export", ExportHandler)
}
func ExportHandler(w http.ResponseWriter, r *http.Request) {
	_ = svc.ExecReport(r.URL.Query().Get("cmd"))
}
`,
		"svc/runner.go": `package svc
import "os/exec"

func ExecReport(arg string) error {
	return exec.Command("sh", "-c", "echo "+arg).Run()
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(content), 0o644)
	}

	createBody, _ := json.Marshal(map[string]any{
		"name":        "graph-demo",
		"source_type": "local",
		"source_url":  srcDir,
		"task_id":     taskID,
		"auto_scan":   true,
		"scan_mode":   "static",
	})
	rr := doReq(httptest.NewRequest(http.MethodPost, "/api/code-audit/projects", bytes.NewReader(createBody)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create project status=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		Project struct {
			ID int64 `json:"id"`
		} `json:"project"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &created)

	// Wait for scan completion
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/projects/%d/scans", created.Project.ID), nil))
		if strings.Contains(rr.Body.String(), `"status":"completed"`) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Verify GET /api/code-audit/projects/{id}/call-graph
	rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/projects/%d/call-graph", created.Project.ID), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("call-graph status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "/api/v1/export") {
		t.Fatalf("expected /api/v1/export in call-graph response: %s", rr.Body.String())
	}

	// Verify finding received cross-file route & auth-missing taint annotation
	rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/findings?project_id=%d", created.Project.ID), nil))
	var listResp struct {
		Items []db.CodeAuditFinding `json:"items"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Items) == 0 {
		t.Fatalf("expected at least 1 finding in svc/runner.go")
	}
	f := listResp.Items[0]
	if f.RouteHint != "POST /api/v1/export" || !strings.Contains(f.TaintHint, "跨文件2跳·鉴权缺失") {
		t.Fatalf("expected cross-file route & missing auth annotation, got route=%q taint=%q", f.RouteHint, f.TaintHint)
	}

	// Promote to task_source_sinks and verify HTTPMethod + RoutePath + AuthGap auto-populated!
	promoteBody, _ := json.Marshal(map[string]any{"task_id": taskID})
	rr = doReq(httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/code-audit/findings/%d/promote", f.ID), bytes.NewReader(promoteBody)))
	if rr.Code != http.StatusOK {
		t.Fatalf("promote status=%d body=%s", rr.Code, rr.Body.String())
	}
	page, err := srv.m.pg.ListSourceSinks(t.Context(), db.SourceSinkFilter{TaskID: taskID})
	if err != nil || page == nil || len(page.Items) != 1 {
		t.Fatalf("expected 1 promoted source sink, got page=%+v err=%v", page, err)
	}
	if page.Items[0].HTTPMethod != "POST" || page.Items[0].RoutePath != "/api/v1/export" || page.Items[0].AuthGap != "missing" {
		t.Fatalf("unexpected promoted source sink: %+v", page.Items[0])
	}
}
