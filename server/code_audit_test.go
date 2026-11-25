package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCodeAuditLocalScanTreePromoteAndUpload(t *testing.T) {
	srv, _, _ := managedTaskFixture(t)
	srv.jwtKey = []byte("test-code-audit-jwt-secret-32bytes")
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

	// Create a temp project directory with vulnerable Go, Java, Python & secret files.
	srcDir := t.TempDir()
	files := map[string]string{
		"api/order.go": `package api
import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)
func Register(mux *http.ServeMux, db *sql.DB) {
	mux.HandleFunc("/api/v1/orders", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_, _ = db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id=%s", id))
		_ = exec.Command("sh", "-c", "echo "+id).Run()
	})
}
`,
		"src/UserMapper.xml": `<select id="findUsers">SELECT * FROM users ORDER BY ${sortField}</select>`,
		"config/prod.env":    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
	}
	for rel, content := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Rules endpoint
	rr := doReq(httptest.NewRequest(http.MethodGet, "/api/code-audit/rules", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("rules status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 2. Create local project with auto_scan=true (static)
	createBody, _ := json.Marshal(map[string]any{
		"name":        "demo-app",
		"source_type": "local",
		"source_url":  srcDir,
		"auto_scan":   true,
		"scan_mode":   "static",
	})
	rr = doReq(httptest.NewRequest(http.MethodPost, "/api/code-audit/projects", bytes.NewReader(createBody)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create project status=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		Project struct {
			ID        int64          `json:"id"`
			FileCount int            `json:"file_count"`
			Languages map[string]int `json:"languages"`
		} `json:"project"`
		Scan struct {
			ID int64 `json:"id"`
		} `json:"scan"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Project.ID <= 0 || created.Project.FileCount != 3 {
		t.Fatalf("unexpected project=%+v", created.Project)
	}

	// 3. Poll until scan finishes
	deadline := time.Now().Add(10 * time.Second)
	var findings []struct {
		ID        int64  `json:"id"`
		RuleID    string `json:"rule_id"`
		Category  string `json:"category"`
		RouteHint string `json:"route_hint"`
		FilePath  string `json:"file_path"`
	}
	for time.Now().Before(deadline) {
		rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/projects/%d/scans", created.Project.ID), nil))
		var resp struct {
			Scans []struct {
				Status        string `json:"status"`
				FindingsCount int    `json:"findings_count"`
			} `json:"scans"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		if len(resp.Scans) > 0 && resp.Scans[0].Status == "completed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/findings?project_id=%d", created.Project.ID), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("findings status=%d body=%s", rr.Code, rr.Body.String())
	}
	var fResp struct {
		Items []struct {
			ID        int64  `json:"id"`
			RuleID    string `json:"rule_id"`
			Category  string `json:"category"`
			RouteHint string `json:"route_hint"`
			FilePath  string `json:"file_path"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &fResp); err != nil {
		t.Fatal(err)
	}
	findings = fResp.Items
	if len(findings) < 4 {
		t.Fatalf("expected >=4 findings (go sqli, go cmdi, mybatis sqli, aws key), got %d: %+v", len(findings), findings)
	}
	foundRoute := false
	for _, f := range findings {
		if f.FilePath == "api/order.go" && f.RouteHint == "/api/v1/orders" {
			foundRoute = true
		}
	}
	if !foundRoute {
		t.Fatalf("expected extracted route_hint=/api/v1/orders in findings: %+v", findings)
	}

	// 4. Tree & file read + traversal rejection
	rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/projects/%d/tree", created.Project.ID), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("tree status=%d", rr.Code)
	}
	rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/projects/%d/file?path=api/order.go", created.Project.ID), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("read file status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/code-audit/projects/%d/file?path=../../etc/passwd", created.Project.ID), nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for traversal, got %d", rr.Code)
	}

	// 5. Update finding status
	patchBody := bytes.NewBufferString(`{"status":"confirmed"}`)
	rr = doReq(httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/code-audit/findings/%d", findings[0].ID), patchBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("update finding status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 6. Upload zip archive project
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("app.py")
	_, _ = w.Write([]byte("import os\ndef run(x):\n    os.system('ping ' + x)\n"))
	_ = zw.Close()

	var formBuf bytes.Buffer
	mw := multipart.NewWriter(&formBuf)
	_ = mw.WriteField("name", "zip-demo")
	fw, _ := mw.CreateFormFile("file", "zip-demo.zip")
	_, _ = fw.Write(zipBuf.Bytes())
	_ = mw.Close()

	uploadReq := httptest.NewRequest(http.MethodPost, "/api/code-audit/projects/upload", &formBuf)
	uploadReq.Header.Set("Content-Type", mw.FormDataContentType())
	rr = doReq(uploadReq)
	if rr.Code != http.StatusCreated {
		t.Fatalf("upload zip status=%d body=%s", rr.Code, rr.Body.String())
	}
}
