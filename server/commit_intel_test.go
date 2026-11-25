package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCommitIntelLocalGitSilentPatchAndSecretLeak(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	srv, _, _ := managedTaskFixture(t)
	srv.jwtKey = []byte("test-commit-intel-jwt-secret-32bytes")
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

	// Initialize a real local git repository with 3 commits:
	// 1) benign initial commit
	// 2) silent security patch (vague commit message "cleanup helper", diff adds filepath.Clean + .. check)
	// 3) secret leak commit + explicit CVE commit
	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com",
			"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(repoDir, "download.go"), []byte("package app\nfunc Read(p string) string { return p }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial commit")

	// Silent security patch: innocent commit message, diff adds path traversal guard
	if err := os.WriteFile(filepath.Join(repoDir, "download.go"), []byte("package app\nimport (\n\"path/filepath\"\n\"strings\"\n)\nfunc Read(p string) string {\n clean := filepath.Clean(p)\n if strings.Contains(clean, \"..\") { return \"\" }\n return clean\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "refactor helper logic")

	// Explicit CVE + secret leak commit
	if err := os.WriteFile(filepath.Join(repoDir, "auth.go"), []byte("package app\nconst awsKey = \"AKIAIOSFODNN7EXAMPLE\"\nfunc checkAuth(token string) bool { return token != \"\" }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "Fix auth bypass CVE-2026-12345")

	// 1. Register local git repo in Commit Intel
	createBody, _ := json.Marshal(map[string]any{
		"name":     "local-sec-repo",
		"repo_url": repoDir,
		"provider": "git",
		"auto_ai":  false,
		"sync_now": false,
	})
	rr := doReq(httptest.NewRequest(http.MethodPost, "/api/commit-intel/repos", bytes.NewReader(createBody)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create repo status=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		Repo struct {
			ID int64 `json:"id"`
		} `json:"repo"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// 2. Sync repo synchronously
	rr = doReq(httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/commit-intel/repos/%d/sync", created.Repo.ID), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("sync repo status=%d body=%s", rr.Code, rr.Body.String())
	}
	var syncResp struct {
		Inserted        int `json:"inserted"`
		SecurityCommits int `json:"security_commits"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Inserted != 3 || syncResp.SecurityCommits < 2 {
		t.Fatalf("expected 3 commits & >=2 security commits, got %+v", syncResp)
	}

	// 3. Query security-only items and verify silent_patch & secret_leak + CVE
	rr = doReq(httptest.NewRequest(http.MethodGet, "/api/commit-intel/items?security_only=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("list items status=%d body=%s", rr.Code, rr.Body.String())
	}
	var itemsResp struct {
		Items []struct {
			ID       int64    `json:"id"`
			Message  string   `json:"message"`
			Category string   `json:"category"`
			CVERefs  []string `json:"cve_refs"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &itemsResp); err != nil {
		t.Fatal(err)
	}
	var sawSilent, sawSecretCVE bool
	for _, it := range itemsResp.Items {
		if it.Category == "silent_patch" {
			sawSilent = true
		}
		if it.Category == "secret_leak" && len(it.CVERefs) > 0 && it.CVERefs[0] == "CVE-2026-12345" {
			sawSecretCVE = true
		}
	}
	if !sawSilent || !sawSecretCVE {
		t.Fatalf("expected both silent_patch and secret_leak+CVE, got %+v", itemsResp.Items)
	}

	// 4. Star & update status + check stats endpoint
	patchBody := bytes.NewBufferString(`{"status":"confirmed","starred":true}`)
	rr = doReq(httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/commit-intel/items/%d", itemsResp.Items[0].ID), patchBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("patch item status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(httptest.NewRequest(http.MethodGet, "/api/commit-intel/stats", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("stats status=%d body=%s", rr.Code, rr.Body.String())
	}
}
