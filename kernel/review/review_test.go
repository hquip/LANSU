package review

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseReviewJSONWithFenceAndNormalizesPass(t *testing.T) {
	raw := "审查结果：\n```json\n{\"pass\":true,\"summary\":\"看起来完成\",\"findings\":[{\"severity\":\"high\",\"issue\":\"缺少错误处理\",\"evidence\":\"error path returns nil\"}]}\n```"
	report, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if report.Pass || len(report.Findings) != 1 || report.Findings[0].Severity != "high" {
		t.Fatalf("report = %#v", report)
	}
	if !HasActionable(report) {
		t.Fatal("high finding should be actionable")
	}
}

func TestParseRejectsNonJSON(t *testing.T) {
	report, err := Parse("无法判断")
	if err == nil || report.Pass || report.Raw != "无法判断" {
		t.Fatalf("report=%#v err=%v", report, err)
	}
}

func TestParseRejectsReportWithoutPassField(t *testing.T) {
	report, err := Parse(`{"summary":"looks fine","findings":[]}`)
	if err == nil || report.Pass || !strings.Contains(report.Summary, "pass") {
		t.Fatalf("report=%#v err=%v", report, err)
	}
}

func TestParseRejectsNullPassField(t *testing.T) {
	report, err := Parse(`{"pass":null,"summary":"ambiguous"}`)
	if err == nil || report.Pass || !strings.Contains(report.Summary, "布尔") {
		t.Fatalf("report=%#v err=%v", report, err)
	}
}

func TestParseRedactsSensitiveLiteralsFromRawAndFinding(t *testing.T) {
	report, err := Parse(`{"pass":false,"summary":"token=summary-secret","findings":[{"severity":"high","issue":"password=issue-secret","evidence":"authorization: Bearer bearer-secret"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{report.Raw, report.Summary, report.Findings[0].Issue, report.Findings[0].Evidence} {
		if strings.Contains(value, "secret") {
			t.Fatalf("sensitive value leaked in parsed report: %q", value)
		}
	}
}

func TestParseBoundsAndSanitizesFindingFields(t *testing.T) {
	longIssue := strings.Repeat("x", MaxFindingField+100)
	raw := `{"pass":true,"summary":"ok","findings":[{"severity":"unknown","file":"../secret.txt","line":-2,"issue":"` + longIssue + `"}]}`
	report, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if report.Pass || report.Findings[0].File != "" || report.Findings[0].Line != 0 || len(report.Findings[0].Issue) > MaxFindingField {
		t.Fatalf("sanitized report = %#v", report)
	}
	if HasActionable(report) {
		t.Fatal("finding without evidence must not trigger automatic repair")
	}
	if len(report.Raw) > MaxReportRawBytes {
		t.Fatalf("raw output was not bounded: %d", len(report.Raw))
	}
}

func TestCollectNonGitFallsBackToFileList(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := Collect(context.Background(), CollectOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if ev.Root != root || ev.FileMode != "inventory" || len(ev.ChangedFiles) != 1 || ev.ChangedFiles[0] != "main.go" {
		t.Fatalf("evidence = %#v", ev)
	}
}

func TestCollectNoExternalProcessesIgnoresGitAndVerification(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := Collect(context.Background(), CollectOptions{
		Root: root, NoExternalProcesses: true, Verify: true,
		VerifyCommands: []string{"go test ./..."},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ev.GitAvailable || len(ev.Checks) != 0 || ev.FileMode != "inventory" || !strings.Contains(ev.Status, "external process") || !containsString(ev.ChangedFiles, "main.go") {
		t.Fatalf("no-external-process collection executed or lost static inventory: %#v", ev)
	}
}

func TestCaptureSnapshotAndChangedFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a.txt")
	if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := CaptureSnapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := CaptureSnapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	changed := changedFromSnapshot(before, after)
	if !containsString(changed, "a.txt") || !containsString(changed, "b.txt") {
		t.Fatalf("changed = %#v", changed)
	}
}

func TestCaptureSnapshotFingerprintsLargeFilesWithSameSize(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "large.bin")
	body := []byte(strings.Repeat("a", snapshotMaxFileBytes+snapshotHashWindow))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := CaptureSnapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	body[0] = 'b'
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := CaptureSnapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	if first["large.bin"].Size != second["large.bin"].Size || first["large.bin"].SHA256 == second["large.bin"].SHA256 {
		t.Fatalf("large-file fingerprint did not detect same-size change: first=%#v second=%#v", first["large.bin"], second["large.bin"])
	}
}

func TestCollectGitDiffAndCheck(t *testing.T) {
	root := t.TempDir()
	if _, err := runGit(context.Background(), root, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := Collect(context.Background(), CollectOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !ev.GitAvailable || !strings.Contains(ev.Status, "a.txt") && len(ev.ChangedFiles) == 0 {
		t.Fatalf("git evidence = %#v", ev)
	}
}

func TestCollectUnbornGitRepositoryDoesNotReportBogusDiffError(t *testing.T) {
	root := t.TempDir()
	if _, err := runGit(context.Background(), root, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ev, err := Collect(context.Background(), CollectOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if ev.DiffCheck != "clean" {
		t.Fatalf("diff check = %q, want clean", ev.DiffCheck)
	}
}

func TestParseChangedFilesPreservesStatusPaths(t *testing.T) {
	status := "## main\n M dir/unstaged.go\nM  staged.go\n?? new file.txt\nR  old.go -> renamed.go\n"
	got := parseChangedFiles(status)
	want := []string{"dir/unstaged.go", "new file.txt", "renamed.go", "staged.go"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("changed files = %#v, want %#v", got, want)
	}
}

func TestCollectIncludesStagedAndUntrackedDiff(t *testing.T) {
	root := t.TempDir()
	if _, err := runGit(context.Background(), root, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	// Configure an identity locally so the fixture can create a HEAD.
	for _, args := range [][]string{{"config", "user.email", "test@example.invalid"}, {"config", "user.name", "Agent Test"}} {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git config: %v: %s", err, output)
		}
	}
	tracked := filepath.Join(root, "tracked.txt")
	if err := os.WriteFile(tracked, []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(context.Background(), root, "add", "tracked.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(context.Background(), root, "commit", "-qm", "base"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tracked, []byte("staged-change\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(context.Background(), root, "add", "tracked.txt"); err != nil {
		t.Fatal(err)
	}
	untracked := filepath.Join(root, "new.txt")
	if err := os.WriteFile(untracked, []byte("untracked-content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := Collect(context.Background(), CollectOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !containsString(ev.ChangedFiles, "tracked.txt") || !containsString(ev.ChangedFiles, "new.txt") {
		t.Fatalf("changed files = %#v", ev.ChangedFiles)
	}
	if !containsString(ev.UntrackedFiles, "new.txt") || !strings.Contains(ev.Diff, "untracked-content") || !strings.Contains(ev.Diff, "staged-change") {
		t.Fatalf("diff omitted staged/untracked content: %#v", ev)
	}
}

func TestPromptContainsEvidenceAndSchema(t *testing.T) {
	prompt := Prompt("修复 bug", "已完成", Evidence{Root: "C:/repo", Status: "clean", DiffCheck: "clean", ChangedFiles: []string{"a.go"}, Diff: "diff --git"})
	for _, want := range []string{"修复 bug", "已完成", "a.go", "findings", "只输出 JSON"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing %q", want)
		}
	}
}

func TestVerificationCommandAllowlistIsFailClosed(t *testing.T) {
	tests := map[string]bool{
		"go test ./...":                     true,
		"go vet ./...":                      true,
		"python -m pytest":                  true,
		"npm run lint":                      true,
		"go test ./...; whoami":             false,
		"go test ./... -exec evil":          false,
		"npm install something":             false,
		"git push origin main":              false,
		"powershell -Command Get-ChildItem": false,
	}
	for command, want := range tests {
		if got := IsSafeVerificationCommand(command); got != want {
			t.Errorf("IsSafeVerificationCommand(%q)=%v, want %v", command, got, want)
		}
	}
}

func TestVerifyRunsDirectCommandWithBoundedOutput(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.invalid/check\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := Verify(context.Background(), root, []string{"go test ./..."}, 1, time.Minute)
	if len(checks) != 1 || checks[0].Command != "go test ./..." {
		t.Fatalf("checks = %#v", checks)
	}
	if checks[0].Status != "pass" {
		t.Fatalf("go test in empty directory should pass, got %#v", checks[0])
	}
}

func TestVerifyReportsBlockedExplicitCommand(t *testing.T) {
	checks := Verify(context.Background(), t.TempDir(), []string{"rm -rf ."}, 1, time.Second)
	if len(checks) != 1 || checks[0].Status != "blocked" {
		t.Fatalf("checks = %#v", checks)
	}
}

func TestSanitizedEnvironmentOmitsCredentialVariables(t *testing.T) {
	t.Setenv("AGENT_TEST_TOKEN", "should-not-reach-check")
	values := sanitizedEnvironment()
	for _, value := range values {
		if strings.HasPrefix(value, "AGENT_TEST_TOKEN=") {
			t.Fatal("credential variable was retained")
		}
	}
}

func TestSensitiveDiffContentIsRedacted(t *testing.T) {
	diff := "diff --git a/.env b/.env\n+SECRET=do-not-send\n" +
		"diff --git a/main.go b/main.go\n+package main\n"
	redacted := redactSensitiveDiff(diff)
	if strings.Contains(redacted, "do-not-send") || !strings.Contains(redacted, "sensitive diff omitted") || !strings.Contains(redacted, "package main") {
		t.Fatalf("redacted diff = %q", redacted)
	}
}

func TestSensitiveLiteralsAreRedactedFromReviewEvidence(t *testing.T) {
	input := "api_key=super-secret token: bearer-secret password='hidden-value'\npackage main"
	got := redactSensitiveLiterals(input)
	if strings.Contains(got, "super-secret") || strings.Contains(got, "bearer-secret") || strings.Contains(got, "hidden-value") {
		t.Fatalf("sensitive literals leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "package main") {
		t.Fatalf("redaction removed useful context: %q", got)
	}
}

func TestReviewExcludedPathCoversInternalAndCredentialFiles(t *testing.T) {
	for _, path := range []string{".agent/data/session.json", ".git/config", ".env.local", ".ssh/id_ed25519", "cert.pem", "terraform.tfstate"} {
		if !IsReviewExcludedPath(path) {
			t.Errorf("path %q was not excluded", path)
		}
	}
	if IsReviewExcludedPath("internal/review/review.go") {
		t.Fatal("ordinary source file was unexpectedly excluded")
	}
}

func TestSaveWritesParseableReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reviews", "r.json")
	want := Report{Pass: true, Summary: "ok"}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(body, &got); err != nil || !got.Pass {
		t.Fatalf("body=%s got=%#v err=%v", body, got, err)
	}
}

func TestBuildAndSaveReflectionIsBoundedAndRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reviews", "r.md")
	report := Report{
		Pass:    false,
		Summary: "token=summary-secret",
		Findings: []Finding{{
			Severity: "high", File: "main.go", Line: 12,
			Issue: "password=issue-secret", Recommendation: "rotate secret",
			Evidence: "authorization: Bearer evidence-secret",
		}},
		CreatedAt: time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC),
	}
	content := BuildReflection(ReflectionOptions{
		Goal: "fix token=goal-secret", Final: "done", Evidence: Evidence{
			Root: "C:/repo", Status: "clean", ChangedFiles: []string{"main.go"},
			Checks: []Check{{Command: "go test ./...", Status: "pass"}},
		}, Report: report,
	})
	for _, leaked := range []string{"summary-secret", "goal-secret", "issue-secret", "evidence-secret"} {
		if strings.Contains(content, leaked) {
			t.Fatalf("reflection leaked %q: %q", leaked, content)
		}
	}
	if !strings.Contains(content, "main.go") || !strings.Contains(content, "Next step") {
		t.Fatalf("reflection content=%q", content)
	}
	if len(content) > 24000 {
		t.Fatalf("reflection exceeds bound: %d", len(content))
	}
	if err := SaveReflection(path, content); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != content {
		t.Fatalf("saved reflection mismatch: err=%v", err)
	}
}

func TestDeterministicReportFailsClosedWithoutAutomaticActionability(t *testing.T) {
	report := DeterministicReport(Evidence{Root: "C:/repo"})
	if report.Pass || len(report.Findings) != 1 || HasActionable(report) {
		t.Fatalf("deterministic report = %#v", report)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
