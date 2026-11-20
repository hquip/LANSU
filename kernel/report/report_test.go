package report

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func baseFinding() Finding {
	return Finding{
		AssessmentType: AssessmentBlackBox,
		Title:          "SQL injection in account lookup", Category: "injection", CWE: "89",
		Severity: "high", Confidence: 0.95, Status: StatusConfirmed,
		Target: "POST /api/account", Impact: "Database records can be read.",
		Evidence:    Evidence{Request: "POST /api/account\nAuthorization: Bearer top-secret\nCookie: session=cookie-secret\n\nid=1'", Response: "HTTP/1.1 500", Reproduction: []string{"Send the request twice"}},
		Remediation: "Use a parameterized query.", Verification: "Repeat with quotes and verify no SQL error.",
		CreatedAt: time.Date(2026, 8, 31, 1, 2, 3, 0, time.UTC),
	}
}

func TestConfirmedRequiresEvidenceAndWhiteBoxTrace(t *testing.T) {
	f := baseFinding()
	f.Evidence = Evidence{}
	if err := f.Normalize(); err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("confirmed finding without evidence accepted: %v", err)
	}

	f = baseFinding()
	f.AssessmentType = AssessmentWhiteBox
	f.Location = Location{File: "handler.go", Line: 20}
	if err := f.Normalize(); err == nil || !strings.Contains(err.Error(), "source") {
		t.Fatalf("confirmed white-box finding without flow accepted: %v", err)
	}

	f.Source = Location{File: "handler.go", Line: 20}
	f.Trace = []TraceStep{{Location: Location{File: "service.go", Line: 31}, Note: "user input propagated"}}
	f.Sink = Location{File: "repo.go", Line: 44}
	f.Location = Location{}
	if err := f.Normalize(); err != nil {
		t.Fatalf("valid confirmed white-box finding rejected: %v", err)
	}
}

func TestValidateRejectsInvalidConfidenceCWEAndOversizedLocation(t *testing.T) {
	for _, confidence := range []float64{math.NaN(), math.Inf(1), -0.1, 1.1} {
		f := baseFinding()
		f.Confidence = confidence
		if err := f.Normalize(); err == nil {
			t.Fatalf("confidence %v accepted", confidence)
		}
	}
	f := baseFinding()
	f.CWE = "CWE-not-a-number"
	if err := f.Normalize(); err == nil {
		t.Fatal("invalid CWE accepted")
	}
	f = baseFinding()
	f.Location.URL = strings.Repeat("x", MaxFieldBytes+1)
	if err := f.Normalize(); err == nil {
		t.Fatal("oversized location accepted")
	}
}

func TestFingerprintStableAndIgnoresEvidenceAndTime(t *testing.T) {
	a := baseFinding()
	b := baseFinding()
	b.Title = "Different wording"
	b.Evidence.Response = "different response"
	b.CreatedAt = b.CreatedAt.Add(time.Hour)
	if err := a.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := b.Normalize(); err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint != b.Fingerprint || a.ID != b.ID {
		t.Fatalf("fingerprint changed: %s/%s", a.Fingerprint, b.Fingerprint)
	}
	b.Target = "POST /api/other"
	if err := b.Normalize(); err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("distinct targets share fingerprint")
	}
}

func TestMergeFindingsIsDeterministic(t *testing.T) {
	a := baseFinding()
	a.Status = StatusSuspected
	a.Severity = "medium"
	a.Confidence = 0.5
	a.Evidence = Evidence{Reproduction: []string{"step A"}}
	b := baseFinding()
	b.Evidence.Reproduction = []string{"step B", "step A"}
	one, err := MergeFindings([]Finding{a, b})
	if err != nil {
		t.Fatal(err)
	}
	two, err := MergeFindings([]Finding{b, a})
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 || len(two) != 1 {
		t.Fatalf("dedup lengths: %d %d", len(one), len(two))
	}
	j1, _ := json.Marshal(one)
	j2, _ := json.Marshal(two)
	if string(j1) != string(j2) {
		t.Fatalf("merge depends on input order:\n%s\n%s", j1, j2)
	}
	if one[0].Status != StatusConfirmed || one[0].Severity != "high" || len(one[0].Evidence.Reproduction) != 2 {
		t.Fatalf("merged finding lost stronger evidence: %#v", one[0])
	}
}

func TestSaveRedactsAndEscapesMaliciousText(t *testing.T) {
	f := baseFinding()
	f.Title = `</h2><script>alert(1)</script> # injected`
	f.Impact = "password=hunter2\n# fake heading\n```html\n<img src=x onerror=alert(1)>\n```"
	f.Evidence.Response = `{"jwt":"jwt-secret","client_secret":"client-secret","session_id":"session-secret","csrf":"csrf-secret","safe":"kept"}`
	r := Report{ID: "audit-1", Title: "Security <Report>", Summary: "authorization: secret-value", Findings: []Finding{f}, CreatedAt: f.CreatedAt}
	paths, err := Save(t.TempDir(), r)
	if err != nil {
		t.Fatal(err)
	}
	jsonBody, err := os.ReadFile(paths.JSON)
	if err != nil {
		t.Fatal(err)
	}
	mdBody, err := os.ReadFile(paths.Markdown)
	if err != nil {
		t.Fatal(err)
	}
	combined := string(jsonBody) + string(mdBody)
	for _, secret := range []string{"top-secret", "cookie-secret", "hunter2", "secret-value", "jwt-secret", "client-secret", "session-secret", "csrf-secret"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("saved report leaked %q", secret)
		}
	}
	if strings.Contains(string(mdBody), "<script>") || strings.Contains(string(mdBody), "<img") || strings.Contains(string(mdBody), "\n# fake heading") || strings.Contains(string(mdBody), "```html") {
		t.Fatalf("unsafe Markdown output:\n%s", mdBody)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBody, &decoded); err != nil {
		t.Fatalf("JSON invalid: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{paths.JSON, paths.Markdown} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0077 != 0 {
				t.Fatalf("%s permissions %#o", path, info.Mode().Perm())
			}
		}
	}
}

func TestSaveRejectsOversizeAndExistingOrSymlinkTarget(t *testing.T) {
	f := baseFinding()
	f.Evidence.Request = strings.Repeat("x", MaxEvidenceBytes+1)
	if _, err := Save(t.TempDir(), Report{ID: "oversize", Title: "test", Findings: []Finding{f}}); err == nil {
		t.Fatal("oversized evidence accepted")
	}

	dir := t.TempDir()
	f = baseFinding()
	report := Report{ID: "fixed", Title: "test", Findings: []Finding{f}}
	if _, err := Save(dir, report); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(dir, report); err == nil {
		t.Fatal("existing report was overwritten")
	}

	symlinkDir := t.TempDir()
	target := filepath.Join(symlinkDir, "elsewhere")
	if err := os.WriteFile(target, []byte("do not replace"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(symlinkDir, "link.json")
	if err := os.Symlink(target, link); err == nil {
		if err := writePrivateAtomic(link, []byte("bad")); err == nil {
			t.Fatal("symlink target accepted")
		}
	}
}

func TestConcurrentSaveDoesNotClobberReport(t *testing.T) {
	dir := t.TempDir()
	report := Report{ID: "same", Title: "test", Findings: []Finding{baseFinding()}}
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := Save(dir, report)
			results <- err
		}()
	}
	var successes int
	for i := 0; i < 2; i++ {
		if <-results == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful saves = %d, want 1", successes)
	}
	for _, name := range []string{"same.json", "same.md"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("missing complete %s: %v", name, err)
		}
	}
}
