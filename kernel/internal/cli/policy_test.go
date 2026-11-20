package cliapp

import (
	"strings"
	"testing"

	"xbai/review"
)

func TestSafeVerificationCommandAllowlist(t *testing.T) {
	tests := []struct {
		command string
		allowed bool
	}{
		{"go test ./...", true},
		{"npm run lint", true},
		{"git diff --check", true},
		{"go test ./...; whoami", false},
		{"go test ./... && del important.txt", false},
		{"powershell -Command Get-ChildItem", false},
		{"git push origin main", false},
		{"npm install evil-package", false},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			if got := safeVerificationCommand(tt.command); got != tt.allowed {
				t.Fatalf("allowed=%v, want %v", got, tt.allowed)
			}
		})
	}
}

func TestSafeVerificationArgsRejectsOutsidePath(t *testing.T) {
	if safeVerificationArgs(`{"path":"../outside","commands":["go test ./..."]}`) {
		t.Fatal("outside verification path was accepted")
	}
	if safeVerificationArgs(`{"path":"pkg","commands":[]}`) {
		t.Fatal("empty command list must not allow implicit verification commands")
	}
}

func TestVerificationFailuresBecomeActionableReviewFindings(t *testing.T) {
	report := review.Report{Pass: true, Summary: "未发现需要修复的问题"}
	enforceVerificationChecks(&report, review.Evidence{Checks: []review.Check{{Command: "go test ./...", Status: "fail", Error: "exit status 1"}}})
	if report.Pass || !review.HasActionable(report) || !strings.Contains(report.Findings[0].Issue, "go test") {
		t.Fatalf("report = %#v", report)
	}
}

func TestIncompleteSnapshotBecomesReviewFinding(t *testing.T) {
	report := review.Report{Pass: true, Summary: "ok"}
	enforceEvidenceCompleteness(&report, review.Evidence{SnapshotError: "permission denied"})
	if report.Pass || len(report.Findings) != 1 || !strings.Contains(report.Findings[0].Evidence, "permission") {
		t.Fatalf("report = %#v", report)
	}
}

func TestTruncatedSnapshotBecomesNonActionableReviewFinding(t *testing.T) {
	report := review.Report{Pass: true, Summary: "ok"}
	enforceEvidenceCompleteness(&report, review.Evidence{SnapshotTruncated: true})
	if report.Pass || len(report.Findings) != 1 || review.HasActionable(report) {
		t.Fatalf("report = %#v", report)
	}
}
