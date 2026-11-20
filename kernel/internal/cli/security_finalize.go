package cliapp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	xbai "xbai/agentcore"
	pentestplan "xbai/plan"
	securityreport "xbai/report"
	models "xbai/scope"
)

func finalizeCodeAuditRun(st *state, result xbai.Result) (securityreport.SavedPaths, error) {
	if st == nil || strings.TrimSpace(st.dataDir) == "" || strings.TrimSpace(result.SessionID) == "" {
		return securityreport.SavedPaths{}, errors.New("code audit finalization requires state, data directory, and session id")
	}
	report := securityreport.Report{
		ID:      "code-audit-" + result.SessionID + "-" + time.Now().UTC().Format("20060102T150405.000000000Z"),
		Title:   "White-box security audit " + result.SessionID,
		Target:  filepath.ToSlash(st.root),
		Summary: result.Final,
	}
	paths, err := securityreport.SaveDraftReport(filepath.Join(st.dataDir, "security"), result.SessionID, report)
	if err != nil {
		return securityreport.SavedPaths{}, fmt.Errorf("save code audit security report: %w", err)
	}
	return paths, nil
}

func securityRunPurpose(f *flags) string {
	if f != nil && f.codeAuditMode {
		return "security_code_audit"
	}
	if f != nil && f.pentestMode {
		return "penetration_test"
	}
	return "xbai"
}

func restorePentestResume(st *state, f *flags, sessionID string) error {
	if st == nil || f == nil {
		return nil
	}
	plan, err := pentestplan.NewStore(filepath.Join(st.dataDir, "pentest_plans")).Load(strings.TrimSpace(sessionID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load resumed pentest scope: %w", err)
	}
	scopeSupplied := len(f.domains) > 0 || len(f.urls) > 0 || len(f.excludedTargets) > 0 || f.active || strings.TrimSpace(f.authorizationRef) != ""
	if scopeSupplied {
		if !equalStringSets(f.domains, plan.Scope.AllowedDomains) || !equalStringSets(f.urls, plan.Scope.AllowedURLs) || !equalStringSets(f.excludedTargets, plan.Scope.ExcludedTargets) || f.active != plan.Scope.ActiveTesting || strings.TrimSpace(f.authorizationRef) != plan.Scope.AuthorizationRef {
			return errors.New("resumed pentest scope differs from the saved authorization boundary; start a new pentest session")
		}
	} else {
		f.domains = append([]string(nil), plan.Scope.AllowedDomains...)
		f.urls = append([]string(nil), plan.Scope.AllowedURLs...)
		f.excludedTargets = append([]string(nil), plan.Scope.ExcludedTargets...)
		f.active = plan.Scope.ActiveTesting
		f.authorizationRef = plan.Scope.AuthorizationRef
	}
	f.pentestMode = true
	f.profile = xbai.CLIProfilePentest
	st.cfg.Runtime.ToolProfile = xbai.CLIProfilePentest
	return nil
}

func equalStringSets(left, right []string) bool {
	normalize := func(values []string) []string {
		seen := map[string]struct{}{}
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				seen[value] = struct{}{}
			}
		}
		out := make([]string, 0, len(seen))
		for value := range seen {
			out = append(out, value)
		}
		sort.Strings(out)
		return out
	}
	a, b := normalize(left), normalize(right)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var errPentestCoverageIncomplete = errors.New("pentest coverage is incomplete")
var arrayIndexPathPattern = regexp.MustCompile(`\[[0-9]+\]`)

type pentestRunArtifacts struct {
	Gate   pentestplan.GateResult    `json:"gate"`
	Report securityreport.SavedPaths `json:"report"`
}

func incompletePentestFinal(draft string, gate pentestplan.GateResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "渗透测试未完成：宿主 Gate 仍有 %d 个未解决项。\n", len(gate.Issues))
	limit := min(len(gate.Issues), 10)
	for _, issue := range gate.Issues[:limit] {
		fmt.Fprintf(&b, "- [%s/%s] %s\n", issue.Category, issue.ID, issue.Reason)
	}
	if len(gate.Issues) > limit {
		fmt.Fprintf(&b, "- 其余 %d 项见 pentest gate 与安全报告。\n", len(gate.Issues)-limit)
	}
	if strings.TrimSpace(draft) != "" {
		b.WriteString("\n以下为未通过 Gate 的 Agent 草稿，不代表测试完成：\n")
		b.WriteString(strings.TrimSpace(draft))
	}
	return strings.TrimSpace(b.String())
}

func finalizePentestRun(st *state, result xbai.Result, scope models.Scope) (pentestRunArtifacts, error) {
	if st == nil || strings.TrimSpace(st.dataDir) == "" || strings.TrimSpace(result.SessionID) == "" {
		return pentestRunArtifacts{}, errors.New("pentest finalization requires state, data directory, and session id")
	}
	plan, err := pentestplan.NewStore(filepath.Join(st.dataDir, "pentest_plans")).Load(result.SessionID)
	if err != nil {
		return pentestRunArtifacts{}, fmt.Errorf("load pentest coverage plan: %w", err)
	}
	plan, err = syncSecurityFindingsIntoPlan(st.dataDir, result.SessionID, plan)
	if err != nil {
		return pentestRunArtifacts{}, fmt.Errorf("synchronize security findings: %w", err)
	}
	gate, err := pentestplan.Gate(plan)
	if err != nil {
		return pentestRunArtifacts{}, fmt.Errorf("audit pentest coverage: %w", err)
	}
	gate = validatePentestEvidenceReferences(st.dataDir, result.SessionID, plan, gate)
	gateBody, _ := json.Marshal(gate)
	target := fmt.Sprintf("allowed_domains=%v allowed_urls=%v excluded_targets=%v", scope.AllowedDomains, scope.AllowedURLs, scope.ExcludedTargets)
	report := securityreport.Report{
		ID:      "pentest-" + result.SessionID + "-" + time.Now().UTC().Format("20060102T150405.000000000Z"),
		Title:   "Authorized penetration test " + result.SessionID,
		Target:  target,
		Summary: "Coverage gate: " + string(gateBody) + "\n\nAgent result:\n" + result.Final,
	}
	paths, reportErr := securityreport.SaveDraftReport(filepath.Join(st.dataDir, "security"), result.SessionID, report)
	artifacts := pentestRunArtifacts{Gate: gate, Report: paths}
	var gateErr error
	if !gate.Complete {
		gateErr = fmt.Errorf("%w: %d unresolved coverage items", errPentestCoverageIncomplete, len(gate.Issues))
	}
	if reportErr != nil {
		reportErr = fmt.Errorf("save pentest security report: %w", reportErr)
	}
	return artifacts, errors.Join(gateErr, reportErr)
}

func syncSecurityFindingsIntoPlan(dataDir, sessionID string, plan *pentestplan.Plan) (*pentestplan.Plan, error) {
	findings, err := securityreport.LoadDraft(filepath.Join(dataDir, "security"), sessionID)
	if err != nil {
		return nil, err
	}
	if len(findings) == 0 {
		return plan, nil
	}
	existing := map[string]pentestplan.Finding{}
	for _, finding := range plan.Findings {
		existing[finding.ID] = finding
	}
	updates := make([]pentestplan.Finding, 0, len(findings))
	for _, finding := range findings {
		item := existing[finding.ID]
		item.ID = finding.ID
		item.Title = finding.Title
		item.EvidenceIDs = mergeStrings(item.EvidenceIDs, finding.Evidence.IDs)
		switch finding.Status {
		case securityreport.StatusConfirmed:
			item.State = pentestplan.FindingConfirmed
		case securityreport.StatusFalsePositive:
			item.State = pentestplan.FindingFalsePositive
		default:
			item.State = pentestplan.FindingSuspected
		}
		updates = append(updates, item)
	}
	return pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans")).Upsert(sessionID, pentestplan.Patch{Findings: updates})
}
