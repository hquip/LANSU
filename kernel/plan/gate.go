package plan

import (
	"sort"
	"strings"
)

type StatusCounts struct {
	Total         int `json:"total"`
	Pending       int `json:"pending"`
	InProgress    int `json:"in_progress"`
	Tested        int `json:"tested"`
	Blocked       int `json:"blocked"`
	NotApplicable int `json:"not_applicable"`
}

func (c StatusCounts) Handled() int { return c.Tested + c.NotApplicable }

type CoverageSummary struct {
	Overall         StatusCounts `json:"overall"`
	Assets          StatusCounts `json:"assets"`
	Features        StatusCounts `json:"features"`
	Endpoints       StatusCounts `json:"endpoints"`
	IdentityRoles   StatusCounts `json:"identity_roles"`
	BusinessStates  StatusCounts `json:"business_states"`
	ParameterCases  StatusCounts `json:"parameter_cases"`
	PayloadFamilies StatusCounts `json:"payload_families"`
	TestCases       StatusCounts `json:"test_cases"`
}

type GateIssue struct {
	Category string `json:"category"`
	ID       string `json:"id"`
	Reason   string `json:"reason"`
}

type GateResult struct {
	Complete bool            `json:"complete"`
	Coverage CoverageSummary `json:"coverage"`
	Issues   []GateIssue     `json:"issues"`
}

// Validate applies structural, relationship, count, and size limits.
func Validate(plan *Plan) error {
	_, err := canonicalPlan(plan)
	return err
}

// Coverage returns deterministic progress totals for every tracked category.
func Coverage(plan *Plan) (CoverageSummary, error) {
	canonical, err := canonicalPlan(plan)
	if err != nil {
		return CoverageSummary{}, err
	}
	return coverageOf(canonical), nil
}

// Gate reports whether a plan can be declared complete. Every coverage item
// must be tested or not_applicable, and every confirmed finding must have an
// evidence-backed tested retest.
func Gate(plan *Plan) (GateResult, error) {
	canonical, err := canonicalPlan(plan)
	if err != nil {
		return GateResult{}, err
	}
	result := GateResult{Coverage: coverageOf(canonical)}
	if len(canonical.Scope.AllowedDomains) == 0 && len(canonical.Scope.AllowedURLs) == 0 {
		result.Issues = append(result.Issues, GateIssue{Category: "scope", ID: "inventory", Reason: "scope has no allowed target"})
	}
	for _, required := range []struct {
		category string
		count    int
	}{
		{"asset", len(canonical.Assets)},
		{"feature", len(canonical.Features)},
		{"endpoint", len(canonical.Endpoints)},
		{"identity_role", len(canonical.IdentityRoles)},
		{"business_state", len(canonical.BusinessStates)},
		{"parameter_case", len(canonical.ParameterCases)},
		{"payload_family", len(canonical.PayloadFamilies)},
		{"test_case", len(canonical.TestCases)},
	} {
		if required.count == 0 {
			result.Issues = append(result.Issues, GateIssue{Category: required.category, ID: "inventory", Reason: "coverage inventory is empty"})
		}
	}
	waiverByRecord := make(map[string]Waiver, len(canonical.Waivers))
	for _, waiver := range canonical.Waivers {
		waiverByRecord[waiver.Category+"\x00"+waiver.RecordID] = waiver
	}
	add := func(category, id string, status Status, evidence []string, reason string) {
		switch status {
		case StatusTested:
			if len(evidence) == 0 {
				result.Issues = append(result.Issues, GateIssue{Category: category, ID: id, Reason: "tested item has no evidence"})
			}
		case StatusNotApplicable:
			if strings.TrimSpace(reason) == "" {
				result.Issues = append(result.Issues, GateIssue{Category: category, ID: id, Reason: "not_applicable item has no reason"})
			}
			if _, exists := waiverByRecord[category+"\x00"+id]; !exists {
				result.Issues = append(result.Issues, GateIssue{Category: category, ID: id, Reason: "not_applicable item has no operator waiver"})
			}
		default:
			result.Issues = append(result.Issues, GateIssue{Category: category, ID: id, Reason: "status is " + string(status)})
		}
	}
	for _, item := range canonical.Assets {
		add("asset", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	for _, item := range canonical.Features {
		add("feature", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	for _, item := range canonical.Endpoints {
		add("endpoint", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	for _, item := range canonical.IdentityRoles {
		add("identity_role", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	for _, item := range canonical.BusinessStates {
		add("business_state", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	for _, item := range canonical.ParameterCases {
		add("parameter_case", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	for _, item := range canonical.PayloadFamilies {
		add("payload_family", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
	}
	attestationByCase := map[string]Attestation{}
	for _, attestation := range canonical.Attestations {
		attestationByCase[attestation.TestCaseID] = attestation
	}
	for _, item := range canonical.TestCases {
		add("test_case", item.ID, item.Status, item.EvidenceIDs, item.BlockReason)
		if item.Status == StatusTested {
			if _, exists := attestationByCase[item.ID]; !exists {
				result.Issues = append(result.Issues, GateIssue{Category: "test_case_attestation", ID: item.ID, Reason: "tested case has no operator attestation"})
			}
		}
	}
	for _, required := range []struct {
		category string
		counts   StatusCounts
	}{
		{"endpoint", result.Coverage.Endpoints},
		{"parameter_case", result.Coverage.ParameterCases},
		{"payload_family", result.Coverage.PayloadFamilies},
		{"test_case", result.Coverage.TestCases},
	} {
		if required.counts.Total > 0 && required.counts.Tested == 0 {
			result.Issues = append(result.Issues, GateIssue{Category: required.category, ID: "coverage", Reason: "category has no tested item"})
		}
	}
	testCaseKeys := make(map[string]struct{}, len(canonical.TestCases))
	for _, item := range canonical.TestCases {
		testCaseKeys[testCaseKey(item.EndpointID, item.IdentityRoleID, item.BusinessStateID, item.ParameterCaseID, item.PayloadFamilyID)] = struct{}{}
	}
	expectedCombinations := 0
	for _, parameter := range canonical.ParameterCases {
		if len(parameter.IdentityRoleIDs) == 0 || len(parameter.BusinessStateIDs) == 0 || len(parameter.PayloadFamilyIDs) == 0 {
			result.Issues = append(result.Issues, GateIssue{Category: "test_case", ID: parameter.ID, Reason: "parameter coverage matrix is missing role, business state, or payload family"})
			continue
		}
		var ok bool
		expectedCombinations, ok = addCoverageCombinations(expectedCombinations, len(parameter.IdentityRoleIDs), len(parameter.BusinessStateIDs), len(parameter.PayloadFamilyIDs))
		if !ok {
			result.Issues = append(result.Issues, GateIssue{Category: "test_case", ID: "coverage_limit", Reason: "declared coverage matrix exceeds the test-case limit"})
			break
		}
		for _, roleID := range parameter.IdentityRoleIDs {
			for _, stateID := range parameter.BusinessStateIDs {
				for _, payloadID := range parameter.PayloadFamilyIDs {
					key := testCaseKey(parameter.EndpointID, roleID, stateID, parameter.ID, payloadID)
					if _, exists := testCaseKeys[key]; !exists {
						result.Issues = append(result.Issues, GateIssue{Category: "test_case", ID: key, Reason: "declared role/state/parameter/payload combination has no test case"})
					}
				}
			}
		}
	}
	for _, payload := range canonical.PayloadFamilies {
		if payload.Status != StatusNotApplicable && len(payload.ParameterCaseIDs) == 0 {
			result.Issues = append(result.Issues, GateIssue{Category: "payload_family", ID: payload.ID, Reason: "payload family has no declared parameter case"})
		}
	}
	for _, finding := range canonical.Findings {
		if finding.State != FindingConfirmed && finding.State != FindingResolved {
			continue
		}
		switch {
		case len(finding.EvidenceIDs) == 0:
			result.Issues = append(result.Issues, GateIssue{Category: "finding", ID: finding.ID, Reason: "confirmed finding has no evidence"})
		case finding.Retest == nil:
			result.Issues = append(result.Issues, GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "confirmed finding has no retest"})
		case finding.Retest.Status != StatusTested:
			result.Issues = append(result.Issues, GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "confirmed finding retest status is " + string(finding.Retest.Status)})
		case len(finding.Retest.EvidenceIDs) == 0:
			result.Issues = append(result.Issues, GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "confirmed finding retest has no evidence"})
		}
	}
	sort.Slice(result.Issues, func(i, j int) bool {
		if result.Issues[i].Category != result.Issues[j].Category {
			return result.Issues[i].Category < result.Issues[j].Category
		}
		return result.Issues[i].ID < result.Issues[j].ID
	})
	result.Complete = len(result.Issues) == 0
	return result, nil
}
