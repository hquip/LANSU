package plan

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func completeTestPlan() *Plan {
	allKinds := []ParameterKind{
		ParameterVersion, ParameterName, ParameterResponseDriven, ParameterNested,
		ParameterArray, ParameterMultipart, ParameterJSON, ParameterForm,
		ParameterCookie, ParameterHeader, ParameterQuery, ParameterPath,
	}
	plan := &Plan{
		Version: CurrentVersion,
		ID:      "audit-1",
		Scope: ScopeSnapshot{
			AllowedDomains:   []string{"api.example.test", "example.test", "api.example.test"},
			AllowedURLs:      []string{"https://example.test/v1"},
			ExcludedTargets:  []string{"admin.example.test"},
			ActiveTesting:    true,
			AuthorizationRef: "ticket-123",
		},
		Assets: []Asset{{
			ID: "asset-web", Name: "Web", Kind: "application", Target: "example.test",
			Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		Features: []Feature{{
			ID: "feature-orders", AssetID: "asset-web", Name: "Orders", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		IdentityRoles: []IdentityRole{{
			ID: "role-user", Name: "User", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		BusinessStates: []BusinessState{{
			ID: "state-open", FeatureID: "feature-orders", Name: "Open order", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		Endpoints: []Endpoint{{
			ID: "endpoint-order", FeatureID: "feature-orders", Method: "get", Path: "/orders/{id}",
			IdentityRoleIDs: []string{"role-user"}, BusinessStateIDs: []string{"state-open"}, Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		ParameterCases: []ParameterCase{{
			ID: "param-id", EndpointID: "endpoint-order", Name: "id", Kinds: allKinds,
			IdentityRoleIDs: []string{"role-user"}, BusinessStateIDs: []string{"state-open"},
			PayloadFamilyIDs: []string{"payload-access"}, Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		PayloadFamilies: []PayloadFamily{{
			ID: "payload-access", Name: "Authorization boundary", ParameterCaseIDs: []string{"param-id"}, Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"},
		}},
		TestCases: []TestCase{{
			ID: "case-order-user-open-id-access", EndpointID: "endpoint-order", IdentityRoleID: "role-user",
			BusinessStateID: "state-open", ParameterCaseID: "param-id", PayloadFamilyID: "payload-access",
			Status: StatusTested, EvidenceIDs: []string{"request:ev-proof", "response:ev-proof"},
		}},
		Attestations: []Attestation{{
			ID: "attest-order-user", TestCaseID: "case-order-user-open-id-access",
			RequestEvidenceID: "request:ev-proof", ResponseEvidenceID: "response:ev-proof",
			PayloadVariant: "baseline", ResponseDriven: true, ParameterNameTested: true, VersionTested: true,
			Source: "operator_cli", CreatedAt: time.Date(2026, 8, 31, 1, 2, 3, 0, time.UTC),
		}},
		Findings: []Finding{{
			ID: "finding-idor", Title: "Cross-account order access", State: FindingConfirmed,
			EndpointIDs: []string{"endpoint-order"}, ParameterCaseIDs: []string{"param-id"}, EvidenceIDs: []string{"event:ev-proof"},
			Retest: &Retest{Status: StatusTested, EvidenceIDs: []string{"event:ev-retest"}},
		}},
	}
	digest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		panic(err)
	}
	plan.Attestations[0].BindingDigest = digest
	return plan
}

func cloneTestPlan(t *testing.T, plan *Plan) *Plan {
	t.Helper()
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var out Plan
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestCoverageAndGateCompletePlan(t *testing.T) {
	plan := completeTestPlan()
	coverage, err := Coverage(plan)
	if err != nil {
		t.Fatalf("Coverage: %v", err)
	}
	if coverage.Overall.Total != 8 || coverage.Overall.Tested != 8 || coverage.Overall.Handled() != 8 {
		t.Fatalf("unexpected overall coverage: %+v", coverage.Overall)
	}
	if coverage.Endpoints.Total != 1 || coverage.ParameterCases.Tested != 1 || coverage.IdentityRoles.Tested != 1 || coverage.BusinessStates.Tested != 1 {
		t.Fatalf("coverage omitted required dimensions: %+v", coverage)
	}
	gate, err := Gate(plan)
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	if !gate.Complete || len(gate.Issues) != 0 {
		t.Fatalf("complete plan was blocked: %+v", gate)
	}
}

func TestGateRejectsVacuouslyCompleteEmptyInventory(t *testing.T) {
	gate, err := Gate(&Plan{ID: "empty-plan", Scope: ScopeSnapshot{}})
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	if gate.Complete || len(gate.Issues) != 9 {
		t.Fatalf("empty inventory passed gate: %+v", gate)
	}
	if gate.Issues[0].Category != "asset" || gate.Issues[len(gate.Issues)-1].Category != "test_case" {
		t.Fatalf("gate issues are not stable: %+v", gate.Issues)
	}
}

func TestGateBlocksEveryUnfinishedCoverageDimension(t *testing.T) {
	tests := []struct {
		name     string
		category string
		mutate   func(*Plan)
	}{
		{"asset", "asset", func(p *Plan) { p.Assets[0].Status = StatusPending }},
		{"feature", "feature", func(p *Plan) { p.Features[0].Status = StatusInProgress }},
		{"endpoint", "endpoint", func(p *Plan) { p.Endpoints[0].Status = StatusPending }},
		{"identity", "identity_role", func(p *Plan) { p.IdentityRoles[0].Status = StatusInProgress }},
		{"business state", "business_state", func(p *Plan) { p.BusinessStates[0].Status = StatusPending }},
		{"parameter", "parameter_case", func(p *Plan) { p.ParameterCases[0].Status = StatusInProgress }},
		{"payload family", "payload_family", func(p *Plan) { p.PayloadFamilies[0].Status = StatusPending }},
		{"test case", "test_case", func(p *Plan) { p.TestCases[0].Status = StatusPending }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := cloneTestPlan(t, completeTestPlan())
			tc.mutate(plan)
			gate, err := Gate(plan)
			if err != nil {
				t.Fatalf("Gate: %v", err)
			}
			found := false
			for _, issue := range gate.Issues {
				found = found || issue.Category == tc.category
			}
			if gate.Complete || !found {
				t.Fatalf("unfinished %s did not block completion: %+v", tc.category, gate)
			}
		})
	}
}

func TestGateRequiresEvidenceForTestedItemsAndReasonForNotApplicable(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	plan.Features[0].EvidenceIDs = nil
	gate, err := Gate(plan)
	if err != nil || gate.Complete || len(gate.Issues) != 1 || gate.Issues[0].Reason != "tested item has no evidence" {
		t.Fatalf("tested item without evidence passed: gate=%+v err=%v", gate, err)
	}

	plan = cloneTestPlan(t, completeTestPlan())
	plan.Features[0].Status = StatusNotApplicable
	plan.Features[0].BlockReason = ""
	gate, err = Gate(plan)
	missingReason, missingWaiver := false, false
	for _, issue := range gate.Issues {
		missingReason = missingReason || issue.Reason == "not_applicable item has no reason"
		missingWaiver = missingWaiver || issue.Reason == "not_applicable item has no operator waiver"
	}
	if err != nil || gate.Complete || len(gate.Issues) != 2 || !missingReason || !missingWaiver {
		t.Fatalf("not_applicable item without reason passed: gate=%+v err=%v", gate, err)
	}
	plan.Features[0].BlockReason = "feature is outside this engagement"
	gate, err = Gate(plan)
	if err != nil || gate.Complete || len(gate.Issues) != 1 || gate.Issues[0].Reason != "not_applicable item has no operator waiver" {
		t.Fatalf("model-authored N/A reason bypassed operator waiver: gate=%+v err=%v", gate, err)
	}
	digest, err := WaiverBindingDigest(plan, "feature", plan.Features[0].ID, plan.Features[0].BlockReason)
	if err != nil {
		t.Fatal(err)
	}
	plan.Waivers = []Waiver{{
		ID: "waiver-feature", Category: "feature", RecordID: plan.Features[0].ID,
		Reason: plan.Features[0].BlockReason, BindingDigest: digest,
		Source: "operator_cli", CreatedAt: time.Now().UTC(),
	}}
	gate, err = Gate(plan)
	if err != nil || !gate.Complete {
		t.Fatalf("valid operator waiver did not allow N/A item: gate=%+v err=%v", gate, err)
	}
}

func TestGateRequiresEveryRoleStateParameterPayloadCombination(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	plan.IdentityRoles = append(plan.IdentityRoles, IdentityRole{ID: "role-admin", Name: "Admin", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"}})
	plan.Endpoints[0].IdentityRoleIDs = append(plan.Endpoints[0].IdentityRoleIDs, "role-admin")
	plan.ParameterCases[0].IdentityRoleIDs = append(plan.ParameterCases[0].IdentityRoleIDs, "role-admin")
	digest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	plan.Attestations[0].BindingDigest = digest
	gate, err := Gate(plan)
	if err != nil {
		t.Fatal(err)
	}
	wantKey := testCaseKey("endpoint-order", "role-admin", "state-open", "param-id", "payload-access")
	found := false
	for _, issue := range gate.Issues {
		found = found || issue.Category == "test_case" && issue.ID == wantKey
	}
	if gate.Complete || !found {
		t.Fatalf("missing role/state matrix cell passed gate: %+v", gate)
	}
	plan.TestCases = append(plan.TestCases, TestCase{ID: "case-order-admin", EndpointID: "endpoint-order", IdentityRoleID: "role-admin", BusinessStateID: "state-open", ParameterCaseID: "param-id", PayloadFamilyID: "payload-access", Status: StatusTested, EvidenceIDs: []string{"request:ev-admin", "response:ev-admin"}})
	plan.Attestations = append(plan.Attestations, Attestation{ID: "attest-order-admin", TestCaseID: "case-order-admin", RequestEvidenceID: "request:ev-admin", ResponseEvidenceID: "response:ev-admin", PayloadVariant: "admin-object-id", ResponseDriven: true, ParameterNameTested: true, VersionTested: true, Source: "operator_cli", CreatedAt: time.Now().UTC()})
	plan.Attestations[len(plan.Attestations)-1].BindingDigest, err = AttestationBindingDigest(plan, "case-order-admin")
	if err != nil {
		t.Fatal(err)
	}
	gate, err = Gate(plan)
	if err != nil || !gate.Complete {
		t.Fatalf("complete expanded matrix failed: gate=%+v err=%v", gate, err)
	}
}

func TestValidateRejectsSilentEndpointRoleOrStateOmission(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Plan)
		want   string
	}{
		{
			name: "identity role",
			mutate: func(plan *Plan) {
				plan.IdentityRoles = append(plan.IdentityRoles, IdentityRole{ID: "role-admin", Name: "Admin", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"}})
				plan.Endpoints[0].IdentityRoleIDs = append(plan.Endpoints[0].IdentityRoleIDs, "role-admin")
			},
			want: "identity roles must exactly match endpoint",
		},
		{
			name: "business state",
			mutate: func(plan *Plan) {
				plan.BusinessStates = append(plan.BusinessStates, BusinessState{ID: "state-closed", FeatureID: "feature-orders", Name: "Closed order", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"}})
				plan.Endpoints[0].BusinessStateIDs = append(plan.Endpoints[0].BusinessStateIDs, "state-closed")
			},
			want: "business states must exactly match endpoint",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := cloneTestPlan(t, completeTestPlan())
			tc.mutate(plan)
			if err := Validate(plan); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate accepted a silently omitted endpoint dimension: %v", err)
			}
			if gate, err := Gate(plan); err == nil || gate.Complete || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Gate accepted a silently omitted endpoint dimension: gate=%+v err=%v", gate, err)
			}
		})
	}
}

func TestEndpointRoleExclusionRequiresExplicitTestCaseWaiver(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	roleReason := "administrator role is excluded by the engagement"
	caseReason := "administrator cell is excluded by the engagement"
	plan.IdentityRoles = append(plan.IdentityRoles, IdentityRole{ID: "role-admin", Name: "Admin", Status: StatusNotApplicable, BlockReason: roleReason})
	plan.Endpoints[0].IdentityRoleIDs = append(plan.Endpoints[0].IdentityRoleIDs, "role-admin")
	plan.ParameterCases[0].IdentityRoleIDs = append(plan.ParameterCases[0].IdentityRoleIDs, "role-admin")
	plan.TestCases = append(plan.TestCases, TestCase{
		ID: "case-order-admin-na", EndpointID: "endpoint-order", IdentityRoleID: "role-admin",
		BusinessStateID: "state-open", ParameterCaseID: "param-id", PayloadFamilyID: "payload-access",
		Status: StatusNotApplicable, BlockReason: caseReason,
	})
	var err error
	plan.Attestations[0].BindingDigest, err = AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	roleDigest, err := WaiverBindingDigest(plan, "identity_role", "role-admin", roleReason)
	if err != nil {
		t.Fatal(err)
	}
	caseDigest, err := WaiverBindingDigest(plan, "test_case", "case-order-admin-na", caseReason)
	if err != nil {
		t.Fatal(err)
	}
	plan.Waivers = []Waiver{
		{ID: "waiver-role-admin", Category: "identity_role", RecordID: "role-admin", Reason: roleReason, BindingDigest: roleDigest, Source: "operator_cli", CreatedAt: time.Now().UTC()},
		{ID: "waiver-case-admin", Category: "test_case", RecordID: "case-order-admin-na", Reason: caseReason, BindingDigest: caseDigest, Source: "operator_cli", CreatedAt: time.Now().UTC()},
	}
	gate, err := Gate(plan)
	if err != nil || !gate.Complete {
		t.Fatalf("explicit operator-waived endpoint role cell was rejected: gate=%+v err=%v", gate, err)
	}
}

func TestValidateRequiresBidirectionalParameterPayloadAssociations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Plan)
	}{
		{
			name: "parameter only",
			mutate: func(plan *Plan) {
				plan.ParameterCases[0].PayloadFamilyIDs = append(plan.ParameterCases[0].PayloadFamilyIDs, "payload-sqli")
				plan.PayloadFamilies = append(plan.PayloadFamilies, PayloadFamily{ID: "payload-sqli", Name: "SQL injection", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"}})
			},
		},
		{
			name: "payload only",
			mutate: func(plan *Plan) {
				plan.PayloadFamilies = append(plan.PayloadFamilies, PayloadFamily{ID: "payload-sqli", Name: "SQL injection", ParameterCaseIDs: []string{"param-id"}, Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"}})
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := cloneTestPlan(t, completeTestPlan())
			tc.mutate(plan)
			if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "both directions") {
				t.Fatalf("Validate accepted one-way parameter/payload association: %v", err)
			}
			if gate, err := Gate(plan); err == nil || gate.Complete || !strings.Contains(err.Error(), "both directions") {
				t.Fatalf("Gate accepted one-way parameter/payload association: gate=%+v err=%v", gate, err)
			}
		})
	}
}

func TestGateRejectsUnassociatedTestedPayloadFamily(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	plan.PayloadFamilies = append(plan.PayloadFamilies, PayloadFamily{ID: "payload-orphan", Name: "Orphan payload", Status: StatusTested, EvidenceIDs: []string{"event:ev-proof"}})
	gate, err := Gate(plan)
	if err != nil {
		t.Fatal(err)
	}
	if gate.Complete || !hasGateIssue(gate, "payload_family", "payload-orphan") {
		t.Fatalf("unassociated tested payload family passed Gate: %+v", gate)
	}

	reason := "payload family is outside the authorized test design"
	plan.PayloadFamilies[len(plan.PayloadFamilies)-1].Status = StatusNotApplicable
	plan.PayloadFamilies[len(plan.PayloadFamilies)-1].EvidenceIDs = nil
	plan.PayloadFamilies[len(plan.PayloadFamilies)-1].BlockReason = reason
	digest, err := WaiverBindingDigest(plan, "payload_family", "payload-orphan", reason)
	if err != nil {
		t.Fatal(err)
	}
	plan.Waivers = []Waiver{{ID: "waiver-payload-orphan", Category: "payload_family", RecordID: "payload-orphan", Reason: reason, BindingDigest: digest, Source: "operator_cli", CreatedAt: time.Now().UTC()}}
	gate, err = Gate(plan)
	if err != nil || !gate.Complete {
		t.Fatalf("operator-waived unassociated N/A payload was rejected: gate=%+v err=%v", gate, err)
	}
}

func TestGateRequiresOperatorAttestationForTestedCase(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	plan.Attestations = nil
	gate, err := Gate(plan)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, issue := range gate.Issues {
		found = found || issue.Category == "test_case_attestation" && issue.ID == plan.TestCases[0].ID
	}
	if gate.Complete || !found {
		t.Fatalf("tested case without operator attestation passed: %+v", gate)
	}
}

func TestAttestationValidationRequiresCurrentBindingAndOperatorClaims(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Plan)
		want   string
	}{
		{"payload variant", func(plan *Plan) { plan.Attestations[0].PayloadVariant = "  " }, "payload_variant"},
		{"response driven", func(plan *Plan) { plan.Attestations[0].ResponseDriven = false }, "special parameter dimension"},
		{"parameter name", func(plan *Plan) { plan.Attestations[0].ParameterNameTested = false }, "special parameter dimension"},
		{"version", func(plan *Plan) { plan.Attestations[0].VersionTested = false }, "special parameter dimension"},
		{"request attachment", func(plan *Plan) { plan.TestCases[0].EvidenceIDs = []string{"response:ev-proof"} }, "not attached"},
		{"response attachment", func(plan *Plan) { plan.TestCases[0].EvidenceIDs = []string{"request:ev-proof"} }, "not attached"},
		{"binding digest format", func(plan *Plan) { plan.Attestations[0].BindingDigest = "fake" }, "invalid binding digest"},
		{"stale role meaning", func(plan *Plan) { plan.IdentityRoles[0].Name = "Administrator" }, "is stale"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := cloneTestPlan(t, completeTestPlan())
			tc.mutate(plan)
			if err := Validate(plan); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid attestation accepted: %v", err)
			}
		})
	}

	for _, special := range []ParameterKind{ParameterResponseDriven, ParameterName, ParameterVersion} {
		plan := cloneTestPlan(t, completeTestPlan())
		filtered := make([]ParameterKind, 0, len(plan.ParameterCases[0].Kinds)-1)
		for _, kind := range plan.ParameterCases[0].Kinds {
			if kind != special {
				filtered = append(filtered, kind)
			}
		}
		plan.ParameterCases[0].Kinds = filtered
		switch special {
		case ParameterResponseDriven:
			plan.Attestations[0].ResponseDriven = false
		case ParameterName:
			plan.Attestations[0].ParameterNameTested = false
		case ParameterVersion:
			plan.Attestations[0].VersionTested = false
		}
		digest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		plan.Attestations[0].BindingDigest = digest
		if err := Validate(plan); err != nil {
			t.Fatalf("confirmation for absent %s kind was incorrectly required: %v", special, err)
		}
	}
}

func TestVersionOnePlanDropsUnboundLegacyAttestations(t *testing.T) {
	legacy := cloneTestPlan(t, completeTestPlan())
	legacy.Version = 1
	legacy.Attestations[0].BindingDigest = ""
	migrated, err := canonicalPlan(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if migrated.Version != CurrentVersion || len(migrated.Attestations) != 0 {
		t.Fatalf("legacy unbound attestation survived migration: version=%d attestations=%+v", migrated.Version, migrated.Attestations)
	}
}

func TestValidationRejectsDuplicateTestCaseCombination(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	duplicate := plan.TestCases[0]
	duplicate.ID = "duplicate-case-id"
	plan.TestCases = append(plan.TestCases, duplicate)
	if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "duplicate coverage combination") {
		t.Fatalf("duplicate test case combination accepted: %v", err)
	}
}

func TestCoverageCombinationBudgetRejectsOverflow(t *testing.T) {
	if total, ok := addCoverageCombinations(0, 2, 3, 4); !ok || total != 24 {
		t.Fatalf("valid combination count failed: total=%d ok=%v", total, ok)
	}
	if _, ok := addCoverageCombinations(0, MaxTestCases, 2, 2); ok {
		t.Fatal("oversized Cartesian product was accepted")
	}
	if _, ok := addCoverageCombinations(MaxTestCases-1, 1, 1, 2); ok {
		t.Fatal("aggregate combination overflow was accepted")
	}
}

func TestGateRequiresEvidenceBackedRetestForConfirmedFinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		retest *Retest
	}{
		{"missing", nil},
		{"pending", &Retest{Status: StatusPending}},
		{"tested without evidence", &Retest{Status: StatusTested}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := cloneTestPlan(t, completeTestPlan())
			plan.Findings[0].Retest = tc.retest
			gate, err := Gate(plan)
			if err != nil {
				t.Fatalf("Gate: %v", err)
			}
			if gate.Complete || len(gate.Issues) != 1 || gate.Issues[0].Category != "finding_retest" {
				t.Fatalf("confirmed finding passed without a valid retest: %+v", gate)
			}
		})
	}

	plan := cloneTestPlan(t, completeTestPlan())
	plan.Findings[0].State = FindingSuspected
	plan.Findings[0].Retest = nil
	gate, err := Gate(plan)
	if err != nil || !gate.Complete {
		t.Fatalf("non-confirmed finding incorrectly required retest: gate=%+v err=%v", gate, err)
	}
}

func TestResolvedFindingAlsoRequiresRetest(t *testing.T) {
	plan := cloneTestPlan(t, completeTestPlan())
	plan.Findings[0].State = FindingResolved
	plan.Findings[0].Retest = nil
	gate, err := Gate(plan)
	if err != nil {
		t.Fatal(err)
	}
	if gate.Complete || len(gate.Issues) != 1 || gate.Issues[0].Category != "finding_retest" {
		t.Fatalf("resolved finding bypassed retest gate: %+v", gate)
	}
}

func TestBlockedStatusRequiresReason(t *testing.T) {
	plan := completeTestPlan()
	plan.Endpoints[0].Status = StatusBlocked
	plan.Endpoints[0].BlockReason = ""
	if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "block_reason") {
		t.Fatalf("blocked item without reason was accepted: %v", err)
	}
	plan.Endpoints[0].BlockReason = "test account unavailable"
	gate, err := Gate(plan)
	if err != nil {
		t.Fatalf("blocked item with reason failed validation: %v", err)
	}
	foundBlocked := false
	for _, issue := range gate.Issues {
		foundBlocked = foundBlocked || issue.Category == "endpoint" && issue.ID == "endpoint-order" && strings.Contains(issue.Reason, "blocked")
	}
	if gate.Complete || !foundBlocked {
		t.Fatalf("blocked work was treated as complete: %+v", gate)
	}
}

func TestAllParameterKindsAndInvalidKind(t *testing.T) {
	plan := completeTestPlan()
	if err := Validate(plan); err != nil {
		t.Fatalf("all supported parameter kinds rejected: %v", err)
	}
	canonical, err := canonicalPlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(canonical.ParameterCases[0].Kinds) != 12 {
		t.Fatalf("parameter kinds=%v", canonical.ParameterCases[0].Kinds)
	}
	plan.ParameterCases[0].Kinds = append(plan.ParameterCases[0].Kinds, ParameterKind("xml"))
	if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "invalid kind") {
		t.Fatalf("invalid parameter kind was accepted: %v", err)
	}
}

func TestParameterCaseRequiresConcreteTransportLocation(t *testing.T) {
	for _, kinds := range [][]ParameterKind{
		{ParameterName},
		{ParameterVersion, ParameterResponseDriven},
		{ParameterArray, ParameterNested},
	} {
		plan := completeTestPlan()
		plan.ParameterCases[0].Kinds = kinds
		if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "transport location") {
			t.Fatalf("parameter case without transport location was accepted: kinds=%v err=%v", kinds, err)
		}
	}
}

func TestValidationRejectsDanglingReferencesDuplicatesAndLimits(t *testing.T) {
	t.Run("dangling reference", func(t *testing.T) {
		plan := completeTestPlan()
		plan.Endpoints[0].FeatureID = "missing-feature"
		if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "unknown feature") {
			t.Fatalf("dangling reference was accepted: %v", err)
		}
	})
	t.Run("duplicate id", func(t *testing.T) {
		plan := completeTestPlan()
		plan.IdentityRoles = append(plan.IdentityRoles, plan.IdentityRoles[0])
		if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "duplicate identity role") {
			t.Fatalf("duplicate id was accepted: %v", err)
		}
	})
	t.Run("count limit", func(t *testing.T) {
		plan := completeTestPlan()
		plan.IdentityRoles = make([]IdentityRole, MaxIdentityRoles+1)
		if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "identity roles") {
			t.Fatalf("count limit was not enforced: %v", err)
		}
	})
	t.Run("string limit", func(t *testing.T) {
		plan := completeTestPlan()
		plan.Endpoints[0].BlockReason = strings.Repeat("x", maxReasonBytes+1)
		if err := Validate(plan); err == nil || !strings.Contains(err.Error(), "block_reason") {
			t.Fatalf("string limit was not enforced: %v", err)
		}
	})
}
