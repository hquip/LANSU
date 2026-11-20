package plan

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestStoreSaveLoadIsCanonicalAtomicAndPrivate(t *testing.T) {
	root := filepath.Join(t.TempDir(), "plans")
	store := NewStore(root)
	plan := completeTestPlan()
	plan.Assets = append(plan.Assets,
		Asset{ID: "z-asset", Name: "Z", Status: StatusNotApplicable},
		Asset{ID: "a-asset", Name: "A", Status: StatusNotApplicable},
	)
	originalFirst := plan.Assets[0].ID

	saved, err := store.Save(plan)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if plan.Assets[0].ID != originalFirst {
		t.Fatal("Save mutated caller ordering")
	}
	if got := []string{saved.Assets[0].ID, saved.Assets[1].ID, saved.Assets[2].ID}; strings.Join(got, ",") != "a-asset,asset-web,z-asset" {
		t.Fatalf("assets were not stably sorted: %v", got)
	}
	path := filepath.Join(root, "audit-1.json")
	firstBody, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load("audit-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := store.Save(loaded); err != nil {
		t.Fatalf("second Save: %v", err)
	}
	secondBody, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBody, secondBody) {
		t.Fatal("canonical plan bytes changed across identical saves")
	}
	if runtime.GOOS != "windows" {
		rootInfo, _ := os.Stat(root)
		fileInfo, _ := os.Stat(path)
		if rootInfo.Mode().Perm()&0o077 != 0 || fileInfo.Mode().Perm()&0o077 != 0 {
			t.Fatalf("store permissions are not private: root=%#o file=%#o", rootInfo.Mode().Perm(), fileInfo.Mode().Perm())
		}
	}

	bad := cloneTestPlan(t, loaded)
	bad.Endpoints[0].Status = "invalid"
	if _, err := store.Save(bad); err == nil {
		t.Fatal("invalid replacement was accepted")
	}
	afterFailure, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secondBody, afterFailure) {
		t.Fatal("failed save damaged the prior plan")
	}
}

func TestStoreUpsertMergesByIDAndDoesNotLoseConcurrentUpdates(t *testing.T) {
	root := filepath.Join(t.TempDir(), "plans")
	store := NewStore(root)
	secondStore := NewStore(root)
	if _, err := store.Save(completeTestPlan()); err != nil {
		t.Fatal(err)
	}
	updated := completeTestPlan().Endpoints[0]
	updated.Status = StatusNotApplicable
	updated.EvidenceIDs = []string{"ev-updated"}
	result, err := store.Upsert("audit-1", Patch{Endpoints: []Endpoint{updated}})
	if err != nil {
		t.Fatalf("Upsert replacement: %v", err)
	}
	if len(result.Endpoints) != 1 || result.Endpoints[0].Status != StatusNotApplicable || result.Endpoints[0].EvidenceIDs[0] != "ev-updated" {
		t.Fatalf("upsert did not replace endpoint: %+v", result.Endpoints)
	}

	const workers = 24
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("role-%02d", i)
			target := store
			if i%2 == 1 {
				target = secondStore
			}
			_, err := target.Upsert("audit-1", Patch{IdentityRoles: []IdentityRole{{ID: id, Name: id, Status: StatusNotApplicable}}})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Upsert: %v", err)
		}
	}
	loaded, err := store.Load("audit-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.IdentityRoles) != workers+1 {
		t.Fatalf("concurrent Upsert lost updates: roles=%d want=%d", len(loaded.IdentityRoles), workers+1)
	}
}

func TestStoreUpsertRequiresInitializedPlanAndAddsDependencies(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "plans"))
	base := completeTestPlan()
	if _, err := store.Upsert("missing-plan", Patch{Assets: base.Assets}); err == nil || !strings.Contains(err.Error(), "initialized") {
		t.Fatalf("model update created an uninitialized plan: %v", err)
	}
	if _, err := store.Initialize("new-plan", base.Scope); err != nil {
		t.Fatalf("Initialize new plan: %v", err)
	}
	created, err := store.Upsert("new-plan", Patch{
		Assets:          base.Assets,
		Features:        base.Features,
		Endpoints:       base.Endpoints,
		IdentityRoles:   base.IdentityRoles,
		BusinessStates:  base.BusinessStates,
		ParameterCases:  base.ParameterCases,
		PayloadFamilies: base.PayloadFamilies,
		Findings:        base.Findings,
	})
	if err != nil {
		t.Fatalf("Upsert new plan: %v", err)
	}
	if created.ID != "new-plan" || len(created.ParameterCases) != 1 {
		t.Fatalf("unexpected created plan: %+v", created)
	}
}

func TestStoreUpsertRejectsCoverageAssociationRemoval(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "plans"))
	base := completeTestPlan()
	if _, err := store.Save(base); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		patch Patch
		want  string
	}{
		{
			name: "endpoint role",
			patch: func() Patch {
				item := base.Endpoints[0]
				item.IdentityRoleIDs = []string{}
				return Patch{Endpoints: []Endpoint{item}}
			}(),
			want: "cannot remove declared identity role association",
		},
		{
			name: "parameter state",
			patch: func() Patch {
				item := base.ParameterCases[0]
				item.BusinessStateIDs = []string{}
				return Patch{ParameterCases: []ParameterCase{item}}
			}(),
			want: "cannot remove declared business state association",
		},
		{
			name: "parameter payload",
			patch: func() Patch {
				item := base.ParameterCases[0]
				item.PayloadFamilyIDs = []string{}
				return Patch{ParameterCases: []ParameterCase{item}}
			}(),
			want: "cannot remove declared payload family association",
		},
		{
			name: "payload parameter",
			patch: func() Patch {
				item := base.PayloadFamilies[0]
				item.ParameterCaseIDs = []string{}
				return Patch{PayloadFamilies: []PayloadFamily{item}}
			}(),
			want: "cannot remove declared parameter case association",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.Upsert(base.ID, tc.patch); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("coverage association removal was accepted: %v", err)
			}
		})
	}
	loaded, err := store.Load(base.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !sameStringSet(loaded.Endpoints[0].IdentityRoleIDs, base.Endpoints[0].IdentityRoleIDs) ||
		!sameStringSet(loaded.ParameterCases[0].BusinessStateIDs, base.ParameterCases[0].BusinessStateIDs) ||
		!sameStringSet(loaded.ParameterCases[0].PayloadFamilyIDs, base.ParameterCases[0].PayloadFamilyIDs) ||
		!sameStringSet(loaded.PayloadFamilies[0].ParameterCaseIDs, base.PayloadFamilies[0].ParameterCaseIDs) {
		t.Fatalf("failed removal changed persisted associations: %+v", loaded)
	}
}

func TestStoreInitializeMakesAuthorizationScopeImmutable(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "plans"))
	scope := ScopeSnapshot{AllowedDomains: []string{"lab.example.test"}, ExcludedTargets: []string{"admin.lab.example.test"}, ActiveTesting: true, AuthorizationRef: "ENG-42"}
	initialized, err := store.Initialize("scope-plan", scope)
	if err != nil {
		t.Fatal(err)
	}
	if initialized.Scope.AuthorizationRef != "ENG-42" || len(initialized.Scope.AllowedDomains) != 1 {
		t.Fatalf("scope not initialized: %+v", initialized.Scope)
	}
	if _, err := store.Initialize("scope-plan", ScopeSnapshot{AllowedDomains: []string{"outside.example"}, ActiveTesting: true, AuthorizationRef: "ENG-42"}); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("scope escalation was accepted: %v", err)
	}
	loaded, err := store.Load("scope-plan")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Scope.AllowedDomains) != 1 || loaded.Scope.AllowedDomains[0] != "lab.example.test" {
		t.Fatalf("failed scope change modified stored boundary: %+v", loaded.Scope)
	}
	if _, err := store.Initialize("scope-plan", scope); err != nil {
		t.Fatalf("idempotent initialization failed: %v", err)
	}
}

func TestStoreRejectsSymlinksUnsafeIDsUnknownFieldsAndOversizeFiles(t *testing.T) {
	t.Run("unsafe id", func(t *testing.T) {
		store := NewStore(filepath.Join(t.TempDir(), "plans"))
		if _, err := store.Load("../outside"); err == nil {
			t.Fatal("path traversal plan id was accepted")
		}
	})

	t.Run("root symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := NewStore(link).Save(completeTestPlan()); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("symlinked root was accepted: %v", err)
		}
	})

	t.Run("file symlink", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "plans")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "target.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "audit-1.json")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		store := NewStore(root)
		if _, err := store.Load("audit-1"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("Load accepted symlink: %v", err)
		}
		if _, err := store.Save(completeTestPlan()); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("Save accepted symlink: %v", err)
		}
	})

	t.Run("unknown field", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "plans")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		body := `{"version":1,"id":"audit-1","scope":{},"assets":[],"features":[],"endpoints":[],"identity_roles":[],"business_states":[],"parameter_cases":[],"payload_families":[],"findings":[],"unexpected":true}`
		if err := os.WriteFile(filepath.Join(root, "audit-1.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewStore(root).Load("audit-1"); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("unknown JSON field was accepted: %v", err)
		}
	})

	t.Run("oversize", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "plans")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "audit-1.json")
		if err := os.WriteFile(path, bytes.Repeat([]byte{' '}, MaxPlanFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewStore(root).Load("audit-1"); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized file was accepted: %v", err)
		}
	})
}

func TestStoreLoadTightensBroadPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix permission bits")
	}
	root := filepath.Join(t.TempDir(), "plans")
	store := NewStore(root)
	if _, err := store.Save(completeTestPlan()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "audit-1.json")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("audit-1"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions=%#o want 0600", info.Mode().Perm())
	}
}

func TestMissingPlanPreservesNotExist(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "plans"))
	_, err := store.Load("missing")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing Load error=%v, want os.ErrNotExist", err)
	}
}

func TestStoreAttestBindsExistingTestCaseEvidence(t *testing.T) {
	store := NewStore(t.TempDir())
	plan := completeTestPlan()
	plan.Attestations = nil
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	bindingDigest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Attest(plan.ID, plan.TestCases[0].ID, plan.TestCases[0].EvidenceIDs[0], plan.TestCases[0].EvidenceIDs[1], bindingDigest, "object-id-variant", true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Attestations) != 1 || saved.Attestations[0].Source != "operator_cli" || saved.Attestations[0].PayloadVariant != "object-id-variant" || !saved.Attestations[0].ResponseDriven || !saved.Attestations[0].ParameterNameTested || !saved.Attestations[0].VersionTested {
		t.Fatalf("attestation missing: %+v", saved.Attestations)
	}
	saved, err = store.Attest(plan.ID, plan.TestCases[0].ID, plan.TestCases[0].EvidenceIDs[0], plan.TestCases[0].EvidenceIDs[1], bindingDigest, "replacement-variant", true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Attestations) != 1 || saved.Attestations[0].PayloadVariant != "replacement-variant" || saved.Attestations[0].BindingDigest != bindingDigest {
		t.Fatalf("re-attestation did not replace the existing cell binding: %+v", saved.Attestations)
	}
	if gate, err := Gate(saved); err != nil || !gate.Complete {
		t.Fatalf("attested plan did not pass: gate=%+v err=%v", gate, err)
	}
	if _, err := store.Attest(plan.ID, "missing-case", "request:x", "response:x", strings.Repeat("0", 64), "variant", true, true, true); err == nil {
		t.Fatal("missing test case was attested")
	}
}

func TestStoreAttestRejectsBindingChangedAfterValidation(t *testing.T) {
	store := NewStore(t.TempDir())
	plan := completeTestPlan()
	plan.Attestations = nil
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	oldDigest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	changedRole := plan.IdentityRoles[0]
	changedRole.Name = "Changed after validation"
	if _, err := store.Upsert(plan.ID, Patch{IdentityRoles: []IdentityRole{changedRole}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attest(plan.ID, plan.TestCases[0].ID, plan.TestCases[0].EvidenceIDs[0], plan.TestCases[0].EvidenceIDs[1], oldDigest, "stale", true, true, true); err == nil || !strings.Contains(err.Error(), "binding changed") {
		t.Fatalf("stale validated binding was accepted: %v", err)
	}
	loaded, err := store.Load(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Attestations) != 0 {
		t.Fatalf("failed stale attestation was persisted: %+v", loaded.Attestations)
	}
}

func TestStoreWaiveBindsNotApplicableRecordAndInvalidatesOnChange(t *testing.T) {
	store := NewStore(t.TempDir())
	plan := completeTestPlan()
	plan.Features[0].Status = StatusNotApplicable
	plan.Features[0].BlockReason = ""
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	reason := "feature is excluded from the engagement"
	digest, err := WaiverBindingDigest(plan, "feature", plan.Features[0].ID, reason)
	if err != nil {
		t.Fatal(err)
	}
	waived, err := store.Waive(plan.ID, "feature", plan.Features[0].ID, reason, digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(waived.Waivers) != 1 || waived.Waivers[0].Source != "operator_cli" || waived.Waivers[0].Reason != reason || waived.Features[0].BlockReason != reason {
		t.Fatalf("operator waiver not persisted: %+v feature=%+v", waived.Waivers, waived.Features[0])
	}
	if gate, err := Gate(waived); err != nil || !gate.Complete {
		t.Fatalf("valid waiver did not satisfy gate: gate=%+v err=%v", gate, err)
	}
	evidenceOnly := waived.Features[0]
	evidenceOnly.EvidenceIDs = append(evidenceOnly.EvidenceIDs, "event:additional-proof")
	preserved, err := store.Upsert(plan.ID, Patch{Features: []Feature{evidenceOnly}})
	if err != nil {
		t.Fatal(err)
	}
	if len(preserved.Waivers) != 1 {
		t.Fatalf("evidence-only update invalidated operator waiver: %+v", preserved.Waivers)
	}
	waived = preserved
	changed := waived.Features[0]
	changed.BlockReason = "model changed the waiver reason"
	updated, err := store.Upsert(plan.ID, Patch{Features: []Feature{changed}})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Waivers) != 0 {
		t.Fatalf("stale waiver survived reason change: %+v", updated.Waivers)
	}
	if gate, err := Gate(updated); err != nil || gate.Complete || !hasGateIssue(gate, "feature", changed.ID) {
		t.Fatalf("changed waiver reason bypassed gate: gate=%+v err=%v", gate, err)
	}

	plan = completeTestPlan()
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Waive(plan.ID, "feature", plan.Features[0].ID, "not applicable", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "must be not_applicable") {
		t.Fatalf("tested record was waived: %v", err)
	}
}

func TestStoreWaiverInvalidatesWhenReferencedInventoryMeaningChanges(t *testing.T) {
	store := NewStore(t.TempDir())
	plan := completeTestPlan()
	plan.PayloadFamilies[0].Status = StatusNotApplicable
	plan.PayloadFamilies[0].BlockReason = "payload family excluded"
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	digest, err := WaiverBindingDigest(plan, "payload_family", plan.PayloadFamilies[0].ID, plan.PayloadFamilies[0].BlockReason)
	if err != nil {
		t.Fatal(err)
	}
	waived, err := store.Waive(plan.ID, "payload_family", plan.PayloadFamilies[0].ID, plan.PayloadFamilies[0].BlockReason, digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(waived.Waivers) != 1 {
		t.Fatalf("waiver missing before inventory change: %+v", waived.Waivers)
	}
	parameter := waived.ParameterCases[0]
	parameter.Description = "model changed a referenced parameter meaning"
	updated, err := store.Upsert(plan.ID, Patch{ParameterCases: []ParameterCase{parameter}})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Waivers) != 0 {
		t.Fatalf("waiver survived referenced inventory change: %+v", updated.Waivers)
	}
}

func TestStoreAgentPatchCannotDowngradeConfirmedFinding(t *testing.T) {
	store := NewStore(t.TempDir())
	plan := completeTestPlan()
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	for _, state := range []FindingState{FindingSuspected, FindingFalsePositive} {
		_, err := store.Upsert(plan.ID, Patch{Findings: []Finding{{ID: plan.Findings[0].ID, Title: plan.Findings[0].Title, State: state}}})
		if err == nil || !strings.Contains(err.Error(), "cannot be downgraded") {
			t.Fatalf("confirmed finding was downgraded to %s: %v", state, err)
		}
	}
	loaded, err := store.Load(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Findings[0].State != FindingConfirmed || len(loaded.Findings[0].EvidenceIDs) == 0 || loaded.Findings[0].Retest == nil {
		t.Fatalf("failed downgrade modified confirmed finding: %+v", loaded.Findings[0])
	}
}

func TestStoreUpsertInvalidatesAttestationWhenCellMeaningChanges(t *testing.T) {
	store := NewStore(t.TempDir())
	plan := completeTestPlan()
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	changedRole := plan.IdentityRoles[0]
	changedRole.Name = "Administrator"
	updated, err := store.Upsert(plan.ID, Patch{IdentityRoles: []IdentityRole{changedRole}})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Attestations) != 0 {
		t.Fatalf("stale operator attestation survived semantic role change: %+v", updated.Attestations)
	}
	gate, err := Gate(updated)
	if err != nil {
		t.Fatal(err)
	}
	if gate.Complete || !hasGateIssue(gate, "test_case_attestation", plan.TestCases[0].ID) {
		t.Fatalf("semantic change did not require re-attestation: %+v", gate)
	}

	plan = completeTestPlan()
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	statusOnly := plan.TestCases[0]
	statusOnly.Status = StatusInProgress
	updated, err = store.Upsert(plan.ID, Patch{TestCases: []TestCase{statusOnly}})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Attestations) != 1 {
		t.Fatalf("progress-only update invalidated a still-bound attestation: %+v", updated.Attestations)
	}
}

func hasGateIssue(gate GateResult, category, id string) bool {
	for _, issue := range gate.Issues {
		if issue.Category == category && issue.ID == id {
			return true
		}
	}
	return false
}
