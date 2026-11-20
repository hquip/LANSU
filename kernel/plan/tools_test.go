package plan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	agentloop "xbai/harness"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestPlanToolsUpdateReadAndGate(t *testing.T) {
	reg := agentloop.NewRegistry()
	root := t.TempDir()
	RegisterTools(reg, root, "plan-1")
	update, ok := reg.Get("pentest_plan_update")
	if !ok {
		t.Fatal("update tool missing")
	}
	if !update.(interface{ Effects() policy.Effects }).Effects().Contains(policy.EffectWrite) {
		t.Fatal("update tool must declare write")
	}
	plan := completeTestPlan()
	plan.ID = "plan-1"
	if _, err := NewStore(root).Initialize(plan.ID, plan.Scope); err != nil {
		t.Fatal(err)
	}
	patch := Patch{
		Assets: plan.Assets, Features: plan.Features,
		Endpoints: plan.Endpoints, IdentityRoles: plan.IdentityRoles,
		BusinessStates: plan.BusinessStates, ParameterCases: plan.ParameterCases,
		PayloadFamilies: plan.PayloadFamilies, TestCases: plan.TestCases, Findings: plan.Findings,
	}
	body, _ := json.Marshal(map[string]any{"patch": patch})
	output, err := update.Call(context.Background(), string(body), models.Scope{})
	if err != nil || !strings.Contains(output, `"complete":false`) || !strings.Contains(output, "attestation") {
		t.Fatalf("update failed: %v %s", err, output)
	}
	bindingDigest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(root).Attest("plan-1", plan.TestCases[0].ID, plan.TestCases[0].EvidenceIDs[0], plan.TestCases[0].EvidenceIDs[1], bindingDigest, "baseline", true, true, true); err != nil {
		t.Fatalf("operator attest: %v", err)
	}
	read, _ := reg.Get("pentest_plan_read")
	output, err = read.Call(context.Background(), `{}`, models.Scope{})
	if err != nil || !strings.Contains(output, `"id":"plan-1"`) {
		t.Fatalf("read failed: %v %s", err, output)
	}
	gate, _ := reg.Get("pentest_gate")
	output, err = gate.Call(context.Background(), `{}`, models.Scope{})
	if err != nil || !strings.Contains(output, `"complete":true`) {
		t.Fatalf("gate failed: %v %s", err, output)
	}
}

func TestPlanToolsRejectUnsafeOrMissingPlan(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "")
	read, _ := reg.Get("pentest_plan_read")
	if _, err := read.Call(context.Background(), `{"plan_id":"../escape"}`, models.Scope{}); err == nil {
		t.Fatal("unsafe plan id accepted")
	}
	if _, err := read.Call(context.Background(), `{}`, models.Scope{}); err == nil {
		t.Fatal("missing current plan id accepted")
	}
}

func TestPlanToolsAcceptAdvertisedAssetDescription(t *testing.T) {
	root := t.TempDir()
	store := NewStore(root)
	if _, err := store.Initialize("description-plan", ScopeSnapshot{}); err != nil {
		t.Fatal(err)
	}
	reg := agentloop.NewRegistry()
	RegisterTools(reg, root, "description-plan")
	update, _ := reg.Get("pentest_plan_update")
	_, err := update.Call(context.Background(), `{"patch":{"assets":[{"id":"web","name":"Portal","description":"  Login portal evidence  ","kind":"web","target":"https://fixture.test/","status":"pending"}]}}`, models.Scope{})
	if err != nil {
		t.Fatal("advertised description was rejected", err)
	}
	plan, err := store.Load("description-plan")
	if err != nil || len(plan.Assets) != 1 || plan.Assets[0].Description != "Login portal evidence" {
		t.Fatal("asset description was not persisted", err)
	}
	tooLong := Patch{Assets: []Asset{{ID: "web", Name: "Portal", Description: strings.Repeat("x", maxDescriptionBytes+1), Status: StatusPending}}}
	if _, err := store.Upsert("description-plan", tooLong); err == nil {
		t.Fatal("unbounded asset description was accepted")
	}
}

func TestPlanUpdateSchemaFieldsDecodeIntoPatch(t *testing.T) {
	schema := planPatchSchema()["properties"].(map[string]any)
	for name, raw := range schema {
		t.Run(name, func(t *testing.T) {
			item := raw.(map[string]any)["items"].(map[string]any)
			record := map[string]any{}
			for key := range item["properties"].(map[string]any) {
				record[key] = nil
			}
			body, err := json.Marshal(map[string]any{name: []any{record}})
			if err != nil {
				t.Fatal(err)
			}
			var patch Patch
			decoder := json.NewDecoder(strings.NewReader(string(body)))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&patch); err != nil {
				t.Fatalf("advertised record properties cannot be decoded: %v", err)
			}
		})
	}
}

func TestPlanToolsCannotCrossCurrentTaskBoundary(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "current-plan")
	update, _ := reg.Get("pentest_plan_update")
	if _, err := update.Call(context.Background(), `{"plan_id":"other-plan","patch":{}}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "current task") {
		t.Fatalf("cross-task plan update was accepted: %v", err)
	}
}

func TestPlanUpdateCannotForgeOperatorAttestation(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "current-plan")
	update, _ := reg.Get("pentest_plan_update")
	_, err := update.Call(context.Background(), `{"patch":{"attestations":[{"id":"fake","source":"operator_cli"}]}}`, models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("agent forged operator attestation: %v", err)
	}
}

func TestPlanUpdateCannotRewriteOperatorScope(t *testing.T) {
	root := t.TempDir()
	store := NewStore(root)
	if _, err := store.Initialize("current-plan", ScopeSnapshot{AllowedDomains: []string{"lab.example.test"}, AuthorizationRef: "ENG-42"}); err != nil {
		t.Fatal(err)
	}
	reg := agentloop.NewRegistry()
	RegisterTools(reg, root, "current-plan")
	update, _ := reg.Get("pentest_plan_update")
	_, err := update.Call(context.Background(), `{"patch":{"scope":{"allowed_domains":["outside.example"]}}}`, models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("agent rewrote operator scope: %v", err)
	}
	loaded, err := store.Load("current-plan")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Scope.AllowedDomains) != 1 || loaded.Scope.AllowedDomains[0] != "lab.example.test" {
		t.Fatalf("failed scope patch modified authorization: %+v", loaded.Scope)
	}
}

func TestPlanUpdateCannotForgeOperatorWaiver(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "current-plan")
	update, _ := reg.Get("pentest_plan_update")
	_, err := update.Call(context.Background(), `{"patch":{"waivers":[{"id":"fake","category":"test_case","record_id":"case","source":"operator_cli"}]}}`, models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("agent forged operator waiver: %v", err)
	}
}

func TestPlanGateUsesHostEvidenceValidator(t *testing.T) {
	root := t.TempDir()
	plan := completeTestPlan()
	plan.ID = "validated-plan"
	digest, err := AttestationBindingDigest(plan, plan.TestCases[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	plan.Attestations[0].BindingDigest = digest
	if _, err := NewStore(root).Save(plan); err != nil {
		t.Fatal(err)
	}
	reg := agentloop.NewRegistry()
	called := false
	RegisterTools(reg, root, plan.ID, func(planID string, loaded *Plan, gate GateResult) GateResult {
		called = true
		if planID != plan.ID || loaded.ID != plan.ID {
			t.Fatalf("validator received wrong plan: id=%q plan=%+v", planID, loaded)
		}
		gate.Issues = append(gate.Issues, GateIssue{Category: "trusted_evidence", ID: "graph", Reason: "missing trusted graph proof"})
		gate.Complete = false
		return gate
	})
	gateTool, _ := reg.Get("pentest_gate")
	output, err := gateTool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil || !called || !strings.Contains(output, "trusted_evidence") || !strings.Contains(output, `"complete":false`) {
		t.Fatalf("host evidence validator was not applied: called=%v err=%v output=%s", called, err, output)
	}
}
