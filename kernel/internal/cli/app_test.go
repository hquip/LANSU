package cliapp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xbai "xbai/agentcore"
	"xbai/config"
	agentloop "xbai/harness"
	"xbai/llm"
	"xbai/memory"
	policy "xbai/permission"
	pentestplan "xbai/plan"
	securityreport "xbai/report"
	"xbai/review"
	models "xbai/scope"
)

func completePentestPlanForCLI(id string) *pentestplan.Plan {
	return &pentestplan.Plan{
		Version: pentestplan.CurrentVersion, ID: id,
		Scope:           pentestplan.ScopeSnapshot{AllowedDomains: []string{"lab.example.test"}},
		Assets:          []pentestplan.Asset{{ID: "asset", Name: "lab", Target: "lab.example.test", Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		Features:        []pentestplan.Feature{{ID: "feature", AssetID: "asset", Name: "login", Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		Endpoints:       []pentestplan.Endpoint{{ID: "endpoint", FeatureID: "feature", Method: "POST", Path: "/login", IdentityRoleIDs: []string{"role"}, BusinessStateIDs: []string{"state"}, Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		IdentityRoles:   []pentestplan.IdentityRole{{ID: "role", Name: "anonymous", Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		BusinessStates:  []pentestplan.BusinessState{{ID: "state", FeatureID: "feature", Name: "logged out", Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		ParameterCases:  []pentestplan.ParameterCase{{ID: "parameter", EndpointID: "endpoint", Name: "username", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON}, IdentityRoleIDs: []string{"role"}, BusinessStateIDs: []string{"state"}, PayloadFamilyIDs: []string{"payload"}, Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		PayloadFamilies: []pentestplan.PayloadFamily{{ID: "payload", Name: "authentication", ParameterCaseIDs: []string{"parameter"}, Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof"}}},
		TestCases:       []pentestplan.TestCase{{ID: "case", EndpointID: "endpoint", IdentityRoleID: "role", BusinessStateID: "state", ParameterCaseID: "parameter", PayloadFamilyID: "payload", Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-proof", "response:ev-proof"}}},
	}
}

func TestFinalizePentestRunEnforcesCoverageAndSavesReport(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, dataDir: dataDir}
	plan := completePentestPlanForCLI("session-complete")
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	if err := xbai.NewGraphStore(dataDir).AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: "request: POST https://lab.example.test/login\nrequest_parameters: username\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nevidence_context: {\"identity_role_id\":\"role\",\"business_state_id\":\"state\",\"parameter_case_id\":\"parameter\",\"payload_family_id\":\"payload\",\"payload_variant\":\"baseline\"}\nstatus: 200\nbody (truncated):\nok"}); err != nil {
		t.Fatal(err)
	}
	bindingDigest, err := validateOperatorAttestation(dataDir, plan.ID, plan, "case", "request:ev-proof", "response:ev-proof", "baseline", false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attest(plan.ID, "case", "request:ev-proof", "response:ev-proof", bindingDigest, "baseline", false, false, false); err != nil {
		t.Fatal(err)
	}
	artifacts, err := finalizePentestRun(st, xbai.Result{SessionID: plan.ID, Final: "No confirmed findings."}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if err != nil || !artifacts.Gate.Complete {
		t.Fatalf("complete pentest rejected: %v %+v", err, artifacts.Gate)
	}
	if _, err := os.Stat(artifacts.Report.JSON); err != nil {
		t.Fatalf("security JSON report missing: %v", err)
	}
	if _, err := os.Stat(artifacts.Report.Markdown); err != nil {
		t.Fatalf("security Markdown report missing: %v", err)
	}
	reg := agentloop.NewRegistry()
	securityreport.RegisterTools(reg, filepath.Join(dataDir, "security"), plan.ID, securityreport.AssessmentBlackBox, false)
	addFinding, _ := reg.Get("security_finding_add")
	finding := securityreport.Finding{
		AssessmentType: securityreport.AssessmentBlackBox, Title: "Confirmed access control flaw", Category: "authorization", CWE: "CWE-639",
		Severity: "high", Confidence: 0.95, Status: securityreport.StatusConfirmed, Target: "GET /account/1",
		Impact: "Cross-account data is exposed.", Evidence: securityreport.Evidence{IDs: []string{"request:ev-proof", "response:ev-proof"}, Reproduction: []string{"Compare two authorized account identifiers."}},
		Remediation: "Enforce object ownership.", Verification: "Repeat the cross-account request after the fix.",
	}
	findingBody, _ := json.Marshal(map[string]any{"finding": finding})
	if _, err := addFinding.Call(context.Background(), string(findingBody), models.Scope{}); err != nil {
		t.Fatal(err)
	}
	artifacts, err = finalizePentestRun(st, xbai.Result{SessionID: plan.ID}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete {
		t.Fatalf("confirmed security report finding bypassed retest gate: %v %+v", err, artifacts.Gate)
	}

	incomplete := &pentestplan.Plan{Version: pentestplan.CurrentVersion, ID: "session-incomplete", Scope: pentestplan.ScopeSnapshot{AllowedDomains: []string{"lab.example.test"}}}
	if _, err := store.Save(incomplete); err != nil {
		t.Fatal(err)
	}
	artifacts, err = finalizePentestRun(st, xbai.Result{SessionID: incomplete.ID}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete || len(artifacts.Gate.Issues) == 0 {
		t.Fatalf("incomplete pentest passed gate: %v %+v", err, artifacts.Gate)
	}
}

func TestIncompletePentestFinalCannotClaimCompletion(t *testing.T) {
	gate := pentestplan.GateResult{Issues: []pentestplan.GateIssue{{Category: "test_case", ID: "case-1", Reason: "status is pending"}}}
	output := incompletePentestFinal("全部测试完成。", gate)
	if !strings.HasPrefix(output, "渗透测试未完成") || !strings.Contains(output, "[test_case/case-1]") || !strings.Contains(output, "未通过 Gate 的 Agent 草稿") {
		t.Fatalf("incomplete Gate did not override model completion claim: %s", output)
	}
}

func TestAttestCLIValidatesAndPersistsOperatorBinding(t *testing.T) {
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, ".agent", "data")
	plan := completePentestPlanForCLI("attest-session")
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	proof := "request: POST https://lab.example.test/login\nrequest_parameters: username\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := xbai.NewGraphStore(dataDir).AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: proof}); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--json", "attest", plan.ID, "case", "--request-evidence", "request:ev-proof", "--response-evidence", "response:ev-proof", "--payload-variant", "baseline-login"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("attest CLI: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	loaded, err := store.Load(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Attestations) != 1 || loaded.Attestations[0].Source != "operator_cli" || loaded.Attestations[0].PayloadVariant != "baseline-login" || !strings.Contains(out.String(), `"attested":true`) {
		t.Fatalf("operator attestation not persisted: %+v output=%s", loaded.Attestations, out.String())
	}
}

func TestAttestCLIRequiresSpecialDimensionConfirmations(t *testing.T) {
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, ".agent", "data")
	plan := completePentestPlanForCLI("attest-special")
	plan.ParameterCases[0].Kinds = []pentestplan.ParameterKind{
		pentestplan.ParameterJSON, pentestplan.ParameterResponseDriven,
		pentestplan.ParameterName, pentestplan.ParameterVersion,
	}
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	proof := "request: POST https://lab.example.test/login\nrequest_parameters: username\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := xbai.NewGraphStore(dataDir).AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: proof}); err != nil {
		t.Fatal(err)
	}
	base := []string{"--cwd", workspace, "attest", plan.ID, "case", "--request-evidence", "request:ev-proof", "--response-evidence", "response:ev-proof", "--payload-variant", "special-variant"}
	for _, omitted := range []string{"--response-driven", "--parameter-name-tested", "--version-tested"} {
		args := append([]string(nil), base...)
		for _, flag := range []string{"--response-driven", "--parameter-name-tested", "--version-tested"} {
			if flag != omitted {
				args = append(args, flag)
			}
		}
		cmd := NewCommand(strings.NewReader(""), io.Discard, io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), omitted) {
			t.Fatalf("missing confirmation %s was accepted: %v", omitted, err)
		}
	}
	loaded, err := store.Load(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Attestations) != 0 {
		t.Fatalf("failed confirmation attempts persisted attestation: %+v", loaded.Attestations)
	}

	cmd := NewCommand(strings.NewReader(""), io.Discard, io.Discard)
	cmd.SetArgs(append(base, "--response-driven", "--parameter-name-tested", "--version-tested"))
	if err := cmd.Execute(); err != nil {
		t.Fatalf("complete special confirmation failed: %v", err)
	}
	loaded, err = store.Load(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Attestations) != 1 || !loaded.Attestations[0].ResponseDriven || !loaded.Attestations[0].ParameterNameTested || !loaded.Attestations[0].VersionTested || loaded.Attestations[0].BindingDigest == "" {
		t.Fatalf("special confirmations were not persisted: %+v", loaded.Attestations)
	}
}

func TestModelAssertedContextCannotReplaceOperatorAttestation(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	plan := completePentestPlanForCLI("asserted-context")
	if _, err := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans")).Save(plan); err != nil {
		t.Fatal(err)
	}
	proof := "request: POST https://lab.example.test/login\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nevidence_context: {\"identity_role_id\":\"wrong-role\",\"business_state_id\":\"wrong-state\",\"parameter_case_id\":\"wrong-parameter\",\"payload_family_id\":\"wrong-payload\",\"payload_variant\":\"wrong-variant\",\"response_driven\":true,\"parameter_name_tested\":true,\"version_tested\":true}\nstatus: 200\nbody (truncated):\nok"
	if err := xbai.NewGraphStore(dataDir).AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: proof}); err != nil {
		t.Fatal(err)
	}
	gate, err := pentestplan.Gate(plan)
	if err != nil {
		t.Fatal(err)
	}
	gate = validatePentestEvidenceReferences(dataDir, plan.ID, plan, gate)
	found := false
	for _, issue := range gate.Issues {
		found = found || issue.Category == "test_case_attestation" && issue.ID == "case"
	}
	if gate.Complete || !found {
		t.Fatalf("model-asserted role/state/payload replaced operator attestation: %+v", gate)
	}
}

func TestWaiveCLIRequiresNotApplicableRecordAndPersistsOperatorDecision(t *testing.T) {
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, ".agent", "data")
	plan := completePentestPlanForCLI("waive-session")
	plan.Features[0].Status = pentestplan.StatusNotApplicable
	plan.Features[0].BlockReason = ""
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, io.Discard)
	cmd.SetArgs([]string{"--cwd", workspace, "--json", "waive", plan.ID, "feature", "feature", "--reason", "excluded by engagement scope"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("waive CLI: %v output=%s", err, out.String())
	}
	loaded, err := store.Load(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Waivers) != 1 || loaded.Waivers[0].Source != "operator_cli" || loaded.Waivers[0].BindingDigest == "" || loaded.Features[0].BlockReason != "excluded by engagement scope" || !strings.Contains(out.String(), `"waived":true`) {
		t.Fatalf("CLI waiver not persisted: waivers=%+v feature=%+v output=%s", loaded.Waivers, loaded.Features[0], out.String())
	}

	cmd = NewCommand(strings.NewReader(""), io.Discard, io.Discard)
	cmd.SetArgs([]string{"--cwd", workspace, "waive", plan.ID, "endpoint", "endpoint", "--reason", "not applicable"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "must be not_applicable") {
		t.Fatalf("tested endpoint was waived: %v", err)
	}
}

func TestRequestEvidenceMustMatchEndpointAndParameterLocation(t *testing.T) {
	endpoint := pentestplan.Endpoint{Method: "POST", Path: "/users/{id}"}
	parameter := pentestplan.ParameterCase{ID: "param-id", Name: "id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON}}
	node := xbai.GraphNode{Type: "request", Data: map[string]any{
		"method": "POST", "url": "https://lab.example/users/1",
		"parameter_inventory_complete": true,
		"parameter_inventory":          []any{map[string]any{"location": "query", "name": "id", "path": `query["id"][0]`, "value_type": "string"}},
	}}
	if requestMatchesTestCase(node, endpoint, parameter) {
		t.Fatal("query parameter satisfied a JSON parameter case")
	}
	node.Data["parameter_inventory"] = []any{map[string]any{"location": "json", "name": "id", "path": "$.id", "value_type": "string"}}
	parameter.Kinds = append(parameter.Kinds, pentestplan.ParameterResponseDriven, pentestplan.ParameterName, pentestplan.ParameterVersion)
	node.Data["asserted_response_driven"] = false
	node.Data["asserted_parameter_name_tested"] = false
	node.Data["asserted_version_tested"] = false
	if !requestMatchesTestCase(node, endpoint, parameter) {
		t.Fatal("observable endpoint/JSON match was rejected by model-asserted semantic fields")
	}
}

func TestRequestEvidenceRequiresCompleteExactSingleDescriptor(t *testing.T) {
	endpoint := pentestplan.Endpoint{Method: "POST", Path: "/users"}
	node := xbai.GraphNode{Type: "request", Data: map[string]any{
		"method": "POST", "url": "https://lab.example/users", "parameter_inventory_complete": true,
		"parameter_inventory": []any{
			map[string]any{"location": "json", "name": "id", "path": "$.user.id", "value_type": "string"},
			map[string]any{"location": "query", "name": "mixed", "path": `query["mixed"][0]`, "value_type": "string"},
			map[string]any{"location": "json", "name": "mixed", "path": "$.mixed", "value_type": "array"},
		},
	}}
	if requestMatchesTestCase(node, endpoint, pentestplan.ParameterCase{Name: "id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON}}) {
		t.Fatal("nested $.user.id satisfied the distinct top-level $.id plan")
	}
	if !requestMatchesTestCase(node, endpoint, pentestplan.ParameterCase{Name: "user.id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON, pentestplan.ParameterNested}}) {
		t.Fatal("canonical dotted JSON path did not match its exact nested descriptor")
	}
	if requestMatchesTestCase(node, endpoint, pentestplan.ParameterCase{Name: "mixed", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterQuery, pentestplan.ParameterArray}}) {
		t.Fatal("query scalar and separate JSON array were combined into one coverage cell")
	}
	node.Data["parameter_inventory_complete"] = false
	if requestMatchesTestCase(node, endpoint, pentestplan.ParameterCase{Name: "user.id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON}}) {
		t.Fatal("truncated or invalid parameter inventory satisfied a test case")
	}

	pathNode := xbai.GraphNode{Type: "request", Data: map[string]any{
		"method": "GET", "url": "https://lab.example/users/42", "parameter_inventory_complete": true,
		"parameter_inventory": []any{map[string]any{"location": "path", "name": "path_segment_1", "path": "path[1]", "value_type": "string"}},
	}}
	if !requestMatchesTestCase(pathNode, pentestplan.Endpoint{Method: "GET", Path: "/users/{id}"}, pentestplan.ParameterCase{Name: "id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterPath}}) {
		t.Fatal("template-bound path descriptor was rejected")
	}
	pathNode.Data["url"] = "https://lab.example/users/42;lang=en"
	pathNode.Data["parameter_inventory"] = []any{map[string]any{"location": "path_matrix", "name": "lang", "path": `path[1].matrix["lang"][0]`, "value_type": "string"}}
	if !requestMatchesTestCase(pathNode, pentestplan.Endpoint{Method: "GET", Path: "/users/{id}"}, pentestplan.ParameterCase{Name: "lang", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterPath}}) {
		t.Fatal("named matrix path parameter was rejected")
	}

	multipartNode := xbai.GraphNode{Type: "request", Data: map[string]any{
		"method": "POST", "url": "https://lab.example/users", "parameter_inventory_complete": true,
		"parameter_inventory": []any{map[string]any{"location": "multipart_json", "name": "id", "path": `multipart["metadata"][0]["user"]["id"]`, "value_type": "string"}},
	}}
	if requestMatchesTestCase(multipartNode, endpoint, pentestplan.ParameterCase{Name: "id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterMultipart, pentestplan.ParameterJSON}}) {
		t.Fatal("nested multipart JSON leaf satisfied an ambiguous root id plan")
	}
	if !requestMatchesTestCase(multipartNode, endpoint, pentestplan.ParameterCase{Name: `multipart["metadata"][0]["user"]["id"]`, Kinds: []pentestplan.ParameterKind{pentestplan.ParameterMultipart, pentestplan.ParameterJSON, pentestplan.ParameterNested}}) {
		t.Fatal("exact multipart structured path was rejected")
	}
}

func TestFindingRetestEvidenceMustMatchDeclaredEndpointAndParameter(t *testing.T) {
	finding := pentestplan.Finding{ID: "finding-login", EndpointIDs: []string{"endpoint-login"}, ParameterCaseIDs: []string{"parameter-username"}}
	endpoints := map[string]pentestplan.Endpoint{
		"endpoint-login":  {ID: "endpoint-login", Method: "POST", Path: "/login"},
		"endpoint-health": {ID: "endpoint-health", Method: "GET", Path: "/health"},
	}
	parameters := map[string]pentestplan.ParameterCase{
		"parameter-username": {ID: "parameter-username", EndpointID: "endpoint-login", Name: "username", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON}},
	}
	endpointAssets := map[string]pentestplan.Asset{
		"endpoint-login":  {ID: "asset", Target: "lab.example"},
		"endpoint-health": {ID: "asset", Target: "lab.example"},
	}
	scope := pentestplan.ScopeSnapshot{AllowedDomains: []string{"lab.example"}}
	allParameters := []pentestplan.ParameterCase{parameters["parameter-username"]}
	healthRequest := xbai.GraphNode{ID: "request:health", Type: "request", Data: map[string]any{
		"method": "GET", "url": "https://lab.example/health", "parameter_inventory_complete": true, "parameter_inventory": []any{},
	}}
	healthResponse := xbai.GraphNode{ID: "response:health", Type: "response"}
	nodes := map[string]xbai.GraphNode{healthRequest.ID: healthRequest, healthResponse.ID: healthResponse}
	edges := map[string]map[string]bool{healthRequest.ID: {healthResponse.ID: true}}
	if findingEvidenceMatchesDeclaredTarget(finding, []string{healthRequest.ID, healthResponse.ID}, nodes, edges, scope, endpoints, endpointAssets, parameters, allParameters) {
		t.Fatal("unrelated /health request-response pair satisfied login finding retest")
	}
	loginRequest := xbai.GraphNode{ID: "request:login-retest", Type: "retest", Data: map[string]any{
		"method": "POST", "url": "https://lab.example/login", "parameter_inventory_complete": true,
		"parameter_inventory": []any{map[string]any{"location": "json", "name": "username", "path": "$.username", "value_type": "string"}},
	}}
	loginResponse := xbai.GraphNode{ID: "response:login-retest", Type: "response"}
	nodes[loginRequest.ID], nodes[loginResponse.ID] = loginRequest, loginResponse
	edges[loginRequest.ID] = map[string]bool{loginResponse.ID: true}
	if !findingEvidenceMatchesDeclaredTarget(finding, []string{loginRequest.ID, loginResponse.ID}, nodes, edges, scope, endpoints, endpointAssets, parameters, allParameters) {
		t.Fatal("matching login retest request-response pair was rejected")
	}
}

func TestRequestEvidenceMustMatchEndpointAssetTarget(t *testing.T) {
	asset := pentestplan.Asset{ID: "asset-b", Target: "https://b.example.test:8443/api"}
	matching := xbai.GraphNode{Data: map[string]any{"url": "https://b.example.test:8443/api/users?id=1"}}
	if !requestMatchesAssetTarget(matching, asset) {
		t.Fatal("matching asset scheme/host/port/base path was rejected")
	}
	for _, rawURL := range []string{
		"https://a.example.test:8443/api/users?id=1",
		"http://b.example.test:8443/api/users?id=1",
		"https://b.example.test/api/users?id=1",
		"https://b.example.test:8443/other",
	} {
		if requestMatchesAssetTarget(xbai.GraphNode{Data: map[string]any{"url": rawURL}}, asset) {
			t.Fatalf("mismatched asset target was accepted: %s", rawURL)
		}
	}
	defaultHTTPS := pentestplan.Asset{ID: "asset-default", Target: "https://b.example.test/api"}
	if !requestMatchesAssetTarget(xbai.GraphNode{Data: map[string]any{"url": "https://b.example.test/api/users"}}, defaultHTTPS) {
		t.Fatal("implicit default HTTPS port was rejected")
	}
	if requestMatchesAssetTarget(xbai.GraphNode{Data: map[string]any{"url": "https://b.example.test:8443/api/users"}}, defaultHTTPS) {
		t.Fatal("non-default port satisfied an asset bound to implicit HTTPS port 443")
	}
}

func TestRequestInventoryRequiresEveryDescriptorInEndpointPlan(t *testing.T) {
	endpoint := pentestplan.Endpoint{ID: "endpoint-users", Method: "POST", Path: "/users"}
	node := xbai.GraphNode{Type: "request", Data: map[string]any{
		"method": "POST", "url": "https://lab.example/users", "parameter_inventory_complete": true,
		"parameter_inventory": []any{
			map[string]any{"location": "json", "name": "id", "path": "$.id", "value_type": "string"},
			map[string]any{"location": "query", "name": "admin", "path": `query["admin"][0]`, "value_type": "string"},
		},
	}}
	idParameter := pentestplan.ParameterCase{EndpointID: endpoint.ID, Name: "id", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterJSON}}
	adminParameter := pentestplan.ParameterCase{EndpointID: endpoint.ID, Name: "admin", Kinds: []pentestplan.ParameterKind{pentestplan.ParameterQuery}}
	if requestInventoryCoveredByParameters(node, endpoint, []pentestplan.ParameterCase{idParameter}) {
		t.Fatal("request with an undeclared query descriptor passed inventory coverage")
	}
	if !requestInventoryCoveredByParameters(node, endpoint, []pentestplan.ParameterCase{idParameter, adminParameter}) {
		t.Fatal("declared JSON and query descriptors did not satisfy inventory coverage")
	}
	node.Data["parameter_inventory_complete"] = false
	if requestInventoryCoveredByParameters(node, endpoint, []pentestplan.ParameterCase{idParameter, adminParameter}) {
		t.Fatal("incomplete request inventory passed coverage")
	}
}

func TestFinalPentestGateRejectsUndeclaredRequestDescriptor(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, dataDir: dataDir}
	plan := completePentestPlanForCLI("session-extra-parameter")
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	if err := xbai.NewGraphStore(dataDir).AddEvent(plan.ID, xbai.Event{
		ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1,
		Text: "request: POST https://lab.example.test/login\nrequest_parameters: username,admin\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"},{\"location\":\"query\",\"name\":\"admin\",\"path\":\"query[\\\"admin\\\"][0]\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok",
	}); err != nil {
		t.Fatal(err)
	}
	digest, err := pentestplan.AttestationBindingDigest(plan, "case")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attest(plan.ID, "case", "request:ev-proof", "response:ev-proof", digest, "baseline", false, false, false); err != nil {
		t.Fatal(err)
	}
	artifacts, err := finalizePentestRun(st, xbai.Result{SessionID: plan.ID}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete {
		t.Fatalf("final Gate accepted undeclared request descriptor: err=%v gate=%+v", err, artifacts.Gate)
	}
	found := false
	for _, issue := range artifacts.Gate.Issues {
		found = found || issue.Category == "test_case" && issue.ID == "case" && strings.Contains(issue.Reason, "does not match")
	}
	if !found {
		t.Fatalf("missing undeclared-descriptor Gate issue: %+v", artifacts.Gate.Issues)
	}
}

func TestFinalPentestGateRejectsUnreferencedActiveRequestWithUndeclaredDescriptor(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, dataDir: dataDir}
	plan := completePentestPlanForCLI("session-unreferenced-extra")
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	graph := xbai.NewGraphStore(dataDir)
	clean := "request: POST https://lab.example.test/login\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: clean}); err != nil {
		t.Fatal(err)
	}
	digest, err := validateOperatorAttestation(dataDir, plan.ID, plan, "case", "request:ev-proof", "response:ev-proof", "baseline", false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attest(plan.ID, "case", "request:ev-proof", "response:ev-proof", digest, "baseline", false, false, false); err != nil {
		t.Fatal(err)
	}
	dirty := "request: POST https://lab.example.test/login\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"},{\"location\":\"query\",\"name\":\"admin\",\"path\":\"query[\\\"admin\\\"][0]\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-dirty-observation", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 2, Text: dirty}); err != nil {
		t.Fatal(err)
	}
	artifacts, err := finalizePentestRun(st, xbai.Result{SessionID: plan.ID}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete || !hasPentestGateIssue(artifacts.Gate, "observed_request", "request:ev-dirty-observation") {
		t.Fatalf("unreferenced active request with an undeclared descriptor passed Gate: gate=%+v err=%v", artifacts.Gate, err)
	}
}

func TestFinalPentestGateRejectsFindingAndRetestUndeclaredDescriptors(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, dataDir: dataDir}
	plan := completePentestPlanForCLI("session-finding-extra")
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	graph := xbai.NewGraphStore(dataDir)
	clean := "request: POST https://lab.example.test/login\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: clean}); err != nil {
		t.Fatal(err)
	}
	digest, err := validateOperatorAttestation(dataDir, plan.ID, plan, "case", "request:ev-proof", "response:ev-proof", "baseline", false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attest(plan.ID, "case", "request:ev-proof", "response:ev-proof", digest, "baseline", false, false, false); err != nil {
		t.Fatal(err)
	}
	dirty := "request: POST https://lab.example.test/login\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"},{\"location\":\"query\",\"name\":\"admin\",\"path\":\"query[\\\"admin\\\"][0]\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-finding-original", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 2, Text: dirty}); err != nil {
		t.Fatal(err)
	}
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-finding-retest", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 3, Text: dirty}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(plan.ID, pentestplan.Patch{Findings: []pentestplan.Finding{{
		ID: "finding-extra", Title: "undeclared input", State: pentestplan.FindingConfirmed,
		EndpointIDs: []string{"endpoint"}, ParameterCaseIDs: []string{"parameter"},
		EvidenceIDs: []string{"request:ev-finding-original", "response:ev-finding-original"},
		Retest:      &pentestplan.Retest{Status: pentestplan.StatusTested, EvidenceIDs: []string{"request:ev-finding-retest", "response:ev-finding-retest"}},
	}}}); err != nil {
		t.Fatal(err)
	}
	artifacts, err := finalizePentestRun(st, xbai.Result{SessionID: plan.ID}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete ||
		!hasPentestGateIssue(artifacts.Gate, "observed_request", "request:ev-finding-original") ||
		!hasPentestGateIssue(artifacts.Gate, "observed_request", "request:ev-finding-retest") ||
		!hasPentestGateIssue(artifacts.Gate, "finding", "finding-extra") ||
		!hasPentestGateIssue(artifacts.Gate, "finding_retest", "finding-extra") {
		t.Fatalf("finding/retest requests with undeclared descriptors passed Gate: gate=%+v err=%v", artifacts.Gate, err)
	}
}

func TestFinalPentestGateRejectsObservedUndeclaredEndpoint(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, dataDir: dataDir}
	plan := completePentestPlanForCLI("session-undeclared-endpoint")
	store := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans"))
	if _, err := store.Save(plan); err != nil {
		t.Fatal(err)
	}
	graph := xbai.NewGraphStore(dataDir)
	clean := "request: POST https://lab.example.test/login\nrequest_parameter_inventory: [{\"location\":\"json\",\"name\":\"username\",\"path\":\"$.username\",\"value_type\":\"string\"}]\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-proof", Type: xbai.EventToolResult, Tool: "http_request", StepNo: 1, Text: clean}); err != nil {
		t.Fatal(err)
	}
	digest, err := validateOperatorAttestation(dataDir, plan.ID, plan, "case", "request:ev-proof", "response:ev-proof", "baseline", false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attest(plan.ID, "case", "request:ev-proof", "response:ev-proof", digest, "baseline", false, false, false); err != nil {
		t.Fatal(err)
	}
	unknown := "request: GET https://lab.example.test/health\nrequest_parameter_inventory: []\nrequest_parameter_inventory_complete: true\nrequest_parameter_inventory_errors: []\nstatus: 200\nbody (truncated):\nok"
	if err := graph.AddEvent(plan.ID, xbai.Event{ID: "ev-unknown-endpoint", Type: xbai.EventToolResult, Tool: "http_get", StepNo: 2, Text: unknown}); err != nil {
		t.Fatal(err)
	}
	artifacts, err := finalizePentestRun(st, xbai.Result{SessionID: plan.ID}, models.Scope{AllowedDomains: []string{"lab.example.test"}})
	if !errors.Is(err, errPentestCoverageIncomplete) || artifacts.Gate.Complete || !hasPentestGateIssue(artifacts.Gate, "observed_request", "request:ev-unknown-endpoint") {
		t.Fatalf("observed undeclared endpoint passed Gate: gate=%+v err=%v", artifacts.Gate, err)
	}
}

func TestObservedRequestMustUniquelyMapToDeclaredEndpoint(t *testing.T) {
	node := xbai.GraphNode{ID: "request:ambiguous", Type: "request", Data: map[string]any{
		"tool": "http_request", "method": "GET", "url": "https://lab.example.test/users/42",
		"parameter_inventory_complete": true, "parameter_inventory": []any{},
	}}
	endpoints := map[string]pentestplan.Endpoint{
		"endpoint-id":   {ID: "endpoint-id", Method: "GET", Path: "/users/{id}"},
		"endpoint-name": {ID: "endpoint-name", Method: "GET", Path: "/users/{name}"},
	}
	assets := map[string]pentestplan.Asset{
		"endpoint-id":   {ID: "asset-a", Target: "https://lab.example.test"},
		"endpoint-name": {ID: "asset-a", Target: "https://lab.example.test"},
	}
	if _, reason := requestDeclaredPlanBinding(node, pentestplan.ScopeSnapshot{AllowedDomains: []string{"lab.example.test"}}, endpoints, assets, nil); !strings.Contains(reason, "ambiguously maps") {
		t.Fatalf("ambiguous active request mapping was accepted: %s", reason)
	}
}

func hasPentestGateIssue(gate pentestplan.GateResult, category, id string) bool {
	for _, issue := range gate.Issues {
		if issue.Category == category && issue.ID == id {
			return true
		}
	}
	return false
}

func TestRestorePentestResumeReusesAndLocksSavedScope(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, dataDir: dataDir}
	plan := &pentestplan.Plan{
		Version: pentestplan.CurrentVersion, ID: "resume-pentest",
		Scope: pentestplan.ScopeSnapshot{
			AllowedDomains: []string{"lab.example"}, AllowedURLs: []string{"https://lab.example/api"},
			ExcludedTargets: []string{"https://lab.example/api/pay"}, ActiveTesting: true, AuthorizationRef: "ENG-1",
		},
	}
	if _, err := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans")).Save(plan); err != nil {
		t.Fatal(err)
	}
	f := &flags{}
	if err := restorePentestResume(st, f, plan.ID); err != nil {
		t.Fatal(err)
	}
	if !f.pentestMode || !f.active || f.authorizationRef != "ENG-1" || !equalStringSets(f.domains, []string{"lab.example"}) || st.cfg.Runtime.ToolProfile != xbai.CLIProfilePentest {
		t.Fatalf("saved pentest scope was not restored: %#v", f)
	}
	changed := &flags{domains: []string{"other.example"}, active: true, authorizationRef: "ENG-1"}
	if err := restorePentestResume(st, changed, plan.ID); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("changed resume scope was accepted: %v", err)
	}
}

func TestExistingSessionFlagRestoresPentestBoundaryBeforeRun(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, ".agent", "data")
	sessionDir := filepath.Join(dataDir, "sessions")
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sessionID := "session-flag-pentest"
	sessionBody, err := json.Marshal(xbai.SessionRecord{ID: sessionID, Purpose: "penetration_test", Goal: "continue", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, sessionID+".json"), sessionBody, 0o600); err != nil {
		t.Fatal(err)
	}
	plan := &pentestplan.Plan{
		Version: pentestplan.CurrentVersion, ID: sessionID,
		Scope: pentestplan.ScopeSnapshot{AllowedDomains: []string{"lab.example"}, ActiveTesting: true, AuthorizationRef: "ENG-session"},
	}
	if _, err := pentestplan.NewStore(filepath.Join(dataDir, "pentest_plans")).Save(plan); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Runtime.ToolProfile = xbai.CLIProfileFull
	st := &state{cfg: &cfg, root: root, dataDir: dataDir, sessionDir: sessionDir}
	f := &flags{sessionID: sessionID}
	got, err := prepareRunResume(st, f, "")
	if err != nil {
		t.Fatal(err)
	}
	if got != sessionID || !f.pentestMode || !f.active || f.authorizationRef != "ENG-session" || !equalStringSets(f.domains, []string{"lab.example"}) || f.profile != xbai.CLIProfilePentest || st.cfg.Runtime.ToolProfile != xbai.CLIProfilePentest {
		t.Fatalf("--session continuation did not restore strict pentest boundary: resume=%q flags=%+v profile=%q", got, f, st.cfg.Runtime.ToolProfile)
	}
}

func TestPenetrationSessionCannotResumeWithoutCoveragePlan(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, ".agent", "data")
	sessionDir := filepath.Join(dataDir, "sessions")
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sessionID := "missing-pentest-plan"
	body, err := json.Marshal(xbai.SessionRecord{ID: sessionID, Purpose: "penetration_test", Goal: "continue", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, sessionID+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	st := &state{cfg: &cfg, root: root, dataDir: dataDir, sessionDir: sessionDir}
	if _, err := prepareRunResume(st, &flags{sessionID: sessionID}, ""); err == nil || !strings.Contains(err.Error(), "no valid coverage plan") {
		t.Fatalf("penetration session without plan downgraded to ordinary run: %v", err)
	}
}

func TestSecurityModesCannotOverridePentestToolSurface(t *testing.T) {
	for _, mode := range []struct {
		name      string
		pentest   bool
		codeAudit bool
	}{
		{name: "pentest", pentest: true},
		{name: "code audit", codeAudit: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			root := t.TempDir()
			cfg := config.Default()
			cfg.Runtime.ToolProfile = xbai.CLIProfileFull
			cfg.MCP.Enabled = false
			st := &state{
				cfg: &cfg, root: root, dataDir: filepath.Join(root, ".agent", "data"), sessionDir: filepath.Join(root, ".agent", "sessions"),
				memory: memory.New(filepath.Join(root, ".agent", "memory")),
			}
			app := &App{Err: io.Discard}
			reg, err := app.buildRegistry(context.Background(), st, &flags{pentestMode: mode.pentest, codeAuditMode: mode.codeAudit, sessionID: "security-session"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"workspace_write_file", "workspace_apply_patch", "workspace_run_command", "workspace_verify", "workspace_go_rename_symbol", "shell_session_start", "security_report_finalize", "git_status", "git_diff_summary", "git_review", "git_show"} {
				if _, exists := reg.Get(name); exists {
					t.Fatalf("security mode exposed %q from requested full profile: %v", name, reg.Names())
				}
			}
			for _, name := range []string{"xbai_plan_update", "xbai_context_update", "xbai_context_compact", "xbai_context_fragment_upsert", "xbai_context_fragment_remove", "save_memory"} {
				if _, exists := reg.Get(name); exists {
					t.Fatalf("security mode exposed persistent poisoning tool %q: %v", name, reg.Names())
				}
			}
			for _, name := range []string{"http_request", "pentest_plan_update", "pentest_gate", "security_finding_add"} {
				if _, exists := reg.Get(name); !exists {
					t.Fatalf("security mode lost pentest tool %q: %v", name, reg.Names())
				}
			}
			if _, exists := reg.Get("query_memory"); !exists {
				t.Fatalf("security mode lost read-only project memory query: %v", reg.Names())
			}
		})
	}
}

func TestSecurityExtensionsRemainUnknownEvenWhenExplicitlyEnabled(t *testing.T) {
	base := agentloop.NewHTTPGetTool()
	for _, f := range []*flags{{pentestMode: true, mcp: true}, {codeAuditMode: true, localTools: true}} {
		wrapped := wrapSecurityExtension(true, base)
		effects := agentloop.ToolEffects(wrapped, `{"url":"https://example.test"}`)
		if !effects.Contains(policy.EffectRead) || !effects.Contains(policy.EffectNetwork) || !effects.Contains(policy.EffectUnknown) {
			t.Fatalf("security extension effects were lowered: %v", effects)
		}
		if trustedMCPStartup(f, true) {
			t.Fatalf("security mode treated explicit MCP startup as trusted: %+v", f)
		}
	}
	if !trustedMCPStartup(&flags{mcp: true}, false) {
		t.Fatal("non-security explicit MCP startup lost its trusted opt-in behavior")
	}
	cfg := config.Default()
	cfg.Runtime.ToolProfile = xbai.CLIProfilePentest
	if !securityToolMode(&state{cfg: &cfg}, &flags{}) {
		t.Fatal("selected pentest profile was not treated as a security tool mode")
	}
}

func TestSecurityReviewPromptForbidsTargetExecution(t *testing.T) {
	st := &state{root: `C:\lab`}
	staticPrompt := buildReviewSystemPrompt(st, false)
	if !strings.Contains(staticPrompt, "不得") || !strings.Contains(staticPrompt, "任何项目命令/测试") || !strings.Contains(staticPrompt, "workspace_verify 不可用") {
		t.Fatalf("security review prompt permits target execution: %s", staticPrompt)
	}
	ordinaryPrompt := buildReviewSystemPrompt(st, true)
	if !strings.Contains(ordinaryPrompt, "只能调用 workspace_verify") {
		t.Fatalf("ordinary review lost allowlisted verification guidance: %s", ordinaryPrompt)
	}
}

func TestCodeAuditHostForcesWhiteBoxAndSavesReport(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, root: root, dataDir: dataDir}
	f := &flags{codeAuditMode: true}
	if got := securityAssessmentFor(f); got != securityreport.AssessmentWhiteBox || securityRunPurpose(f) != "security_code_audit" {
		t.Fatalf("code audit host context=%q purpose=%q", got, securityRunPurpose(f))
	}
	reg := agentloop.NewRegistry()
	securityreport.RegisterTools(reg, filepath.Join(dataDir, "security"), "audit-session", securityreport.AssessmentWhiteBox, false)
	add, _ := reg.Get("security_finding_add")
	finding := securityreport.Finding{
		AssessmentType: securityreport.AssessmentWhiteBox, Title: "Command injection", Category: "injection", CWE: "CWE-78",
		Severity: "critical", Confidence: 0.95, Status: securityreport.StatusConfirmed, Target: "handler.go",
		Source: securityreport.Location{File: "handler.go", Line: 10},
		Trace:  []securityreport.TraceStep{{Location: securityreport.Location{File: "service.go", Line: 20}, Note: "untrusted command propagated"}},
		Sink:   securityreport.Location{File: "runner.go", Line: 30}, Impact: "Arbitrary command execution.",
		Evidence:    securityreport.Evidence{Reproduction: []string{"Focused unit test reaches the command sink."}},
		Remediation: "Use direct argv and an allowlist.", Verification: "Run the injection regression test.",
	}
	body, _ := json.Marshal(map[string]any{"finding": finding})
	if _, err := add.Call(context.Background(), string(body), models.Scope{}); err != nil {
		t.Fatal(err)
	}
	paths, err := finalizeCodeAuditRun(st, xbai.Result{SessionID: "audit-session", Final: "Audit complete."})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{paths.JSON, paths.Markdown} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("code audit report missing: %v", err)
		}
	}
}

func TestRecordReviewFailurePersistsAuditableRedactedReport(t *testing.T) {
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, ".agent", "data")
	store := memory.New(filepath.Join(dataDir, "memory"))
	app := &App{Out: &strings.Builder{}, Err: &strings.Builder{}}
	cfg := config.Default()
	st := &state{cfg: &cfg, root: workspace, dataDir: dataDir, memory: store}
	evidence := review.Evidence{Root: workspace, Status: "collected"}
	cause := errors.New("provider unavailable: token=must-not-be-persisted")
	reportPath := filepath.Join(dataDir, "reviews", "parent-review-run-1.json")
	err := app.recordReviewFailure(st, "修复任务", "parent-review-run-1", "parent", "run", 1, evidence, reportPath, false, cause)
	if err == nil || !strings.Contains(err.Error(), "provider unavailable") {
		t.Fatalf("recordReviewFailure error = %v", err)
	}
	reports := readReviews(dataDir, "parent")
	if len(reports) != 1 {
		t.Fatalf("reports = %#v, want one persisted failure report", reports)
	}
	report := reports[0]
	if report.Pass || report.Evidence == nil || len(report.Findings) != 1 || report.Findings[0].Severity != "high" {
		t.Fatalf("failure report = %#v", report)
	}
	if report.ReflectionPath == "" {
		t.Fatal("failure report did not reference reflection note")
	}
	if _, err := os.Stat(report.ReflectionPath); err != nil {
		t.Fatalf("failure reflection note missing: %v", err)
	}
	encoded, _ := json.Marshal(report)
	if strings.Contains(string(encoded), "must-not-be-persisted") {
		t.Fatalf("sensitive provider error leaked into report: %s", encoded)
	}
	if got := store.Count(workspace); got != 1 {
		t.Fatalf("memory entries = %d, want one failure lesson", got)
	}
	events, eventErr := xbai.NewEventStore(dataDir).List("parent", 20)
	if eventErr != nil || len(events) != 1 || events[0].Type != xbai.EventSelfReview {
		t.Fatalf("self-review events = %#v, err=%v", events, eventErr)
	}
}

func TestRecordReviewFailureEmitsJSONResultEnvelope(t *testing.T) {
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, ".agent", "data")
	cfg := config.Default()
	st := &state{cfg: &cfg, root: workspace, dataDir: dataDir, memory: memory.New("")}
	var out, errOut strings.Builder
	app := &App{Out: &out, Err: &errOut}
	reportPath := filepath.Join(dataDir, "reviews", "review-1.json")
	err := app.recordReviewFailure(st, "audit", "review-1", "parent", "run", 1, review.Evidence{Root: workspace}, reportPath, true, errors.New("upstream down"))
	if err == nil {
		t.Fatal("expected reviewer error")
	}
	if !strings.Contains(out.String(), `"type":"self_review_result"`) || !strings.Contains(out.String(), `"error":"审查模型执行失败: upstream down"`) {
		t.Fatalf("JSON failure envelope missing: %s", out.String())
	}
}

func TestRunExecutesReadToolAndEmitsJSON(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "note.txt"), []byte("hello from workspace"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(workspace, "agent-config.yaml")
	if err := os.WriteFile(configPath, []byte(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: test-model
  timeout_seconds: 5
  max_steps: 4
runtime:
  approval: readonly
  tool_profile: minimal
  self_review: false
memory:
  dir: ""
`), 0o600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			_, _ = w.Write([]byte(`{"model":"test-model","choices":[{"message":{"role":"assistant","content":"读取文件","tool_calls":[{"id":"call-1","type":"function","function":{"name":"workspace_read_file","arguments":"{\"path\":\"note.txt\"}"}}]}}]}`))
			return
		}
		found := false
		for _, message := range request.Messages {
			if message.Role == "tool" && strings.Contains(message.Content, "hello from workspace") {
				found = true
			}
		}
		if !found {
			http.Error(w, "tool result missing", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"model":"test-model","choices":[{"message":{"role":"assistant","content":"已读取：hello from workspace"}}]}`))
	}))
	defer server.Close()
	configBody, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	configBody = []byte(strings.ReplaceAll(string(configBody), "PLACEHOLDER", server.URL))
	if err := os.WriteFile(configPath, configBody, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--json", "run", "读取 note.txt"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if calls != 2 {
		t.Fatalf("model calls = %d, want 2", calls)
	}
	if !strings.Contains(out.String(), `"workspace_read_file"`) || !strings.Contains(out.String(), "hello from workspace") {
		t.Fatalf("JSON output missing tool/final result: %s", out.String())
	}
}

func TestRunStreamsDeltasWithoutRepeatingHumanFinal(t *testing.T) {
	workspace := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["stream"] != true {
			t.Fatalf("stream payload=%#v", payload["stream"])
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"model\":\"stream\",\"choices\":[{\"delta\":{\"content\":\"hello \"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"world\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  stream: true
  base_url: PLACEHOLDER
  model: stream
runtime:
  self_review: false
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "run", "stream"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("human stream: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if strings.Count(out.String(), "hello world") != 1 || !strings.Contains(out.String(), "[session ") {
		t.Fatalf("human stream duplicated or missing final: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	cmd = NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--json", "run", "stream"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("JSON stream: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"type":"model_delta"`) || !strings.Contains(out.String(), `"delta":"hello "`) || !strings.Contains(out.String(), `"final":"hello world"`) {
		t.Fatalf("JSON stream contract missing: %s", out.String())
	}
}

func TestNoStreamFlagUsesCompleteResponse(t *testing.T) {
	workspace := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if payload["stream"] != false {
			t.Fatalf("--no-stream payload=%#v", payload["stream"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"plain","choices":[{"message":{"content":"plain final"}}]}`))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  stream: true
  base_url: PLACEHOLDER
  model: plain
runtime:
  self_review: false
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--no-stream", "run", "plain"})
	if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), "plain final") {
		t.Fatalf("no stream run: err=%v stdout=%s stderr=%s", err, out.String(), errOut.String())
	}
}

func TestRunReadonlyBlocksWriteTool(t *testing.T) {
	workspace := t.TempDir()
	configPath := filepath.Join(workspace, "agent-config.yaml")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &request)
		w.Header().Set("Content-Type", "application/json")
		for _, message := range request.Messages {
			if message.Role == "tool" && strings.Contains(message.Content, "blocked:") {
				_, _ = w.Write([]byte(`{"model":"test-model","choices":[{"message":{"role":"assistant","content":"写入被策略阻止"}}]}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"model":"test-model","choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call-write","type":"function","function":{"name":"workspace_write_file","arguments":"{\"path\":\"created.txt\",\"content\":\"must not write\"}"}}]}}]}`))
	}))
	defer server.Close()
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: test-model
  timeout_seconds: 5
  max_steps: 3
runtime:
  approval: readonly
  tool_profile: minimal
  self_review: false
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "run", "创建文件"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if _, err := os.Stat(filepath.Join(workspace, "created.txt")); !os.IsNotExist(err) {
		t.Fatalf("readonly run wrote a file: err=%v", err)
	}
	if !strings.Contains(out.String(), "写入被策略阻止") {
		t.Fatalf("final response missing: %s", out.String())
	}
}

func TestRunSelfReviewFindsIssueAndTriggersRepair(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "go.mod"), []byte("module example.invalid/selfreview\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(workspace, "agent-config.yaml")
	serverCalls := 0
	reviewCalls := 0
	mainCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverCalls++
		body, _ := io.ReadAll(r.Body)
		var request struct {
			Messages []struct {
				Role      string `json:"role"`
				Content   string `json:"content"`
				ToolCalls []any  `json:"tool_calls"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		isReview := false
		hasToolResult := false
		hasRepairGoal := false
		for _, message := range request.Messages {
			if strings.Contains(message.Content, "代码审查 Agent") {
				isReview = true
			}
			if message.Role == "tool" {
				hasToolResult = true
			}
			if strings.Contains(message.Content, "自审 findings") {
				hasRepairGoal = true
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if isReview {
			reviewCalls++
			if reviewCalls == 1 {
				_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"role":"assistant","content":"{\"pass\":false,\"summary\":\"发现遗漏\",\"findings\":[{\"severity\":\"high\",\"file\":\"note.txt\",\"issue\":\"需要修复\",\"recommendation\":\"创建修复文件\",\"evidence\":\"diff lacks fixed file\"}]}"}}]}`))
			} else {
				_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"role":"assistant","content":"{\"pass\":true,\"summary\":\"修复已验证\",\"findings\":[]}"}}]}`))
			}
			return
		}
		mainCalls++
		if hasRepairGoal && !hasToolResult {
			_, _ = w.Write([]byte(`{"model":"main","choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"repair-write","type":"function","function":{"name":"workspace_write_file","arguments":"{\"path\":\"fixed.txt\",\"content\":\"fixed\"}"}}]}}]}`))
			return
		}
		if hasToolResult {
			_, _ = w.Write([]byte(`{"model":"main","choices":[{"message":{"role":"assistant","content":"修复完成"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"main","choices":[{"message":{"role":"assistant","content":"初版完成"}}]}`))
	}))
	defer server.Close()
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: main
  timeout_seconds: 5
  max_steps: 4
runtime:
  approval: auto
  tool_profile: minimal
  self_review: true
  review_iterations: 2
  review_steps: 2
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "run", "完成任务"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if serverCalls != 5 || mainCalls != 3 || reviewCalls != 2 {
		t.Fatalf("calls=%d main=%d review=%d, want 5/3/2", serverCalls, mainCalls, reviewCalls)
	}
	if _, err := os.Stat(filepath.Join(workspace, "fixed.txt")); err != nil {
		t.Fatalf("repair did not write fixed.txt: %v", err)
	}
	if !strings.Contains(out.String(), "self-review") || !strings.Contains(out.String(), "修复完成") {
		t.Fatalf("self-review output missing: %s", out.String())
	}
	reviewEntries, err := os.ReadDir(filepath.Join(workspace, ".agent", "data", "reviews"))
	var reportEntries []os.DirEntry
	for _, entry := range reviewEntries {
		if strings.HasSuffix(entry.Name(), ".json") {
			reportEntries = append(reportEntries, entry)
		}
	}
	if err != nil || len(reportEntries) != 2 {
		t.Fatalf("review reports = %v err=%v, want two persisted reports", reportEntries, err)
	}
	var report struct {
		ReflectionPath string `json:"reflection_path"`
		Evidence       struct {
			ChangedFiles []string `json:"changed_files"`
			Checks       []struct {
				Status string `json:"status"`
			} `json:"checks"`
		} `json:"evidence"`
	}
	reportBody, err := os.ReadFile(filepath.Join(workspace, ".agent", "data", "reviews", reportEntries[len(reportEntries)-1].Name()))
	if err != nil || json.Unmarshal(reportBody, &report) != nil {
		t.Fatalf("read persisted review report: err=%v body=%s", err, reportBody)
	}
	if len(report.Evidence.Checks) != 2 || !containsPath(report.Evidence.ChangedFiles, "fixed.txt") {
		t.Fatalf("persisted evidence missing checks/snapshot delta: %#v", report.Evidence)
	}
	if report.ReflectionPath == "" {
		t.Fatal("review report did not reference reflection note")
	}
	if _, err := os.Stat(report.ReflectionPath); err != nil {
		t.Fatalf("reflection note missing: %v", err)
	}
}

func containsPath(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestFormatContextGauge(t *testing.T) {
	if got := formatContextGauge(0, 120000); got != "" {
		t.Fatalf("unknown usage should be blank, got %q", got)
	}
	if got := formatContextGauge(60000, 0); got != "" {
		t.Fatalf("unknown limit should be blank, got %q", got)
	}
	if got := formatContextGauge(60000, 120000); got != "上下文 50%" {
		t.Fatalf("half-full gauge = %q, want 上下文 50%%", got)
	}
	// A tiny transcript still rounds up to at least 1% so the gauge never reads 0%.
	if got := formatContextGauge(10, 120000); got != "上下文 1%" {
		t.Fatalf("tiny transcript gauge = %q, want 上下文 1%%", got)
	}
	// Over-budget (a post-compaction race) clamps to 100 rather than exceeding it.
	if got := formatContextGauge(200000, 120000); got != "上下文 100%" {
		t.Fatalf("over-budget gauge = %q, want 上下文 100%%", got)
	}
}

func TestNoteContextUsageSelectsBudget(t *testing.T) {
	app := &App{}
	cfg := config.Default()
	cfg.LLM.MaxContextChars = 200
	app.noteContextUsage(&state{cfg: &cfg}, xbai.Result{})
	if app.contextLimitChars != 200 {
		t.Fatalf("configured limit = %d, want 200", app.contextLimitChars)
	}
	// With MaxContextChars unset, the gauge falls back to the shared default.
	fallback := config.Default()
	fallback.LLM.MaxContextChars = 0
	app.noteContextUsage(&state{cfg: &fallback}, xbai.Result{})
	if app.contextLimitChars != defaultContextChars {
		t.Fatalf("fallback limit = %d, want %d", app.contextLimitChars, defaultContextChars)
	}
	// A nil state must not panic and leaves the default budget in place.
	app.noteContextUsage(nil, xbai.Result{})
	if app.contextLimitChars != defaultContextChars {
		t.Fatalf("nil-state limit = %d, want %d", app.contextLimitChars, defaultContextChars)
	}
}

func TestNoteSessionContextResetsAndReloads(t *testing.T) {
	dataDir := t.TempDir()
	sessionDir := filepath.Join(dataDir, "sessions")
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.LLM.MaxContextChars = 0 // exercise the shared default-budget path
	st := &state{cfg: &cfg, dataDir: dataDir, sessionDir: sessionDir}

	messages := []llm.ChatMessage{
		{Role: "user", Content: strings.Repeat("x", 4000)},
		{Role: "assistant", Content: strings.Repeat("y", 4000)},
	}
	const persisted = "reload-session"
	body, err := json.Marshal(xbai.SessionRecord{ID: persisted, Goal: "g", Messages: messages, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, persisted+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}

	app := &App{lastContextChars: 999999, contextLimitChars: 42}

	// Resuming a persisted session re-measures its stored transcript, which is
	// exactly what the next turn seeds the model with.
	app.noteSessionContext(st, persisted)
	if want := agentloop.MessageChars(messages); app.lastContextChars != want {
		t.Fatalf("resumed usage = %d, want %d", app.lastContextChars, want)
	}
	if app.contextLimitChars != defaultContextChars {
		t.Fatalf("limit = %d, want default %d", app.contextLimitChars, defaultContextChars)
	}

	// Switching to a brand-new (not yet persisted) session clears the gauge so
	// the status line stops advertising the previous thread's fill level.
	app.noteSessionContext(st, "does-not-exist")
	if app.lastContextChars != 0 {
		t.Fatalf("new-session usage = %d, want 0", app.lastContextChars)
	}

	// An empty id resets without touching disk, and a nil state must not panic.
	app.lastContextChars = 123
	app.noteSessionContext(st, "")
	if app.lastContextChars != 0 {
		t.Fatalf("empty-id usage = %d, want 0", app.lastContextChars)
	}
	app.lastContextChars = 123
	app.noteSessionContext(nil, persisted)
	if app.lastContextChars != 0 {
		t.Fatalf("nil-state usage = %d, want 0", app.lastContextChars)
	}
}

func TestSelfReviewCommandRunsReportOnlyWithoutWriteTools(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "go.mod"), []byte("module example.invalid/audit\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"role":"assistant","content":"{\"pass\":true,\"summary\":\"audit ok\",\"findings\":[]}"}}]}`))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "agent-config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: review
  timeout_seconds: 5
runtime:
  self_review: false
  review_verify: false
  tool_profile: code
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--json", "self-review", "审查代码"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "self_review_result") || !strings.Contains(out.String(), "audit ok") {
		t.Fatalf("report-only output missing: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(workspace, "fixed.txt")); !os.IsNotExist(err) {
		t.Fatal("report-only self-review unexpectedly changed workspace")
	}
}

func TestSelfReviewStrictReturnsErrorForActionableFinding(t *testing.T) {
	workspace := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"role":"assistant","content":"{\"pass\":false,\"summary\":\"bad\",\"findings\":[{\"severity\":\"high\",\"issue\":\"real issue\",\"evidence\":\"test evidence\"}]}"}}]}`))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: review
runtime:
  review_verify: false
  tool_profile: code
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--strict-self-review", "self-review", "审查"})
	if err := cmd.Execute(); !errors.Is(err, review.ErrUnresolvedFindings) {
		t.Fatalf("error=%v, want unresolved findings", err)
	}
	if !strings.Contains(out.String(), "real issue") {
		t.Fatalf("strict report missing finding: %s", out.String())
	}
}

func TestSelfReviewStrictRejectsEvidenceIncompleteFindingAndIndependentReviewer(t *testing.T) {
	workspace := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"role":"assistant","content":"{\"pass\":false,\"summary\":\"needs review\",\"findings\":[{\"severity\":\"high\",\"issue\":\"unverified concern\"}]}"}}]}`))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: false
review:
  enabled: true
  provider: openai_compatible
  base_url: PLACEHOLDER
  model: reviewer
runtime:
  review_verify: false
  tool_profile: review
  review_required: false
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--strict-self-review", "self-review", "审查"})
	if err := cmd.Execute(); !errors.Is(err, review.ErrUnresolvedFindings) {
		t.Fatalf("error=%v, want unresolved findings\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "unverified concern") {
		t.Fatalf("strict report missing finding: %s", out.String())
	}
}

func TestSelfReviewFallsBackToDeterministicReportWithoutModel(t *testing.T) {
	workspace := t.TempDir()
	configPath := filepath.Join(workspace, "config.yaml")
	if err := os.WriteFile(configPath, []byte(`
llm:
  enabled: false
review:
  enabled: false
runtime:
  review_verify: false
  review_required: false
memory:
  dir: ""
`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "--json", "self-review", "本地审查"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("deterministic self-review: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"deterministic":true`) || !strings.Contains(out.String(), "未配置审查模型") {
		t.Fatalf("deterministic report missing: %s", out.String())
	}
	reviews, err := os.ReadDir(filepath.Join(workspace, ".agent", "data", "reviews"))
	if err != nil {
		t.Fatal(err)
	}
	var sawJSON, sawReflection bool
	for _, entry := range reviews {
		sawJSON = sawJSON || strings.HasSuffix(entry.Name(), ".json")
		sawReflection = sawReflection || strings.HasSuffix(entry.Name(), ".md")
	}
	if !sawJSON || !sawReflection {
		t.Fatalf("deterministic review artifacts missing: %#v", reviews)
	}
}

func TestReviewCollectionTimeoutCoversVerificationBudget(t *testing.T) {
	if got := reviewCollectionTimeout(false, 5*time.Minute, 2); got != review.DefaultTimeout {
		t.Fatalf("non-verifying timeout=%s, want %s", got, review.DefaultTimeout)
	}
	got := reviewCollectionTimeout(true, 5*time.Minute, 2)
	if got < 10*time.Minute {
		t.Fatalf("verification timeout=%s is shorter than two check budgets", got)
	}
}

func TestSelfReviewPersistsEvidenceIncompleteLessonBeforeEarlyReturn(t *testing.T) {
	workspace := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "代码审查 Agent") {
			_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"role":"assistant","content":"{\"pass\":false,\"summary\":\"manual review needed\",\"findings\":[{\"severity\":\"high\",\"issue\":\"needs human confirmation\"}]}"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"main","choices":[{"message":{"role":"assistant","content":"主任务完成"}}]}`))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: main
  timeout_seconds: 5
runtime:
  self_review: true
  review_iterations: 2
  review_steps: 1
  review_verify: false
memory:
  dir: .agent/memory
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "run", "完成任务"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	store := memory.New(filepath.Join(workspace, ".agent", "memory"))
	if got := store.Count(workspace); got == 0 {
		t.Fatalf("evidence-incomplete review lesson was not persisted; stdout=%s stderr=%s", out.String(), errOut.String())
	}
}

func TestSelfReviewFixPromotesSingleConfiguredIterationToRepairCycle(t *testing.T) {
	workspace := t.TempDir()
	serverCalls, reviewCalls, mainCalls := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverCalls++
		body, _ := io.ReadAll(r.Body)
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &request)
		isReview, repair, hasTool := false, false, false
		for _, message := range request.Messages {
			isReview = isReview || strings.Contains(message.Content, "代码审查 Agent")
			repair = repair || strings.Contains(message.Content, "自审 findings")
			hasTool = hasTool || message.Role == "tool"
		}
		w.Header().Set("Content-Type", "application/json")
		if isReview {
			reviewCalls++
			if reviewCalls == 1 {
				_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"content":"{\"pass\":false,\"summary\":\"fix it\",\"findings\":[{\"severity\":\"high\",\"issue\":\"confirmed issue\",\"evidence\":\"test evidence\"}]}"}}]}`))
			} else {
				_, _ = w.Write([]byte(`{"model":"review","choices":[{"message":{"content":"{\"pass\":true,\"summary\":\"fixed\",\"findings\":[]}"}}]}`))
			}
			return
		}
		mainCalls++
		if repair && !hasTool {
			_, _ = w.Write([]byte(`{"model":"main","choices":[{"message":{"content":"","tool_calls":[{"id":"write-fix","type":"function","function":{"name":"workspace_write_file","arguments":"{\"path\":\"fixed.txt\",\"content\":\"ok\"}"}}]}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"main","choices":[{"message":{"content":"done"}}]}`))
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  base_url: PLACEHOLDER
  model: main
  timeout_seconds: 5
runtime:
  approval: auto
  tool_profile: minimal
  self_review: false
  review_iterations: 1
  review_steps: 1
  review_verify: false
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "self-review", "--fix", "审查并修复"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if serverCalls != 5 || mainCalls != 3 || reviewCalls != 2 {
		t.Fatalf("calls=%d main=%d review=%d, want 5/3/2", serverCalls, mainCalls, reviewCalls)
	}
	if _, err := os.Stat(filepath.Join(workspace, "fixed.txt")); err != nil {
		t.Fatalf("--fix did not repair finding: %v", err)
	}
}

func TestMCPCLIAddAndListPersistsRuntimeDefinitionWithoutConnecting(t *testing.T) {
	workspace := t.TempDir()
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "mcp", "add", "--enabled", "local", "echo", "--", "hello"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("mcp add: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if _, err := os.Stat(filepath.Join(workspace, ".agent", "data", "mcp_servers.json")); err != nil {
		t.Fatalf("runtime MCP file missing: %v", err)
	}
	out.Reset()
	errOut.Reset()
	cmd = NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "mcp", "list", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("mcp list: %v", err)
	}
	if !strings.Contains(out.String(), `"name":"local"`) || !strings.Contains(out.String(), `"enabled":true`) {
		t.Fatalf("mcp list omitted persisted server: %s", out.String())
	}
}

func TestMCPCLIAddStreamableHTTPPersistsOnlyBearerEnvironmentName(t *testing.T) {
	workspace := t.TempDir()
	t.Setenv("MCP_CLI_TOKEN", "must-not-be-persisted")
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{
		"--cwd", workspace, "mcp", "add", "--transport", "http",
		"--url", "https://example.test/mcp", "--bearer-token-env", "MCP_CLI_TOKEN", "remote",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("mcp add Streamable HTTP: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	path := filepath.Join(workspace, ".agent", "data", "mcp_servers.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"transport": "streamable_http"`) || !strings.Contains(string(body), `"bearer_token_env": "MCP_CLI_TOKEN"`) {
		t.Fatalf("runtime MCP definition was not normalized: %s", body)
	}
	if strings.Contains(string(body), "must-not-be-persisted") {
		t.Fatalf("runtime MCP definition leaked bearer token: %s", body)
	}

	out.Reset()
	errOut.Reset()
	cmd = NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--json", "mcp", "list"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("mcp list: %v", err)
	}
	if !strings.Contains(out.String(), `"transport":"streamable_http"`) || !strings.Contains(out.String(), `"bearer_token_env":"MCP_CLI_TOKEN"`) || strings.Contains(out.String(), "must-not-be-persisted") {
		t.Fatalf("unexpected or unsafe MCP status: %s", out.String())
	}
}

func TestMCPCLIAddStreamableHTTPRejectsStdioOnlyFields(t *testing.T) {
	tests := [][]string{
		{"--transport", "streamable_http", "--url", "https://example.test/mcp", "remote", "node"},
		{"--transport", "streamable_http", "--url", "https://example.test/mcp", "--env", "TOKEN=value", "remote"},
		{"--transport", "streamable_http", "--url", "https://example.test/mcp", "--bearer-token-env", "NOT-VALID", "remote"},
		{"--transport", "streamable_http", "--url", "https://example.test/mcp?token=must-not-persist", "remote"},
	}
	for _, args := range tests {
		workspace := t.TempDir()
		var out, errOut strings.Builder
		cmd := NewCommand(strings.NewReader(""), &out, &errOut)
		fullArgs := append([]string{"--cwd", workspace, "mcp", "add"}, args...)
		cmd.SetArgs(fullArgs)
		if err := cmd.Execute(); err == nil {
			t.Errorf("mcp add unexpectedly accepted args %#v", args)
		}
		if _, err := os.Stat(filepath.Join(workspace, ".agent", "data", "mcp_servers.json")); err == nil {
			t.Errorf("rejected MCP definition %#v was persisted", args)
		}
	}
}

func TestLocalToolCLIInitBuildListAndTestWithoutShell(t *testing.T) {
	workspace := t.TempDir()
	run := func(args ...string) (string, string, error) {
		var out, errOut strings.Builder
		cmd := NewCommand(strings.NewReader(""), &out, &errOut)
		cmd.SetArgs(append([]string{"--cwd", workspace, "--approval", "auto"}, args...))
		err := cmd.Execute()
		return out.String(), errOut.String(), err
	}
	if _, _, err := run("tool", "init", "http_get"); err == nil {
		t.Fatal("local tool was allowed to shadow a built-in tool")
	}
	out, errOut, err := run("tool", "init", "packet_helper", "--description", "Analyze a packet", "--effects", "read")
	if err != nil {
		t.Fatalf("tool init: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}
	for _, path := range []string{
		filepath.Join(workspace, "tools", "packet_helper", "main.go"),
		filepath.Join(workspace, "tools", "packet_helper", "go.mod"),
		filepath.Join(workspace, ".agent", "tools", "packet_helper.json"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("scaffold file missing %s: %v", path, err)
		}
	}
	out, errOut, err = run("tool", "build", "packet_helper")
	if err != nil {
		t.Fatalf("tool build: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}
	out, errOut, err = run("tool", "list", "--json")
	if err != nil || !strings.Contains(out, `"name":"packet_helper"`) || !strings.Contains(out, `"exec"`) {
		t.Fatalf("tool list: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}
	out, _, err = run("tools", "--json")
	if err != nil || strings.Contains(out, `"name":"packet_helper"`) {
		t.Fatalf("local tool loaded without explicit opt-in: err=%v output=%s", err, out)
	}
	out, _, err = run("--local-tools", "tools", "--json")
	if err != nil || !strings.Contains(out, `"name":"packet_helper"`) {
		t.Fatalf("local tool missing after opt-in: err=%v output=%s", err, out)
	}
	out, errOut, err = run("tool", "test", "packet_helper", "--args", `{"value":"hello world"}`)
	if err != nil || !strings.Contains(out, "packet_helper completed") || !strings.Contains(out, "hello world") {
		t.Fatalf("tool test: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}
}

func TestLocalToolInitRejectsSymlinkedToolsDirectory(t *testing.T) {
	workspace := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(workspace, "tools")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "tool", "init", "unsafe_tool"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("tool init accepted a symlinked tools directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "unsafe_tool", "main.go")); err == nil {
		t.Fatal("tool init wrote outside the workspace")
	}
}

func TestLoadStateRejectsSymlinkedProjectAgentDirectory(t *testing.T) {
	workspace := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(workspace, ".agent")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	t.Setenv("AGENT_RUNTIME_DATA_DIR", ".agent/data")
	app := &App{}
	if _, err := app.loadState(&flags{cwd: workspace}, false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("loadState accepted a symlinked project .agent directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "data")); !os.IsNotExist(err) {
		t.Fatalf("loadState created state outside the project: %v", err)
	}
}

func TestLoadStateAllowsRealExternalDataDirectoryButRejectsSymlinkedAncestor(t *testing.T) {
	workspace := t.TempDir()
	external := t.TempDir()
	t.Setenv("AGENT_RUNTIME_DATA_DIR", external)
	app := &App{}
	st, err := app.loadState(&flags{cwd: workspace}, false)
	if err != nil {
		t.Fatalf("loadState rejected a real external data directory: %v", err)
	}
	if st.dataDir != filepath.Clean(external) {
		t.Fatalf("dataDir=%q, want %q", st.dataDir, filepath.Clean(external))
	}
	if info, err := os.Stat(filepath.Join(external, "sessions")); err != nil || !info.IsDir() {
		t.Fatalf("external session directory was not created: info=%v err=%v", info, err)
	}

	outside := t.TempDir()
	linkRoot := t.TempDir()
	link := filepath.Join(linkRoot, "redirect")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	t.Setenv("AGENT_RUNTIME_DATA_DIR", filepath.Join(link, "data"))
	if _, err := app.loadState(&flags{cwd: workspace}, false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("loadState accepted an external data directory beneath a symlink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "data")); !os.IsNotExist(err) {
		t.Fatalf("loadState created data through external symlink: %v", err)
	}
}

func TestSessionsJSONUsesEmptyArray(t *testing.T) {
	workspace := t.TempDir()
	var out, errOut strings.Builder
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--json", "sessions"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("sessions: %v\nstderr=%s", err, errOut.String())
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("empty sessions JSON=%q, want []", out.String())
	}
}

func TestBuildSystemPromptInjectsProjectMemory(t *testing.T) {
	store := memory.New(t.TempDir())
	if err := store.Append(memory.Entry{Project: "repo", Category: "code", Title: "known lesson", Content: "run the focused test after editing", Trust: 0.9}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	state := &state{cfg: &cfg, root: "repo", memory: store}
	prompt := buildSystemPrompt(state, "fix bug", models.Scope{}, false, false)
	if !strings.Contains(prompt, "known lesson") || !strings.Contains(prompt, "focused test") {
		t.Fatalf("memory was not injected: %s", prompt)
	}
}

func TestBuildSystemPromptOnlyClaimsCoveragePlanForStrictPentest(t *testing.T) {
	cfg := config.Default()
	state := &state{cfg: &cfg, root: "repo"}
	ordinary := buildSystemPrompt(state, "inspect code", models.Scope{}, false, false)
	if strings.Contains(ordinary, "本任务已创建") || strings.Contains(ordinary, "CLI 会再次执行门禁") {
		t.Fatalf("ordinary pentest-profile run falsely claimed strict gate: %s", ordinary)
	}
	strict := buildSystemPrompt(state, "test lab", models.Scope{AllowedDomains: []string{"lab.example"}}, true, false)
	if !strings.Contains(strict, "本任务已创建") || !strings.Contains(strict, "pentest_gate") {
		t.Fatalf("strict pentest prompt omitted coverage workflow: %s", strict)
	}
}

func TestPersistReviewLessonIsProjectScopedAndDeduplicated(t *testing.T) {
	store := memory.New(t.TempDir())
	cfg := config.Default()
	st := &state{cfg: &cfg, root: "repo", memory: store}
	report := review.Report{Pass: true, Summary: "all checks passed"}
	if err := persistReviewLesson(st, "fix parser", report); err != nil {
		t.Fatal(err)
	}
	if err := persistReviewLesson(st, "fix parser", report); err != nil {
		t.Fatal(err)
	}
	if got := store.Count("repo"); got != 1 {
		t.Fatalf("memory count=%d, want one deduplicated lesson", got)
	}
	if got := store.Count("other"); got != 0 {
		t.Fatalf("memory leaked across projects: %d", got)
	}
}

func TestBuildRepairGoalIncludesOnlyEvidenceBackedActionableFindings(t *testing.T) {
	goal := buildRepairGoal("原任务", review.Report{Summary: "mixed", Findings: []review.Finding{
		{Severity: "low", Issue: "style only", Evidence: "line 1"},
		{Severity: "high", Issue: "confirmed", Evidence: "failing test"},
		{Severity: "high", Issue: "uncertain"},
	}})
	if !strings.Contains(goal, "confirmed") || strings.Contains(goal, "style only") || strings.Contains(goal, "uncertain") {
		t.Fatalf("repair goal was not focused: %s", goal)
	}
}

func TestApplyProviderSpecificAPIKeysAfterCLIOverrides(t *testing.T) {
	// Keep this test independent of credentials that may be present in the
	// developer environment; provider-specific lookup is process-global.
	for _, name := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_API_KEY"} {
		t.Setenv(name, "")
	}
	t.Setenv("ANTHROPIC_API_KEY", "anthropic-from-env")
	t.Setenv("OPENAI_API_KEY", "openai-from-env")

	cfg := config.Default()
	cfg.LLM.Provider = "anthropic"
	cfg.LLM.APIKey = "stale-primary-key"
	cfg.Review.Provider = "claude"
	cfg.Review.APIKey = "stale-review-key"
	applyProviderSpecificAPIKeys(&cfg, &flags{provider: "anthropic", reviewProvider: "claude"})
	if cfg.LLM.APIKey != "anthropic-from-env" {
		t.Fatalf("primary provider key = %q, want anthropic env key", cfg.LLM.APIKey)
	}
	if cfg.Review.APIKey != "anthropic-from-env" {
		t.Fatalf("review provider key = %q, want anthropic env key", cfg.Review.APIKey)
	}

}

func TestApplyProviderSpecificAPIKeysKeepsExplicitFlagValues(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "environment-key")
	cfg := config.Default()
	cfg.LLM.Provider = "anthropic"
	cfg.Review.Provider = "anthropic"
	cfg.LLM.APIKey = "explicit-primary"
	cfg.Review.APIKey = "explicit-review"
	applyProviderSpecificAPIKeys(&cfg, &flags{
		provider: "anthropic", apiKey: "explicit-primary",
		reviewProvider: "anthropic", reviewAPIKey: "explicit-review",
	})
	if cfg.LLM.APIKey != "explicit-primary" || cfg.Review.APIKey != "explicit-review" {
		t.Fatalf("explicit keys were overwritten: primary=%q review=%q", cfg.LLM.APIKey, cfg.Review.APIKey)
	}
}

func TestApplyProviderSpecificAPIKeysFollowsPrimaryProviderForInheritedReview(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "openai-key")
	t.Setenv("ANTHROPIC_API_KEY", "anthropic-key")
	cfg := config.Default()
	cfg.LLM.Provider = "anthropic" // final provider after CLI flag application
	cfg.LLM.APIKey = "openai-key"  // selected before the flag was applied
	cfg.Review.Model = "review-model"
	cfg.Review.APIKey = "openai-key" // selected while the config was loaded
	applyProviderSpecificAPIKeys(&cfg, &flags{provider: "anthropic"})
	if cfg.LLM.APIKey != "anthropic-key" || cfg.Review.APIKey != "anthropic-key" {
		t.Fatalf("inherited provider keys did not follow override: primary=%q review=%q", cfg.LLM.APIKey, cfg.Review.APIKey)
	}
}
