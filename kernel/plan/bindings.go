package plan

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type attestationBindingIndex struct {
	assets          map[string]Asset
	features        map[string]Feature
	endpoints       map[string]Endpoint
	roles           map[string]IdentityRole
	states          map[string]BusinessState
	parameters      map[string]ParameterCase
	payloads        map[string]PayloadFamily
	testCases       map[string]TestCase
	inventoryDigest string
}

// AttestationBindingDigest returns the immutable semantic identity of one
// matrix cell. Progress status and evidence lists are intentionally excluded.
func AttestationBindingDigest(plan *Plan, testCaseID string) (string, error) {
	if plan == nil {
		return "", errors.New("pentest plan is nil")
	}
	draft := *plan
	draft.Attestations = nil
	draft.Waivers = nil
	canonical, err := canonicalPlan(&draft)
	if err != nil {
		return "", err
	}
	return newAttestationBindingIndex(canonical).digest(canonical, strings.TrimSpace(testCaseID))
}

// WaiverBindingDigest binds an operator waiver to the current semantic record
// and authorization boundary. The supplied reason is part of that binding.
func WaiverBindingDigest(plan *Plan, category, recordID, reason string) (string, error) {
	if plan == nil {
		return "", errors.New("pentest plan is nil")
	}
	draft := *plan
	draft.Attestations = nil
	draft.Waivers = nil
	canonical, err := canonicalPlan(&draft)
	if err != nil {
		return "", err
	}
	return newAttestationBindingIndex(canonical).waiverDigest(canonical, category, recordID, reason)
}

func newAttestationBindingIndex(plan *Plan) attestationBindingIndex {
	index := attestationBindingIndex{
		assets: map[string]Asset{}, features: map[string]Feature{}, endpoints: map[string]Endpoint{},
		roles: map[string]IdentityRole{}, states: map[string]BusinessState{}, parameters: map[string]ParameterCase{},
		payloads: map[string]PayloadFamily{}, testCases: map[string]TestCase{},
	}
	if plan == nil {
		return index
	}
	for _, item := range plan.Assets {
		index.assets[item.ID] = item
	}
	for _, item := range plan.Features {
		index.features[item.ID] = item
	}
	for _, item := range plan.Endpoints {
		index.endpoints[item.ID] = item
	}
	for _, item := range plan.IdentityRoles {
		index.roles[item.ID] = item
	}
	for _, item := range plan.BusinessStates {
		index.states[item.ID] = item
	}
	for _, item := range plan.ParameterCases {
		index.parameters[item.ID] = item
	}
	for _, item := range plan.PayloadFamilies {
		index.payloads[item.ID] = item
	}
	for _, item := range plan.TestCases {
		index.testCases[item.ID] = item
	}
	index.inventoryDigest = semanticInventoryDigest(plan)
	return index
}

func (index attestationBindingIndex) digest(plan *Plan, testCaseID string) (string, error) {
	testCase, ok := index.testCases[testCaseID]
	if !ok {
		return "", fmt.Errorf("test case %q not found", testCaseID)
	}
	endpoint, endpointOK := index.endpoints[testCase.EndpointID]
	role, roleOK := index.roles[testCase.IdentityRoleID]
	state, stateOK := index.states[testCase.BusinessStateID]
	parameter, parameterOK := index.parameters[testCase.ParameterCaseID]
	payload, payloadOK := index.payloads[testCase.PayloadFamilyID]
	feature, featureOK := index.features[endpoint.FeatureID]
	asset, assetOK := index.assets[feature.AssetID]
	if !endpointOK || !roleOK || !stateOK || !parameterOK || !payloadOK || !featureOK || !assetOK {
		return "", fmt.Errorf("test case %q has incomplete binding references", testCaseID)
	}
	asset = semanticAsset(asset)
	feature = semanticFeature(feature)
	endpoint = semanticEndpoint(endpoint)
	role = semanticRole(role)
	state = semanticState(state)
	parameter = semanticParameter(parameter)
	payload = semanticPayload(payload)
	testCase = semanticTestCase(testCase)
	binding := struct {
		PlanID    string        `json:"plan_id"`
		Scope     ScopeSnapshot `json:"scope"`
		Asset     Asset         `json:"asset"`
		Feature   Feature       `json:"feature"`
		Endpoint  Endpoint      `json:"endpoint"`
		Role      IdentityRole  `json:"role"`
		State     BusinessState `json:"state"`
		Parameter ParameterCase `json:"parameter"`
		Payload   PayloadFamily `json:"payload"`
		TestCase  TestCase      `json:"test_case"`
	}{plan.ID, plan.Scope, asset, feature, endpoint, role, state, parameter, payload, testCase}
	body, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%x", sum), nil
}

func (index attestationBindingIndex) waiverDigest(plan *Plan, category, recordID, reason string) (string, error) {
	category = strings.ToLower(strings.TrimSpace(category))
	recordID = strings.TrimSpace(recordID)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "", errors.New("waiver reason is required")
	}
	_, _, _, err := index.waiverRecord(plan, category, recordID)
	if err != nil {
		return "", err
	}
	binding := struct {
		PlanID          string        `json:"plan_id"`
		Scope           ScopeSnapshot `json:"scope"`
		Category        string        `json:"category"`
		RecordID        string        `json:"record_id"`
		Reason          string        `json:"reason"`
		InventoryDigest string        `json:"inventory_digest"`
	}{plan.ID, plan.Scope, category, recordID, reason, index.inventoryDigest}
	body, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%x", sum), nil
}

func (index attestationBindingIndex) waiverRecord(plan *Plan, category, recordID string) (any, Status, string, error) {
	switch category {
	case "asset":
		item, ok := index.assets[recordID]
		if !ok {
			break
		}
		return semanticAsset(item), item.Status, item.BlockReason, nil
	case "feature":
		item, ok := index.features[recordID]
		asset, assetOK := index.assets[item.AssetID]
		if !ok || !assetOK {
			break
		}
		return struct {
			Asset   Asset   `json:"asset"`
			Feature Feature `json:"feature"`
		}{semanticAsset(asset), semanticFeature(item)}, item.Status, item.BlockReason, nil
	case "endpoint":
		item, ok := index.endpoints[recordID]
		feature, featureOK := index.features[item.FeatureID]
		asset, assetOK := index.assets[feature.AssetID]
		if !ok || !featureOK || !assetOK {
			break
		}
		return struct {
			Asset    Asset    `json:"asset"`
			Feature  Feature  `json:"feature"`
			Endpoint Endpoint `json:"endpoint"`
		}{semanticAsset(asset), semanticFeature(feature), semanticEndpoint(item)}, item.Status, item.BlockReason, nil
	case "identity_role":
		item, ok := index.roles[recordID]
		if !ok {
			break
		}
		return semanticRole(item), item.Status, item.BlockReason, nil
	case "business_state":
		item, ok := index.states[recordID]
		feature, featureOK := index.features[item.FeatureID]
		asset, assetOK := index.assets[feature.AssetID]
		if !ok || !featureOK || !assetOK {
			break
		}
		return struct {
			Asset   Asset         `json:"asset"`
			Feature Feature       `json:"feature"`
			State   BusinessState `json:"state"`
		}{semanticAsset(asset), semanticFeature(feature), semanticState(item)}, item.Status, item.BlockReason, nil
	case "parameter_case":
		item, ok := index.parameters[recordID]
		endpoint, endpointOK := index.endpoints[item.EndpointID]
		feature, featureOK := index.features[endpoint.FeatureID]
		asset, assetOK := index.assets[feature.AssetID]
		if !ok || !endpointOK || !featureOK || !assetOK {
			break
		}
		return struct {
			Asset     Asset         `json:"asset"`
			Feature   Feature       `json:"feature"`
			Endpoint  Endpoint      `json:"endpoint"`
			Parameter ParameterCase `json:"parameter"`
		}{semanticAsset(asset), semanticFeature(feature), semanticEndpoint(endpoint), semanticParameter(item)}, item.Status, item.BlockReason, nil
	case "payload_family":
		item, ok := index.payloads[recordID]
		if !ok {
			break
		}
		return semanticPayload(item), item.Status, item.BlockReason, nil
	case "test_case":
		item, ok := index.testCases[recordID]
		if !ok {
			break
		}
		digest, err := index.digest(plan, recordID)
		if err != nil {
			return nil, "", "", err
		}
		return map[string]string{"cell_binding": digest}, item.Status, item.BlockReason, nil
	default:
		return nil, "", "", fmt.Errorf("unsupported waiver category %q", category)
	}
	return nil, "", "", fmt.Errorf("%s record %q not found", category, recordID)
}

func semanticAsset(item Asset) Asset {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticFeature(item Feature) Feature {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticEndpoint(item Endpoint) Endpoint {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticRole(item IdentityRole) IdentityRole {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticState(item BusinessState) BusinessState {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticParameter(item ParameterCase) ParameterCase {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticPayload(item PayloadFamily) PayloadFamily {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticTestCase(item TestCase) TestCase {
	item.Status, item.EvidenceIDs, item.BlockReason = "", nil, ""
	return item
}

func semanticInventoryDigest(plan *Plan) string {
	if plan == nil {
		return ""
	}
	assets := make([]Asset, 0, len(plan.Assets))
	for _, item := range plan.Assets {
		assets = append(assets, semanticAsset(item))
	}
	features := make([]Feature, 0, len(plan.Features))
	for _, item := range plan.Features {
		features = append(features, semanticFeature(item))
	}
	endpoints := make([]Endpoint, 0, len(plan.Endpoints))
	for _, item := range plan.Endpoints {
		endpoints = append(endpoints, semanticEndpoint(item))
	}
	roles := make([]IdentityRole, 0, len(plan.IdentityRoles))
	for _, item := range plan.IdentityRoles {
		roles = append(roles, semanticRole(item))
	}
	states := make([]BusinessState, 0, len(plan.BusinessStates))
	for _, item := range plan.BusinessStates {
		states = append(states, semanticState(item))
	}
	parameters := make([]ParameterCase, 0, len(plan.ParameterCases))
	for _, item := range plan.ParameterCases {
		parameters = append(parameters, semanticParameter(item))
	}
	payloads := make([]PayloadFamily, 0, len(plan.PayloadFamilies))
	for _, item := range plan.PayloadFamilies {
		payloads = append(payloads, semanticPayload(item))
	}
	testCases := make([]TestCase, 0, len(plan.TestCases))
	for _, item := range plan.TestCases {
		testCases = append(testCases, semanticTestCase(item))
	}
	inventory := struct {
		Assets          []Asset         `json:"assets"`
		Features        []Feature       `json:"features"`
		Endpoints       []Endpoint      `json:"endpoints"`
		IdentityRoles   []IdentityRole  `json:"identity_roles"`
		BusinessStates  []BusinessState `json:"business_states"`
		ParameterCases  []ParameterCase `json:"parameter_cases"`
		PayloadFamilies []PayloadFamily `json:"payload_families"`
		TestCases       []TestCase      `json:"test_cases"`
	}{assets, features, endpoints, roles, states, parameters, payloads, testCases}
	body, _ := json.Marshal(inventory)
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%x", sum)
}
