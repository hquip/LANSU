package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	agentloop "xbai/harness"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

const maxPlanToolOutput = 4 << 20

type planToolBase struct {
	Store         *Store
	CurrentPlanID string
	ValidateGate  GateValidator
}

type GateValidator func(planID string, plan *Plan, gate GateResult) GateResult

type planUpdateTool struct{ planToolBase }
type planReadTool struct{ planToolBase }
type planGateTool struct{ planToolBase }

// RegisterTools exposes the persistent pentest coverage plan to an agent.
func RegisterTools(reg *agentloop.Registry, root, currentPlanID string, validators ...GateValidator) {
	if reg == nil || strings.TrimSpace(root) == "" {
		return
	}
	var validator GateValidator
	if len(validators) > 0 {
		validator = validators[0]
	}
	base := planToolBase{Store: NewStore(filepath.Clean(root)), CurrentPlanID: strings.TrimSpace(currentPlanID), ValidateGate: validator}
	reg.Register(&planUpdateTool{base})
	reg.Register(&planReadTool{base})
	reg.Register(&planGateTool{base})
}

func (t *planUpdateTool) Active() bool { return false }
func (t *planReadTool) Active() bool   { return false }
func (t *planGateTool) Active() bool   { return false }

func (t *planUpdateTool) Effects() policy.Effects { return policy.Effects{policy.EffectWrite} }
func (t *planReadTool) Effects() policy.Effects   { return policy.Effects{policy.EffectRead} }
func (t *planGateTool) Effects() policy.Effects   { return policy.Effects{policy.EffectRead} }

func (t *planUpdateTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "pentest_plan_update",
		Description: "Upsert authorized penetration-test coverage records by id. Track assets, features, endpoints, roles, business states, all parameter locations/structures, payload families, explicit role/state/parameter/payload test cases, evidence and finding retests. The operator-owned authorization scope is immutable.",
		Parameters: map[string]any{
			"type": "object", "additionalProperties": false,
			"properties": map[string]any{
				"plan_id": map[string]any{"type": "string", "description": "Optional; defaults to the current task."},
				"patch":   planPatchSchema(),
			},
			"required": []string{"patch"},
		},
	}
}

func planPatchSchema() map[string]any {
	stringsArray := func() map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	}
	status := map[string]any{"type": "string", "enum": []string{"pending", "in_progress", "tested", "blocked", "not_applicable"}}
	array := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{
			"type": "object", "additionalProperties": false, "properties": properties, "required": required,
		}}
	}
	common := func() map[string]any {
		return map[string]any{
			"id": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"},
			"description": map[string]any{"type": "string"}, "status": status,
			"evidence_ids": stringsArray(), "block_reason": map[string]any{"type": "string"},
		}
	}
	assets := common()
	assets["kind"] = map[string]any{"type": "string"}
	assets["target"] = map[string]any{"type": "string"}
	features := common()
	features["asset_id"] = map[string]any{"type": "string"}
	roles := common()
	states := common()
	states["feature_id"] = map[string]any{"type": "string"}
	endpoints := common()
	delete(endpoints, "name")
	endpoints["feature_id"] = map[string]any{"type": "string"}
	endpoints["method"] = map[string]any{"type": "string"}
	endpoints["path"] = map[string]any{"type": "string"}
	endpoints["identity_role_ids"] = stringsArray()
	endpoints["business_state_ids"] = stringsArray()
	parameters := common()
	parameters["endpoint_id"] = map[string]any{"type": "string"}
	parameters["kinds"] = map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"path", "query", "header", "cookie", "form", "json", "multipart", "array", "nested", "response_driven", "name", "version"}}}
	parameters["identity_role_ids"] = stringsArray()
	parameters["business_state_ids"] = stringsArray()
	parameters["payload_family_ids"] = stringsArray()
	payloads := common()
	payloads["parameter_case_ids"] = stringsArray()
	testCases := map[string]any{
		"id": map[string]any{"type": "string"}, "endpoint_id": map[string]any{"type": "string"},
		"identity_role_id": map[string]any{"type": "string"}, "business_state_id": map[string]any{"type": "string"},
		"parameter_case_id": map[string]any{"type": "string"}, "payload_family_id": map[string]any{"type": "string"},
		"status": status, "evidence_ids": stringsArray(), "block_reason": map[string]any{"type": "string"},
	}
	findings := map[string]any{
		"id": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"},
		"state":        map[string]any{"type": "string", "enum": []string{"suspected", "confirmed", "false_positive", "resolved"}},
		"endpoint_ids": stringsArray(), "parameter_case_ids": stringsArray(), "evidence_ids": stringsArray(),
		"retest": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
			"status": status, "evidence_ids": stringsArray(), "block_reason": map[string]any{"type": "string"},
		}},
	}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "Partial Plan records. Omitted arrays remain unchanged; records are replaced by id.",
		"properties": map[string]any{
			"assets":           array(assets, "id", "name", "status"),
			"features":         array(features, "id", "asset_id", "name", "status"),
			"endpoints":        array(endpoints, "id", "feature_id", "method", "path", "status"),
			"identity_roles":   array(roles, "id", "name", "status"),
			"business_states":  array(states, "id", "feature_id", "name", "status"),
			"parameter_cases":  array(parameters, "id", "endpoint_id", "name", "kinds", "status"),
			"payload_families": array(payloads, "id", "name", "status"),
			"test_cases":       array(testCases, "id", "endpoint_id", "identity_role_id", "business_state_id", "parameter_case_id", "payload_family_id", "status"),
			"findings":         array(findings, "id", "title", "state"),
		},
	}
}

func (t *planReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "pentest_plan_read",
		Description: "Read the current penetration-test plan and deterministic coverage totals.",
		Parameters: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
			"plan_id": map[string]any{"type": "string"},
		}},
	}
}

func (t *planGateTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "pentest_gate",
		Description: "Fail-closed completion audit for the current penetration test. It reports every untested asset, feature, endpoint, role, business state, parameter, payload family, matrix test case, invalid evidence link, and missing later retest.",
		Parameters: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
			"plan_id": map[string]any{"type": "string"},
		}},
	}
}

func (t *planUpdateTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var input struct {
		PlanID string `json:"plan_id"`
		Patch  Patch  `json:"patch"`
	}
	if err := decodePlanToolArgs(args, &input); err != nil {
		return "", err
	}
	planID, err := t.planID(input.PlanID)
	if err != nil {
		return "", err
	}
	plan, err := t.Store.Upsert(planID, input.Patch)
	if err != nil {
		return "", err
	}
	coverage, err := Coverage(plan)
	if err != nil {
		return "", err
	}
	gate, err := Gate(plan)
	if err != nil {
		return "", err
	}
	if t.ValidateGate != nil {
		gate = t.ValidateGate(planID, plan, gate)
	}
	return marshalPlanTool(map[string]any{"plan_id": planID, "coverage": coverage, "gate": gate})
}

func (t *planReadTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var input struct {
		PlanID string `json:"plan_id"`
	}
	if err := decodePlanToolArgs(args, &input); err != nil {
		return "", err
	}
	planID, err := t.planID(input.PlanID)
	if err != nil {
		return "", err
	}
	plan, err := t.Store.Load(planID)
	if err != nil {
		return "", err
	}
	coverage, err := Coverage(plan)
	if err != nil {
		return "", err
	}
	return marshalPlanTool(map[string]any{"plan": plan, "coverage": coverage})
}

func (t *planGateTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var input struct {
		PlanID string `json:"plan_id"`
	}
	if err := decodePlanToolArgs(args, &input); err != nil {
		return "", err
	}
	planID, err := t.planID(input.PlanID)
	if err != nil {
		return "", err
	}
	plan, err := t.Store.Load(planID)
	if err != nil {
		return "", err
	}
	gate, err := Gate(plan)
	if err != nil {
		return "", err
	}
	if t.ValidateGate != nil {
		gate = t.ValidateGate(planID, plan, gate)
	}
	return marshalPlanTool(gate)
}

func (t planToolBase) planID(raw string) (string, error) {
	planID := strings.TrimSpace(raw)
	current := strings.TrimSpace(t.CurrentPlanID)
	if current != "" && planID != "" && planID != current {
		return "", errors.New("plan_id must match the current task")
	}
	if planID == "" {
		planID = current
	}
	if err := validateID("plan", planID); err != nil {
		return "", err
	}
	return planID, nil
}

func decodePlanToolArgs(raw string, destination any) error {
	if strings.TrimSpace(raw) == "" {
		raw = "{}"
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid arguments: multiple JSON values")
	}
	return nil
}

func marshalPlanTool(value any) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if len(body) > maxPlanToolOutput {
		return "", fmt.Errorf("pentest plan tool output exceeds %d bytes", maxPlanToolOutput)
	}
	return string(body), nil
}
