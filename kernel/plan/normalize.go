package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

func canonicalPlan(input *Plan) (*Plan, error) {
	if input == nil {
		return nil, errors.New("pentest plan is nil")
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("clone pentest plan: %w", err)
	}
	if len(raw) > MaxPlanFileBytes {
		return nil, fmt.Errorf("pentest plan exceeds %d bytes", MaxPlanFileBytes)
	}
	var plan Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, fmt.Errorf("clone pentest plan: %w", err)
	}
	if plan.Version == 1 {
		// Version 1 attestations did not bind the covered cell. Preserve the
		// inventory while requiring the operator to attest those cells again.
		plan.Version = CurrentVersion
		plan.Attestations = nil
		plan.Waivers = nil
	}
	normalizePlan(&plan)
	if err := validatePlan(&plan); err != nil {
		return nil, err
	}
	return &plan, nil
}

func normalizePlan(plan *Plan) {
	if plan.Version == 0 {
		plan.Version = CurrentVersion
	}
	plan.ID = strings.TrimSpace(plan.ID)
	plan.Scope.AuthorizationRef = strings.TrimSpace(plan.Scope.AuthorizationRef)
	plan.Scope.AllowedDomains = normalizedStrings(plan.Scope.AllowedDomains)
	plan.Scope.AllowedURLs = normalizedStrings(plan.Scope.AllowedURLs)
	plan.Scope.ExcludedTargets = normalizedStrings(plan.Scope.ExcludedTargets)

	for i := range plan.Assets {
		item := &plan.Assets[i]
		normalizeTracked(&item.ID, &item.Name, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.Description = strings.TrimSpace(item.Description)
		item.Kind = strings.TrimSpace(item.Kind)
		item.Target = strings.TrimSpace(item.Target)
	}
	for i := range plan.Features {
		item := &plan.Features[i]
		normalizeTracked(&item.ID, &item.Name, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.AssetID = strings.TrimSpace(item.AssetID)
		item.Description = strings.TrimSpace(item.Description)
	}
	for i := range plan.Endpoints {
		item := &plan.Endpoints[i]
		normalizeTracked(&item.ID, &item.Path, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.FeatureID = strings.TrimSpace(item.FeatureID)
		item.Method = strings.ToUpper(strings.TrimSpace(item.Method))
		item.Description = strings.TrimSpace(item.Description)
		item.IdentityRoleIDs = normalizedStrings(item.IdentityRoleIDs)
		item.BusinessStateIDs = normalizedStrings(item.BusinessStateIDs)
	}
	for i := range plan.IdentityRoles {
		item := &plan.IdentityRoles[i]
		normalizeTracked(&item.ID, &item.Name, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.Description = strings.TrimSpace(item.Description)
	}
	for i := range plan.BusinessStates {
		item := &plan.BusinessStates[i]
		normalizeTracked(&item.ID, &item.Name, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.FeatureID = strings.TrimSpace(item.FeatureID)
		item.Description = strings.TrimSpace(item.Description)
	}
	for i := range plan.ParameterCases {
		item := &plan.ParameterCases[i]
		normalizeTracked(&item.ID, &item.Name, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.EndpointID = strings.TrimSpace(item.EndpointID)
		item.Description = strings.TrimSpace(item.Description)
		item.IdentityRoleIDs = normalizedStrings(item.IdentityRoleIDs)
		item.BusinessStateIDs = normalizedStrings(item.BusinessStateIDs)
		item.PayloadFamilyIDs = normalizedStrings(item.PayloadFamilyIDs)
		item.Kinds = normalizedKinds(item.Kinds)
	}
	for i := range plan.PayloadFamilies {
		item := &plan.PayloadFamilies[i]
		normalizeTracked(&item.ID, &item.Name, &item.Status, &item.EvidenceIDs, &item.BlockReason)
		item.Description = strings.TrimSpace(item.Description)
		item.ParameterCaseIDs = normalizedStrings(item.ParameterCaseIDs)
	}
	for i := range plan.TestCases {
		item := &plan.TestCases[i]
		item.ID = strings.TrimSpace(item.ID)
		item.EndpointID = strings.TrimSpace(item.EndpointID)
		item.IdentityRoleID = strings.TrimSpace(item.IdentityRoleID)
		item.BusinessStateID = strings.TrimSpace(item.BusinessStateID)
		item.ParameterCaseID = strings.TrimSpace(item.ParameterCaseID)
		item.PayloadFamilyID = strings.TrimSpace(item.PayloadFamilyID)
		item.Status = normalizeStatus(item.Status)
		item.EvidenceIDs = normalizedStrings(item.EvidenceIDs)
		item.BlockReason = strings.TrimSpace(item.BlockReason)
	}
	for i := range plan.Attestations {
		item := &plan.Attestations[i]
		item.ID = strings.TrimSpace(item.ID)
		item.TestCaseID = strings.TrimSpace(item.TestCaseID)
		item.RequestEvidenceID = strings.TrimSpace(item.RequestEvidenceID)
		item.ResponseEvidenceID = strings.TrimSpace(item.ResponseEvidenceID)
		item.PayloadVariant = strings.TrimSpace(item.PayloadVariant)
		item.BindingDigest = strings.ToLower(strings.TrimSpace(item.BindingDigest))
		item.Source = strings.ToLower(strings.TrimSpace(item.Source))
		item.CreatedAt = item.CreatedAt.UTC()
	}
	for i := range plan.Waivers {
		item := &plan.Waivers[i]
		item.ID = strings.TrimSpace(item.ID)
		item.Category = strings.ToLower(strings.TrimSpace(item.Category))
		item.RecordID = strings.TrimSpace(item.RecordID)
		item.Reason = strings.TrimSpace(item.Reason)
		item.BindingDigest = strings.ToLower(strings.TrimSpace(item.BindingDigest))
		item.Source = strings.ToLower(strings.TrimSpace(item.Source))
		item.CreatedAt = item.CreatedAt.UTC()
	}
	for i := range plan.Findings {
		item := &plan.Findings[i]
		item.ID = strings.TrimSpace(item.ID)
		item.Title = strings.TrimSpace(item.Title)
		item.State = FindingState(strings.ToLower(strings.TrimSpace(string(item.State))))
		if item.State == "" {
			item.State = FindingSuspected
		}
		item.EndpointIDs = normalizedStrings(item.EndpointIDs)
		item.ParameterCaseIDs = normalizedStrings(item.ParameterCaseIDs)
		item.EvidenceIDs = normalizedStrings(item.EvidenceIDs)
		if item.Retest != nil {
			item.Retest.Status = normalizeStatus(item.Retest.Status)
			item.Retest.EvidenceIDs = normalizedStrings(item.Retest.EvidenceIDs)
			item.Retest.BlockReason = strings.TrimSpace(item.Retest.BlockReason)
		}
	}

	ensureNonNilSlices(plan)
	sort.Slice(plan.Assets, func(i, j int) bool { return plan.Assets[i].ID < plan.Assets[j].ID })
	sort.Slice(plan.Features, func(i, j int) bool { return plan.Features[i].ID < plan.Features[j].ID })
	sort.Slice(plan.Endpoints, func(i, j int) bool { return plan.Endpoints[i].ID < plan.Endpoints[j].ID })
	sort.Slice(plan.IdentityRoles, func(i, j int) bool { return plan.IdentityRoles[i].ID < plan.IdentityRoles[j].ID })
	sort.Slice(plan.BusinessStates, func(i, j int) bool { return plan.BusinessStates[i].ID < plan.BusinessStates[j].ID })
	sort.Slice(plan.ParameterCases, func(i, j int) bool { return plan.ParameterCases[i].ID < plan.ParameterCases[j].ID })
	sort.Slice(plan.PayloadFamilies, func(i, j int) bool { return plan.PayloadFamilies[i].ID < plan.PayloadFamilies[j].ID })
	sort.Slice(plan.TestCases, func(i, j int) bool { return plan.TestCases[i].ID < plan.TestCases[j].ID })
	sort.Slice(plan.Attestations, func(i, j int) bool { return plan.Attestations[i].ID < plan.Attestations[j].ID })
	sort.Slice(plan.Waivers, func(i, j int) bool { return plan.Waivers[i].ID < plan.Waivers[j].ID })
	sort.Slice(plan.Findings, func(i, j int) bool { return plan.Findings[i].ID < plan.Findings[j].ID })
}

func normalizeTracked(id, name *string, status *Status, evidence *[]string, blockReason *string) {
	*id = strings.TrimSpace(*id)
	*name = strings.TrimSpace(*name)
	*status = normalizeStatus(*status)
	*evidence = normalizedStrings(*evidence)
	*blockReason = strings.TrimSpace(*blockReason)
}

func normalizeStatus(status Status) Status {
	normalized := Status(strings.ToLower(strings.TrimSpace(string(status))))
	if normalized == "" {
		return StatusPending
	}
	return normalized
}

func normalizedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func normalizedKinds(values []ParameterKind) []ParameterKind {
	seen := make(map[ParameterKind]struct{}, len(values))
	out := make([]ParameterKind, 0, len(values))
	for _, value := range values {
		value = ParameterKind(strings.ToLower(strings.TrimSpace(string(value))))
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func ensureNonNilSlices(plan *Plan) {
	if plan.Scope.AllowedDomains == nil {
		plan.Scope.AllowedDomains = []string{}
	}
	if plan.Scope.AllowedURLs == nil {
		plan.Scope.AllowedURLs = []string{}
	}
	if plan.Scope.ExcludedTargets == nil {
		plan.Scope.ExcludedTargets = []string{}
	}
	if plan.Assets == nil {
		plan.Assets = []Asset{}
	}
	if plan.Features == nil {
		plan.Features = []Feature{}
	}
	if plan.Endpoints == nil {
		plan.Endpoints = []Endpoint{}
	}
	if plan.IdentityRoles == nil {
		plan.IdentityRoles = []IdentityRole{}
	}
	if plan.BusinessStates == nil {
		plan.BusinessStates = []BusinessState{}
	}
	if plan.ParameterCases == nil {
		plan.ParameterCases = []ParameterCase{}
	}
	if plan.PayloadFamilies == nil {
		plan.PayloadFamilies = []PayloadFamily{}
	}
	if plan.TestCases == nil {
		plan.TestCases = []TestCase{}
	}
	if plan.Attestations == nil {
		plan.Attestations = []Attestation{}
	}
	if plan.Waivers == nil {
		plan.Waivers = []Waiver{}
	}
	if plan.Findings == nil {
		plan.Findings = []Finding{}
	}
}
