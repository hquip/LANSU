package plan

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

func validatePlan(plan *Plan) error {
	if plan.Version != CurrentVersion {
		return fmt.Errorf("unsupported pentest plan version %d", plan.Version)
	}
	if err := validateID("plan", plan.ID); err != nil {
		return err
	}
	if err := validateScope(plan.Scope); err != nil {
		return err
	}
	for label, size := range map[string]int{
		"assets": len(plan.Assets), "features": len(plan.Features), "endpoints": len(plan.Endpoints),
		"identity roles": len(plan.IdentityRoles), "parameter cases": len(plan.ParameterCases),
		"business states": len(plan.BusinessStates), "payload families": len(plan.PayloadFamilies), "test cases": len(plan.TestCases), "attestations": len(plan.Attestations), "waivers": len(plan.Waivers),
		"findings": len(plan.Findings),
	} {
		limit := map[string]int{"assets": MaxAssets, "features": MaxFeatures, "endpoints": MaxEndpoints,
			"identity roles": MaxIdentityRoles, "parameter cases": MaxParameterCases,
			"business states": MaxBusinessStates, "payload families": MaxPayloadFamilies, "test cases": MaxTestCases, "attestations": MaxAttestations, "waivers": MaxWaivers,
			"findings": MaxFindings}[label]
		if size > limit {
			return fmt.Errorf("pentest plan has %d %s; limit is %d", size, label, limit)
		}
	}

	assetIDs := map[string]struct{}{}
	for _, item := range plan.Assets {
		if err := validateTracked("asset", item.ID, item.Name, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := validateText("asset description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := validateText("asset kind", item.Kind, maxNameBytes, true); err != nil {
			return err
		}
		if err := validateText("asset target", item.Target, maxTargetBytes, true); err != nil {
			return err
		}
		if err := addUnique(assetIDs, "asset", item.ID); err != nil {
			return err
		}
	}
	featureIDs := map[string]struct{}{}
	for _, item := range plan.Features {
		if err := validateTracked("feature", item.ID, item.Name, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := requireReference("feature", item.ID, "asset", item.AssetID, assetIDs); err != nil {
			return err
		}
		if err := validateText("feature description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := addUnique(featureIDs, "feature", item.ID); err != nil {
			return err
		}
	}
	roleIDs := map[string]struct{}{}
	for _, item := range plan.IdentityRoles {
		if err := validateTracked("identity role", item.ID, item.Name, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := validateText("identity role description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := addUnique(roleIDs, "identity role", item.ID); err != nil {
			return err
		}
	}
	stateIDs := map[string]struct{}{}
	for _, item := range plan.BusinessStates {
		if err := validateTracked("business state", item.ID, item.Name, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := requireReference("business state", item.ID, "feature", item.FeatureID, featureIDs); err != nil {
			return err
		}
		if err := validateText("business state description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := addUnique(stateIDs, "business state", item.ID); err != nil {
			return err
		}
	}
	endpointIDs := map[string]struct{}{}
	endpointsByID := map[string]Endpoint{}
	for _, item := range plan.Endpoints {
		if err := validateTracked("endpoint", item.ID, item.Path, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := requireReference("endpoint", item.ID, "feature", item.FeatureID, featureIDs); err != nil {
			return err
		}
		if item.Method == "" || len(item.Method) > 32 || strings.IndexFunc(item.Method, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
			return fmt.Errorf("endpoint %q has an invalid method", item.ID)
		}
		if err := validateText("endpoint path", item.Path, maxTargetBytes, false); err != nil {
			return err
		}
		if err := validateText("endpoint description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := validateReferences("endpoint", item.ID, "identity role", item.IdentityRoleIDs, roleIDs); err != nil {
			return err
		}
		if err := validateReferences("endpoint", item.ID, "business state", item.BusinessStateIDs, stateIDs); err != nil {
			return err
		}
		if err := addUnique(endpointIDs, "endpoint", item.ID); err != nil {
			return err
		}
		endpointsByID[item.ID] = item
	}
	parameterIDs := map[string]struct{}{}
	parametersByID := map[string]ParameterCase{}
	for _, item := range plan.ParameterCases {
		if err := validateTracked("parameter case", item.ID, item.Name, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := requireReference("parameter case", item.ID, "endpoint", item.EndpointID, endpointIDs); err != nil {
			return err
		}
		if len(item.Kinds) == 0 {
			return fmt.Errorf("parameter case %q requires at least one kind", item.ID)
		}
		hasTransportLocation := false
		for _, kind := range item.Kinds {
			if !kind.Valid() {
				return fmt.Errorf("parameter case %q has invalid kind %q", item.ID, kind)
			}
			switch kind {
			case ParameterPath, ParameterQuery, ParameterHeader, ParameterCookie, ParameterForm, ParameterJSON, ParameterMultipart:
				hasTransportLocation = true
			}
		}
		if !hasTransportLocation {
			return fmt.Errorf("parameter case %q requires at least one transport location kind", item.ID)
		}
		if err := validateText("parameter description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := validateReferences("parameter case", item.ID, "identity role", item.IdentityRoleIDs, roleIDs); err != nil {
			return err
		}
		if err := validateReferences("parameter case", item.ID, "business state", item.BusinessStateIDs, stateIDs); err != nil {
			return err
		}
		if err := addUnique(parameterIDs, "parameter case", item.ID); err != nil {
			return err
		}
		parametersByID[item.ID] = item
	}
	payloadIDs := map[string]struct{}{}
	payloadsByID := map[string]PayloadFamily{}
	for _, item := range plan.PayloadFamilies {
		if err := validateTracked("payload family", item.ID, item.Name, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := validateText("payload family description", item.Description, maxDescriptionBytes, true); err != nil {
			return err
		}
		if err := validateReferences("payload family", item.ID, "parameter case", item.ParameterCaseIDs, parameterIDs); err != nil {
			return err
		}
		if err := addUnique(payloadIDs, "payload family", item.ID); err != nil {
			return err
		}
		payloadsByID[item.ID] = item
	}
	for _, item := range plan.ParameterCases {
		if err := validateReferences("parameter case", item.ID, "payload family", item.PayloadFamilyIDs, payloadIDs); err != nil {
			return err
		}
		endpoint := endpointsByID[item.EndpointID]
		if !sameStringSet(item.IdentityRoleIDs, endpoint.IdentityRoleIDs) {
			return fmt.Errorf("parameter case %q identity roles must exactly match endpoint %q; use not_applicable test cases with operator waivers for excluded cells", item.ID, endpoint.ID)
		}
		if !sameStringSet(item.BusinessStateIDs, endpoint.BusinessStateIDs) {
			return fmt.Errorf("parameter case %q business states must exactly match endpoint %q; use not_applicable test cases with operator waivers for excluded cells", item.ID, endpoint.ID)
		}
		for _, payloadID := range item.PayloadFamilyIDs {
			if !containsString(payloadsByID[payloadID].ParameterCaseIDs, item.ID) {
				return fmt.Errorf("parameter case %q and payload family %q must declare their association in both directions", item.ID, payloadID)
			}
		}
	}
	for _, item := range plan.PayloadFamilies {
		for _, parameterID := range item.ParameterCaseIDs {
			if !containsString(parametersByID[parameterID].PayloadFamilyIDs, item.ID) {
				return fmt.Errorf("payload family %q and parameter case %q must declare their association in both directions", item.ID, parameterID)
			}
		}
	}
	testCaseIDs := map[string]struct{}{}
	testCaseCombinations := map[string]string{}
	testCasesByID := map[string]TestCase{}
	for _, item := range plan.TestCases {
		if err := validateTracked("test case", item.ID, item.ID, item.Status, item.EvidenceIDs, item.BlockReason); err != nil {
			return err
		}
		if err := requireReference("test case", item.ID, "endpoint", item.EndpointID, endpointIDs); err != nil {
			return err
		}
		if err := requireReference("test case", item.ID, "identity role", item.IdentityRoleID, roleIDs); err != nil {
			return err
		}
		if err := requireReference("test case", item.ID, "business state", item.BusinessStateID, stateIDs); err != nil {
			return err
		}
		if err := requireReference("test case", item.ID, "parameter case", item.ParameterCaseID, parameterIDs); err != nil {
			return err
		}
		if err := requireReference("test case", item.ID, "payload family", item.PayloadFamilyID, payloadIDs); err != nil {
			return err
		}
		parameter := parametersByID[item.ParameterCaseID]
		endpoint := endpointsByID[item.EndpointID]
		if parameter.EndpointID != item.EndpointID || !containsString(parameter.IdentityRoleIDs, item.IdentityRoleID) || !containsString(parameter.BusinessStateIDs, item.BusinessStateID) || !containsString(parameter.PayloadFamilyIDs, item.PayloadFamilyID) || !containsString(endpoint.IdentityRoleIDs, item.IdentityRoleID) || !containsString(endpoint.BusinessStateIDs, item.BusinessStateID) {
			return fmt.Errorf("test case %q does not match its endpoint/role/state/parameter/payload declarations", item.ID)
		}
		if err := addUnique(testCaseIDs, "test case", item.ID); err != nil {
			return err
		}
		combination := testCaseKey(item.EndpointID, item.IdentityRoleID, item.BusinessStateID, item.ParameterCaseID, item.PayloadFamilyID)
		if previous, exists := testCaseCombinations[combination]; exists {
			return fmt.Errorf("test cases %q and %q duplicate coverage combination %q", previous, item.ID, combination)
		}
		testCaseCombinations[combination] = item.ID
		testCasesByID[item.ID] = item
	}
	attestationIDs := map[string]struct{}{}
	attestedCases := map[string]string{}
	bindingIndex := newAttestationBindingIndex(plan)
	for _, item := range plan.Attestations {
		if err := validateID("attestation", item.ID); err != nil {
			return err
		}
		if err := requireReference("attestation", item.ID, "test case", item.TestCaseID, testCaseIDs); err != nil {
			return err
		}
		if err := validateEvidenceID(item.RequestEvidenceID); err != nil {
			return fmt.Errorf("attestation %q request evidence: %w", item.ID, err)
		}
		if err := validateEvidenceID(item.ResponseEvidenceID); err != nil {
			return fmt.Errorf("attestation %q response evidence: %w", item.ID, err)
		}
		if item.Source != "operator_cli" {
			return fmt.Errorf("attestation %q has untrusted source %q", item.ID, item.Source)
		}
		if len(item.BindingDigest) != sha256.Size*2 || strings.IndexFunc(item.BindingDigest, func(r rune) bool {
			return !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'))
		}) >= 0 {
			return fmt.Errorf("attestation %q has an invalid binding digest", item.ID)
		}
		expectedDigest, err := bindingIndex.digest(plan, item.TestCaseID)
		if err != nil {
			return fmt.Errorf("attestation %q binding: %w", item.ID, err)
		}
		if item.BindingDigest != expectedDigest {
			return fmt.Errorf("attestation %q is stale for test case %q", item.ID, item.TestCaseID)
		}
		if err := validateText("attestation payload_variant", item.PayloadVariant, maxNameBytes, false); err != nil {
			return err
		}
		if item.CreatedAt.IsZero() {
			return fmt.Errorf("attestation %q requires created_at", item.ID)
		}
		testCase := testCasesByID[item.TestCaseID]
		parameter := parametersByID[testCase.ParameterCaseID]
		if containsKind(parameter.Kinds, ParameterResponseDriven) && !item.ResponseDriven || containsKind(parameter.Kinds, ParameterName) && !item.ParameterNameTested || containsKind(parameter.Kinds, ParameterVersion) && !item.VersionTested {
			return fmt.Errorf("attestation %q does not confirm every special parameter dimension", item.ID)
		}
		if !containsString(testCase.EvidenceIDs, item.RequestEvidenceID) || !containsString(testCase.EvidenceIDs, item.ResponseEvidenceID) {
			return fmt.Errorf("attestation %q evidence is not attached to test case %q", item.ID, item.TestCaseID)
		}
		if err := addUnique(attestationIDs, "attestation", item.ID); err != nil {
			return err
		}
		if previous, exists := attestedCases[item.TestCaseID]; exists {
			return fmt.Errorf("attestations %q and %q duplicate test case %q", previous, item.ID, item.TestCaseID)
		}
		attestedCases[item.TestCaseID] = item.ID
	}
	waiverIDs := map[string]struct{}{}
	waivedRecords := map[string]string{}
	for _, item := range plan.Waivers {
		if err := validateID("waiver", item.ID); err != nil {
			return err
		}
		if err := validateID("waiver record", item.RecordID); err != nil {
			return err
		}
		if item.Source != "operator_cli" {
			return fmt.Errorf("waiver %q has untrusted source %q", item.ID, item.Source)
		}
		if err := validateText("waiver reason", item.Reason, maxReasonBytes, false); err != nil {
			return err
		}
		if item.CreatedAt.IsZero() {
			return fmt.Errorf("waiver %q requires created_at", item.ID)
		}
		if len(item.BindingDigest) != sha256.Size*2 || strings.IndexFunc(item.BindingDigest, func(r rune) bool {
			return !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'))
		}) >= 0 {
			return fmt.Errorf("waiver %q has an invalid binding digest", item.ID)
		}
		_, status, blockReason, err := bindingIndex.waiverRecord(plan, item.Category, item.RecordID)
		if err != nil {
			return fmt.Errorf("waiver %q binding: %w", item.ID, err)
		}
		if status != StatusNotApplicable {
			return fmt.Errorf("waiver %q targets record %q whose status is %q", item.ID, item.RecordID, status)
		}
		if blockReason != item.Reason {
			return fmt.Errorf("waiver %q reason does not match record %q", item.ID, item.RecordID)
		}
		expectedDigest, err := bindingIndex.waiverDigest(plan, item.Category, item.RecordID, item.Reason)
		if err != nil {
			return fmt.Errorf("waiver %q binding: %w", item.ID, err)
		}
		if item.BindingDigest != expectedDigest {
			return fmt.Errorf("waiver %q is stale for %s %q", item.ID, item.Category, item.RecordID)
		}
		if err := addUnique(waiverIDs, "waiver", item.ID); err != nil {
			return err
		}
		key := item.Category + "\x00" + item.RecordID
		if previous, exists := waivedRecords[key]; exists {
			return fmt.Errorf("waivers %q and %q duplicate %s %q", previous, item.ID, item.Category, item.RecordID)
		}
		waivedRecords[key] = item.ID
	}
	findingIDs := map[string]struct{}{}
	for _, item := range plan.Findings {
		if err := validateID("finding", item.ID); err != nil {
			return err
		}
		if err := validateText("finding title", item.Title, maxNameBytes, false); err != nil {
			return err
		}
		if !item.State.Valid() {
			return fmt.Errorf("finding %q has invalid state %q", item.ID, item.State)
		}
		if err := validateEvidence("finding "+item.ID, item.EvidenceIDs); err != nil {
			return err
		}
		if err := validateReferences("finding", item.ID, "endpoint", item.EndpointIDs, endpointIDs); err != nil {
			return err
		}
		if err := validateReferences("finding", item.ID, "parameter case", item.ParameterCaseIDs, parameterIDs); err != nil {
			return err
		}
		if item.Retest != nil {
			if !item.Retest.Status.Valid() {
				return fmt.Errorf("finding %q retest has invalid status %q", item.ID, item.Retest.Status)
			}
			if item.Retest.Status == StatusBlocked && item.Retest.BlockReason == "" {
				return fmt.Errorf("finding %q blocked retest requires block_reason", item.ID)
			}
			if err := validateText("finding retest block reason", item.Retest.BlockReason, maxReasonBytes, true); err != nil {
				return err
			}
			if err := validateEvidence("finding retest "+item.ID, item.Retest.EvidenceIDs); err != nil {
				return err
			}
		}
		if err := addUnique(findingIDs, "finding", item.ID); err != nil {
			return err
		}
	}
	return nil
}

func validateScope(scope ScopeSnapshot) error {
	if err := validateText("scope authorization_ref", scope.AuthorizationRef, maxNameBytes, true); err != nil {
		return err
	}
	for label, values := range map[string][]string{"allowed_domains": scope.AllowedDomains, "allowed_urls": scope.AllowedURLs, "excluded_targets": scope.ExcludedTargets} {
		if len(values) > MaxScopeEntries {
			return fmt.Errorf("scope %s exceeds %d entries", label, MaxScopeEntries)
		}
		for _, value := range values {
			if err := validateText("scope "+label, value, maxTargetBytes, false); err != nil {
				return err
			}
			if label == "allowed_urls" {
				u, err := url.Parse(value)
				if err != nil || u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
					return fmt.Errorf("scope allowed_urls contains invalid HTTP(S) URL")
				}
			}
		}
	}
	return nil
}

func validateTracked(kind, id, name string, status Status, evidence []string, blockReason string) error {
	if err := validateID(kind, id); err != nil {
		return err
	}
	if err := validateText(kind+" name", name, maxNameBytes, false); err != nil {
		return err
	}
	if !status.Valid() {
		return fmt.Errorf("%s %q has invalid status %q", kind, id, status)
	}
	if status == StatusBlocked && blockReason == "" {
		return fmt.Errorf("%s %q is blocked but has no block_reason", kind, id)
	}
	if err := validateText(kind+" block_reason", blockReason, maxReasonBytes, true); err != nil {
		return err
	}
	return validateEvidence(kind+" "+id, evidence)
}

func validateID(kind, id string) error {
	if id == "" || len(id) > maxIDBytes || id == "." || id == ".." {
		return fmt.Errorf("%s id is empty, unsafe, or exceeds %d bytes", kind, maxIDBytes)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return fmt.Errorf("%s id %q contains invalid characters", kind, id)
		}
	}
	return nil
}

func validateText(label, value string, limit int, emptyOK bool) error {
	if !emptyOK && value == "" {
		return fmt.Errorf("%s is required", label)
	}
	if !utf8.ValidString(value) || len(value) > limit || strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("%s is invalid or exceeds %d bytes", label, limit)
	}
	return nil
}

func validateEvidence(owner string, ids []string) error {
	if len(ids) > MaxEvidenceIDsPerRecord {
		return fmt.Errorf("%s exceeds %d evidence ids", owner, MaxEvidenceIDsPerRecord)
	}
	for _, id := range ids {
		if err := validateEvidenceID(id); err != nil {
			return fmt.Errorf("%s: %w", owner, err)
		}
	}
	return nil
}

func validateEvidenceID(id string) error {
	if id == "" || len(id) > 256 || id == "." || id == ".." || strings.Contains(id, "..") {
		return errors.New("evidence id is empty, unsafe, or exceeds 256 bytes")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':') {
			return fmt.Errorf("evidence id %q contains invalid characters", id)
		}
	}
	return nil
}
