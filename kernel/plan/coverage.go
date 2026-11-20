package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

func testCaseKey(endpointID, roleID, stateID, parameterID, payloadID string) string {
	return strings.Join([]string{endpointID, roleID, stateID, parameterID, payloadID}, "::")
}

func addCoverageCombinations(total, roles, states, payloads int) (int, bool) {
	if roles <= 0 || states <= 0 || payloads <= 0 || roles > MaxTestCases/states {
		return total, false
	}
	product := roles * states
	if product > MaxTestCases/payloads {
		return total, false
	}
	product *= payloads
	if total > MaxTestCases-product {
		return total, false
	}
	return total + product, true
}

func containsString(values []string, want string) bool {
	index := sort.SearchStrings(values, want)
	return index < len(values) && values[index] == want
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func containsKind(values []ParameterKind, want ParameterKind) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func addUnique(set map[string]struct{}, kind, id string) error {
	if _, exists := set[id]; exists {
		return fmt.Errorf("duplicate %s id %q", kind, id)
	}
	set[id] = struct{}{}
	return nil
}

func requireReference(ownerKind, ownerID, targetKind, targetID string, targets map[string]struct{}) error {
	if err := validateID(targetKind, targetID); err != nil {
		return fmt.Errorf("%s %q: %w", ownerKind, ownerID, err)
	}
	if _, ok := targets[targetID]; !ok {
		return fmt.Errorf("%s %q references unknown %s %q", ownerKind, ownerID, targetKind, targetID)
	}
	return nil
}

func validateReferences(ownerKind, ownerID, targetKind string, ids []string, targets map[string]struct{}) error {
	for _, id := range ids {
		if err := requireReference(ownerKind, ownerID, targetKind, id, targets); err != nil {
			return err
		}
	}
	return nil
}

func coverageOf(plan *Plan) CoverageSummary {
	var out CoverageSummary
	for _, item := range plan.Assets {
		addCount(&out.Assets, item.Status)
	}
	for _, item := range plan.Features {
		addCount(&out.Features, item.Status)
	}
	for _, item := range plan.Endpoints {
		addCount(&out.Endpoints, item.Status)
	}
	for _, item := range plan.IdentityRoles {
		addCount(&out.IdentityRoles, item.Status)
	}
	for _, item := range plan.BusinessStates {
		addCount(&out.BusinessStates, item.Status)
	}
	for _, item := range plan.ParameterCases {
		addCount(&out.ParameterCases, item.Status)
	}
	for _, item := range plan.PayloadFamilies {
		addCount(&out.PayloadFamilies, item.Status)
	}
	for _, item := range plan.TestCases {
		addCount(&out.TestCases, item.Status)
	}
	for _, counts := range []*StatusCounts{&out.Assets, &out.Features, &out.Endpoints, &out.IdentityRoles, &out.BusinessStates, &out.ParameterCases, &out.PayloadFamilies, &out.TestCases} {
		out.Overall.Total += counts.Total
		out.Overall.Pending += counts.Pending
		out.Overall.InProgress += counts.InProgress
		out.Overall.Tested += counts.Tested
		out.Overall.Blocked += counts.Blocked
		out.Overall.NotApplicable += counts.NotApplicable
	}
	return out
}

func addCount(counts *StatusCounts, status Status) {
	counts.Total++
	switch status {
	case StatusPending:
		counts.Pending++
	case StatusInProgress:
		counts.InProgress++
	case StatusTested:
		counts.Tested++
	case StatusBlocked:
		counts.Blocked++
	case StatusNotApplicable:
		counts.NotApplicable++
	}
}

func decodeStrict(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
