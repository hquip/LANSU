package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Store persists one canonical JSON file per plan ID under Root.
type Store struct {
	Root string
}

var storeLocks sync.Map

func NewStore(root string) *Store {
	return &Store{Root: filepath.Clean(root)}
}

func (s *Store) Load(planID string) (*Plan, error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.loadLocked(planID)
}

func (s *Store) Save(plan *Plan) (*Plan, error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.saveLocked(plan)
}

// Initialize creates a plan with an operator-supplied authorization boundary.
// Once present, that boundary is immutable; agent-facing patches cannot set it.
func (s *Store) Initialize(planID string, scope ScopeSnapshot) (*Plan, error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := validateID("plan", planID); err != nil {
		return nil, err
	}
	candidate, err := canonicalPlan(&Plan{Version: CurrentVersion, ID: planID, Scope: scope})
	if err != nil {
		return nil, err
	}
	plan, err := s.loadLocked(planID)
	if errors.Is(err, os.ErrNotExist) {
		return s.saveLocked(candidate)
	}
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(plan.Scope, candidate.Scope) {
		return nil, errors.New("pentest authorization scope is immutable; start a new plan for a different scope")
	}
	return plan, nil
}

// Upsert merges records by ID and atomically persists the resulting plan.
func (s *Store) Upsert(planID string, patch Patch) (*Plan, error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := validateID("plan", planID); err != nil {
		return nil, err
	}
	plan, err := s.loadLocked(planID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("pentest plan must be initialized by the operator host before updates")
		}
		return nil, err
	}
	if err := rejectCoverageAssociationRemoval(plan, patch); err != nil {
		return nil, err
	}
	plan.Assets = mergeByID(plan.Assets, patch.Assets, func(v Asset) string { return v.ID })
	plan.Features = mergeByID(plan.Features, patch.Features, func(v Feature) string { return v.ID })
	plan.Endpoints = mergeByID(plan.Endpoints, patch.Endpoints, func(v Endpoint) string { return v.ID })
	plan.IdentityRoles = mergeByID(plan.IdentityRoles, patch.IdentityRoles, func(v IdentityRole) string { return v.ID })
	plan.BusinessStates = mergeByID(plan.BusinessStates, patch.BusinessStates, func(v BusinessState) string { return v.ID })
	plan.ParameterCases = mergeByID(plan.ParameterCases, patch.ParameterCases, func(v ParameterCase) string { return v.ID })
	plan.PayloadFamilies = mergeByID(plan.PayloadFamilies, patch.PayloadFamilies, func(v PayloadFamily) string { return v.ID })
	plan.TestCases = mergeByID(plan.TestCases, patch.TestCases, func(v TestCase) string { return v.ID })
	plan.Findings, err = mergeFindingsFailClosed(plan.Findings, patch.Findings)
	if err != nil {
		return nil, err
	}
	plan, err = invalidateStaleOperatorBindings(plan)
	if err != nil {
		return nil, err
	}
	return s.saveLocked(plan)
}

// rejectCoverageAssociationRemoval keeps the declared coverage matrix
// monotonic. Agent patches may expand endpoint/parameter/payload applicability,
// but they cannot silently remove an already-declared association to make
// previously required cells disappear. A genuinely excluded cell remains
// representable as a not_applicable TestCase with an operator waiver.
func rejectCoverageAssociationRemoval(plan *Plan, patch Patch) error {
	if plan == nil {
		return errors.New("pentest plan is nil")
	}
	requireSuperset := func(owner, id, relation string, existing, updated []string) error {
		updatedSet := make(map[string]struct{}, len(updated))
		for _, value := range updated {
			updatedSet[strings.TrimSpace(value)] = struct{}{}
		}
		for _, value := range existing {
			value = strings.TrimSpace(value)
			if _, ok := updatedSet[value]; !ok {
				return fmt.Errorf("%s %q cannot remove declared %s association %q", owner, id, relation, value)
			}
		}
		return nil
	}
	endpoints := make(map[string]Endpoint, len(plan.Endpoints))
	for _, item := range plan.Endpoints {
		endpoints[item.ID] = item
	}
	for _, update := range patch.Endpoints {
		existing, ok := endpoints[strings.TrimSpace(update.ID)]
		if !ok {
			continue
		}
		if err := requireSuperset("endpoint", existing.ID, "identity role", existing.IdentityRoleIDs, update.IdentityRoleIDs); err != nil {
			return err
		}
		if err := requireSuperset("endpoint", existing.ID, "business state", existing.BusinessStateIDs, update.BusinessStateIDs); err != nil {
			return err
		}
	}
	parameters := make(map[string]ParameterCase, len(plan.ParameterCases))
	for _, item := range plan.ParameterCases {
		parameters[item.ID] = item
	}
	for _, update := range patch.ParameterCases {
		existing, ok := parameters[strings.TrimSpace(update.ID)]
		if !ok {
			continue
		}
		if err := requireSuperset("parameter case", existing.ID, "identity role", existing.IdentityRoleIDs, update.IdentityRoleIDs); err != nil {
			return err
		}
		if err := requireSuperset("parameter case", existing.ID, "business state", existing.BusinessStateIDs, update.BusinessStateIDs); err != nil {
			return err
		}
		if err := requireSuperset("parameter case", existing.ID, "payload family", existing.PayloadFamilyIDs, update.PayloadFamilyIDs); err != nil {
			return err
		}
	}
	payloads := make(map[string]PayloadFamily, len(plan.PayloadFamilies))
	for _, item := range plan.PayloadFamilies {
		payloads[item.ID] = item
	}
	for _, update := range patch.PayloadFamilies {
		existing, ok := payloads[strings.TrimSpace(update.ID)]
		if !ok {
			continue
		}
		if err := requireSuperset("payload family", existing.ID, "parameter case", existing.ParameterCaseIDs, update.ParameterCaseIDs); err != nil {
			return err
		}
	}
	return nil
}

func mergeFindingsFailClosed(base, updates []Finding) ([]Finding, error) {
	for _, update := range updates {
		id := strings.TrimSpace(update.ID)
		for _, existing := range base {
			if existing.ID != id {
				continue
			}
			terminal := existing.State == FindingConfirmed || existing.State == FindingResolved
			downgraded := update.State != FindingConfirmed && update.State != FindingResolved
			if terminal && downgraded {
				return nil, fmt.Errorf("finding %q is %s and cannot be downgraded by an agent patch", id, existing.State)
			}
			break
		}
	}
	return mergeByID(base, updates, func(v Finding) string { return v.ID }), nil
}

// Waive records an operator decision that one current coverage item is not
// applicable. Agent-facing Patch cannot create or update waivers.
func (s *Store) Waive(planID, category, recordID, reason, expectedBindingDigest string) (*Plan, error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	plan, err := s.loadLocked(planID)
	if err != nil {
		return nil, err
	}
	category = strings.ToLower(strings.TrimSpace(category))
	recordID = strings.TrimSpace(recordID)
	reason = strings.TrimSpace(reason)
	index := newAttestationBindingIndex(plan)
	_, status, _, err := index.waiverRecord(plan, category, recordID)
	if err != nil {
		return nil, err
	}
	if status != StatusNotApplicable {
		return nil, fmt.Errorf("%s %q must be not_applicable before it can be waived", category, recordID)
	}
	bindingDigest, err := WaiverBindingDigest(plan, category, recordID, reason)
	if err != nil {
		return nil, err
	}
	if strings.ToLower(strings.TrimSpace(expectedBindingDigest)) != bindingDigest {
		return nil, errors.New("waiver binding changed after operator validation; inspect and waive the current record")
	}
	if err := setWaiverReason(plan, category, recordID, reason); err != nil {
		return nil, err
	}
	seed := sha256.Sum256([]byte(planID + "\x00" + category + "\x00" + recordID))
	waiver := Waiver{
		ID: "waiver-" + hex.EncodeToString(seed[:8]), Category: category, RecordID: recordID,
		Reason: reason, BindingDigest: bindingDigest, Source: "operator_cli", CreatedAt: time.Now().UTC(),
	}
	replaced := false
	for i := range plan.Waivers {
		if plan.Waivers[i].Category == category && plan.Waivers[i].RecordID == recordID {
			plan.Waivers[i] = waiver
			replaced = true
			break
		}
	}
	if !replaced {
		plan.Waivers = append(plan.Waivers, waiver)
	}
	return s.saveLocked(plan)
}

// Attest records an explicit operator binding between one TestCase and its
// observed request/response pair. Agent-facing Patch cannot write this field.
func (s *Store) Attest(
	planID, testCaseID, requestEvidenceID, responseEvidenceID, expectedBindingDigest, payloadVariant string,
	responseDriven, parameterNameTested, versionTested bool,
) (*Plan, error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	plan, err := s.loadLocked(planID)
	if err != nil {
		return nil, err
	}
	testCaseID = strings.TrimSpace(testCaseID)
	found := false
	for _, item := range plan.TestCases {
		found = found || item.ID == testCaseID
	}
	if !found {
		return nil, fmt.Errorf("test case %q not found", testCaseID)
	}
	bindingDigest, err := AttestationBindingDigest(plan, testCaseID)
	if err != nil {
		return nil, err
	}
	if strings.ToLower(strings.TrimSpace(expectedBindingDigest)) != bindingDigest {
		return nil, errors.New("test case binding changed after operator validation; inspect and attest the current cell")
	}
	seed := sha256.Sum256([]byte(planID + "\x00" + testCaseID))
	attestation := Attestation{
		ID: "attest-" + hex.EncodeToString(seed[:8]), TestCaseID: testCaseID,
		RequestEvidenceID: strings.TrimSpace(requestEvidenceID), ResponseEvidenceID: strings.TrimSpace(responseEvidenceID),
		PayloadVariant: strings.TrimSpace(payloadVariant), ResponseDriven: responseDriven,
		ParameterNameTested: parameterNameTested, VersionTested: versionTested,
		BindingDigest: bindingDigest,
		Source:        "operator_cli", CreatedAt: time.Now().UTC(),
	}
	replaced := false
	for i := range plan.Attestations {
		if plan.Attestations[i].TestCaseID == testCaseID {
			plan.Attestations[i] = attestation
			replaced = true
			break
		}
	}
	if !replaced {
		plan.Attestations = append(plan.Attestations, attestation)
	}
	return s.saveLocked(plan)
}

func invalidateStaleOperatorBindings(plan *Plan) (*Plan, error) {
	if plan == nil || len(plan.Attestations) == 0 && len(plan.Waivers) == 0 {
		return plan, nil
	}
	attestations := append([]Attestation(nil), plan.Attestations...)
	waivers := append([]Waiver(nil), plan.Waivers...)
	draft := *plan
	draft.Attestations = nil
	draft.Waivers = nil
	canonical, err := canonicalPlan(&draft)
	if err != nil {
		return nil, err
	}
	index := newAttestationBindingIndex(canonical)
	for _, attestation := range attestations {
		digest, digestErr := index.digest(canonical, attestation.TestCaseID)
		if digestErr != nil || attestation.BindingDigest != digest {
			continue
		}
		testCase := index.testCases[attestation.TestCaseID]
		if !containsString(testCase.EvidenceIDs, attestation.RequestEvidenceID) || !containsString(testCase.EvidenceIDs, attestation.ResponseEvidenceID) {
			continue
		}
		canonical.Attestations = append(canonical.Attestations, attestation)
	}
	for _, waiver := range waivers {
		_, status, blockReason, recordErr := index.waiverRecord(canonical, waiver.Category, waiver.RecordID)
		if recordErr != nil || status != StatusNotApplicable || blockReason != waiver.Reason {
			continue
		}
		digest, digestErr := index.waiverDigest(canonical, waiver.Category, waiver.RecordID, waiver.Reason)
		if digestErr != nil || waiver.BindingDigest != digest {
			continue
		}
		canonical.Waivers = append(canonical.Waivers, waiver)
	}
	return canonical, nil
}

func setWaiverReason(plan *Plan, category, recordID, reason string) error {
	switch category {
	case "asset":
		for i := range plan.Assets {
			if plan.Assets[i].ID == recordID {
				plan.Assets[i].BlockReason = reason
				return nil
			}
		}
	case "feature":
		for i := range plan.Features {
			if plan.Features[i].ID == recordID {
				plan.Features[i].BlockReason = reason
				return nil
			}
		}
	case "endpoint":
		for i := range plan.Endpoints {
			if plan.Endpoints[i].ID == recordID {
				plan.Endpoints[i].BlockReason = reason
				return nil
			}
		}
	case "identity_role":
		for i := range plan.IdentityRoles {
			if plan.IdentityRoles[i].ID == recordID {
				plan.IdentityRoles[i].BlockReason = reason
				return nil
			}
		}
	case "business_state":
		for i := range plan.BusinessStates {
			if plan.BusinessStates[i].ID == recordID {
				plan.BusinessStates[i].BlockReason = reason
				return nil
			}
		}
	case "parameter_case":
		for i := range plan.ParameterCases {
			if plan.ParameterCases[i].ID == recordID {
				plan.ParameterCases[i].BlockReason = reason
				return nil
			}
		}
	case "payload_family":
		for i := range plan.PayloadFamilies {
			if plan.PayloadFamilies[i].ID == recordID {
				plan.PayloadFamilies[i].BlockReason = reason
				return nil
			}
		}
	case "test_case":
		for i := range plan.TestCases {
			if plan.TestCases[i].ID == recordID {
				plan.TestCases[i].BlockReason = reason
				return nil
			}
		}
	}
	return fmt.Errorf("%s record %q not found", category, recordID)
}

func mergeByID[T any](base, updates []T, id func(T) string) []T {
	out := append([]T(nil), base...)
	index := make(map[string]int, len(out)+len(updates))
	for i, item := range out {
		index[id(item)] = i
	}
	for _, item := range updates {
		key := strings.TrimSpace(id(item))
		if i, ok := index[key]; ok {
			out[i] = item
			continue
		}
		index[key] = len(out)
		out = append(out, item)
	}
	return out
}

// lock serializes read-modify-write cycles across Store values pointing at the
// same absolute root. Atomic rename protects readers; this lock prevents lost
// updates between goroutines in the current process.
func (s *Store) lock() (func(), error) {
	if s == nil {
		return nil, errors.New("pentest plan store is nil")
	}
	if s.Root == "" || s.Root == "." {
		return nil, errors.New("pentest plan store root is required")
	}
	abs, err := filepath.Abs(s.Root)
	if err != nil {
		return nil, fmt.Errorf("resolve pentest plan store root: %w", err)
	}
	value, _ := storeLocks.LoadOrStore(filepath.Clean(abs), &sync.Mutex{})
	mutex := value.(*sync.Mutex)
	mutex.Lock()
	return mutex.Unlock, nil
}

func (s *Store) loadLocked(planID string) (*Plan, error) {
	path, err := s.planPath(planID)
	if err != nil {
		return nil, err
	}
	if err := ensureStoreRoot(s.Root, false); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("pentest plan file must not be a symlink")
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("pentest plan file is not regular")
	}
	if before.Size() > MaxPlanFileBytes {
		return nil, fmt.Errorf("pentest plan file exceeds %d bytes", MaxPlanFileBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, fmt.Errorf("pentest plan file changed while opening")
	}
	body, err := io.ReadAll(io.LimitReader(file, MaxPlanFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxPlanFileBytes {
		return nil, fmt.Errorf("pentest plan file exceeds %d bytes", MaxPlanFileBytes)
	}
	var plan Plan
	if err := decodeStrict(body, &plan); err != nil {
		return nil, fmt.Errorf("decode pentest plan: %w", err)
	}
	canonical, err := canonicalPlan(&plan)
	if err != nil {
		return nil, err
	}
	if canonical.ID != planID {
		return nil, fmt.Errorf("pentest plan id %q does not match file id %q", canonical.ID, planID)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("tighten pentest plan permissions: %w", err)
		}
	}
	return canonical, nil
}

func (s *Store) saveLocked(plan *Plan) (*Plan, error) {
	canonical, err := canonicalPlan(plan)
	if err != nil {
		return nil, err
	}
	path, err := s.planPath(canonical.ID)
	if err != nil {
		return nil, err
	}
	if err := ensureStoreRoot(s.Root, true); err != nil {
		return nil, err
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("pentest plan file must not be a symlink")
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("pentest plan file is not regular")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	body, err := json.MarshalIndent(canonical, "", "  ")
	if err != nil {
		return nil, err
	}
	body = append(body, '\n')
	if len(body) > MaxPlanFileBytes {
		return nil, fmt.Errorf("pentest plan file exceeds %d bytes", MaxPlanFileBytes)
	}
	tmp, err := os.CreateTemp(s.Root, ".pentest-plan-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("pentest plan file became a symlink")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return nil, fmt.Errorf("atomically replace pentest plan: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	if dir, err := os.Open(s.Root); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return canonical, nil
}

func (s *Store) planPath(planID string) (string, error) {
	if s == nil {
		return "", errors.New("pentest plan store is nil")
	}
	if s.Root == "" || s.Root == "." {
		return "", errors.New("pentest plan store root is required")
	}
	if err := validateID("plan", planID); err != nil {
		return "", err
	}
	return filepath.Join(s.Root, planID+".json"), nil
}

func ensureStoreRoot(root string, create bool) error {
	if root == "" || root == "." {
		return errors.New("pentest plan store root is required")
	}
	if info, err := os.Lstat(root); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("pentest plan store root must not be a symlink")
		}
		if !info.IsDir() {
			return fmt.Errorf("pentest plan store root is not a directory")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if !create {
			return err
		}
		if err := os.MkdirAll(root, 0o700); err != nil {
			return err
		}
		info, err := os.Lstat(root)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("pentest plan store root is unsafe")
		}
	} else {
		return err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return err
	}
	return nil
}
