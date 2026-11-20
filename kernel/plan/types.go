package plan

import (
	"time"
)

const (
	CurrentVersion = 2

	MaxPlanFileBytes        = 8 << 20
	MaxAssets               = 2048
	MaxFeatures             = 8192
	MaxEndpoints            = 16384
	MaxIdentityRoles        = 1024
	MaxParameterCases       = 65536
	MaxBusinessStates       = 16384
	MaxPayloadFamilies      = 4096
	MaxTestCases            = 262144
	MaxAttestations         = 262144
	MaxWaivers              = 262144
	MaxFindings             = 16384
	MaxScopeEntries         = 4096
	MaxEvidenceIDsPerRecord = 1024
)

const (
	maxIDBytes          = 128
	maxNameBytes        = 4096
	maxDescriptionBytes = 64 << 10
	maxReasonBytes      = 16 << 10
	maxTargetBytes      = 16 << 10
)

// Status is the progress state shared by every coverage work item.
type Status string

const (
	StatusPending       Status = "pending"
	StatusInProgress    Status = "in_progress"
	StatusTested        Status = "tested"
	StatusBlocked       Status = "blocked"
	StatusNotApplicable Status = "not_applicable"
)

func (s Status) Valid() bool {
	switch s {
	case StatusPending, StatusInProgress, StatusTested, StatusBlocked, StatusNotApplicable:
		return true
	default:
		return false
	}
}

func (s Status) Terminal() bool {
	return s == StatusTested || s == StatusNotApplicable
}

// ParameterKind records both transport locations and structural cases. A
// parameter may have several kinds, such as json+nested+array+version.
type ParameterKind string

const (
	ParameterPath           ParameterKind = "path"
	ParameterQuery          ParameterKind = "query"
	ParameterHeader         ParameterKind = "header"
	ParameterCookie         ParameterKind = "cookie"
	ParameterForm           ParameterKind = "form"
	ParameterJSON           ParameterKind = "json"
	ParameterMultipart      ParameterKind = "multipart"
	ParameterArray          ParameterKind = "array"
	ParameterNested         ParameterKind = "nested"
	ParameterResponseDriven ParameterKind = "response_driven"
	ParameterName           ParameterKind = "name"
	ParameterVersion        ParameterKind = "version"
)

func (k ParameterKind) Valid() bool {
	switch k {
	case ParameterPath, ParameterQuery, ParameterHeader, ParameterCookie,
		ParameterForm, ParameterJSON, ParameterMultipart, ParameterArray,
		ParameterNested, ParameterResponseDriven, ParameterName, ParameterVersion:
		return true
	default:
		return false
	}
}

type FindingState string

const (
	FindingSuspected     FindingState = "suspected"
	FindingConfirmed     FindingState = "confirmed"
	FindingFalsePositive FindingState = "false_positive"
	FindingResolved      FindingState = "resolved"
)

func (s FindingState) Valid() bool {
	switch s {
	case FindingSuspected, FindingConfirmed, FindingFalsePositive, FindingResolved:
		return true
	default:
		return false
	}
}

// ScopeSnapshot preserves the operator-authorized boundary used by this plan.
// AuthorizationRef is an identifier or ticket reference, never a credential.
type ScopeSnapshot struct {
	AllowedDomains   []string `json:"allowed_domains"`
	AllowedURLs      []string `json:"allowed_urls"`
	ExcludedTargets  []string `json:"excluded_targets"`
	ActiveTesting    bool     `json:"active_testing"`
	AuthorizationRef string   `json:"authorization_ref,omitempty"`
}

type Asset struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Target      string   `json:"target,omitempty"`
	Status      Status   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
}

type Feature struct {
	ID          string   `json:"id"`
	AssetID     string   `json:"asset_id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Status      Status   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
}

// Endpoint is an entry point that must reach a terminal state before the plan
// can pass its completion gate.
type Endpoint struct {
	ID               string   `json:"id"`
	FeatureID        string   `json:"feature_id"`
	Method           string   `json:"method"`
	Path             string   `json:"path"`
	Description      string   `json:"description,omitempty"`
	IdentityRoleIDs  []string `json:"identity_role_ids,omitempty"`
	BusinessStateIDs []string `json:"business_state_ids,omitempty"`
	Status           Status   `json:"status"`
	EvidenceIDs      []string `json:"evidence_ids,omitempty"`
	BlockReason      string   `json:"block_reason,omitempty"`
}

type IdentityRole struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Status      Status   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
}

type BusinessState struct {
	ID          string   `json:"id"`
	FeatureID   string   `json:"feature_id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Status      Status   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
}

type ParameterCase struct {
	ID               string          `json:"id"`
	EndpointID       string          `json:"endpoint_id"`
	Name             string          `json:"name"`
	Kinds            []ParameterKind `json:"kinds"`
	Description      string          `json:"description,omitempty"`
	IdentityRoleIDs  []string        `json:"identity_role_ids,omitempty"`
	BusinessStateIDs []string        `json:"business_state_ids,omitempty"`
	PayloadFamilyIDs []string        `json:"payload_family_ids,omitempty"`
	Status           Status          `json:"status"`
	EvidenceIDs      []string        `json:"evidence_ids,omitempty"`
	BlockReason      string          `json:"block_reason,omitempty"`
}

type PayloadFamily struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description,omitempty"`
	ParameterCaseIDs []string `json:"parameter_case_ids,omitempty"`
	Status           Status   `json:"status"`
	EvidenceIDs      []string `json:"evidence_ids,omitempty"`
	BlockReason      string   `json:"block_reason,omitempty"`
}

// TestCase is one explicit endpoint x role x state x parameter x payload cell.
type TestCase struct {
	ID              string   `json:"id"`
	EndpointID      string   `json:"endpoint_id"`
	IdentityRoleID  string   `json:"identity_role_id"`
	BusinessStateID string   `json:"business_state_id"`
	ParameterCaseID string   `json:"parameter_case_id"`
	PayloadFamilyID string   `json:"payload_family_id"`
	Status          Status   `json:"status"`
	EvidenceIDs     []string `json:"evidence_ids,omitempty"`
	BlockReason     string   `json:"block_reason,omitempty"`
}

// Attestation is created only by an explicit operator CLI action. It is not
// part of Patch and cannot be written through pentest_plan_update.
type Attestation struct {
	ID                  string    `json:"id"`
	TestCaseID          string    `json:"test_case_id"`
	RequestEvidenceID   string    `json:"request_evidence_id"`
	ResponseEvidenceID  string    `json:"response_evidence_id"`
	PayloadVariant      string    `json:"payload_variant"`
	ResponseDriven      bool      `json:"response_driven,omitempty"`
	ParameterNameTested bool      `json:"parameter_name_tested,omitempty"`
	VersionTested       bool      `json:"version_tested,omitempty"`
	BindingDigest       string    `json:"binding_digest"`
	Source              string    `json:"source"`
	CreatedAt           time.Time `json:"created_at"`
}

// Waiver is an operator-owned acceptance of one not_applicable coverage item.
// It is not part of Patch and is invalidated when coverage inventory meaning changes.
type Waiver struct {
	ID            string    `json:"id"`
	Category      string    `json:"category"`
	RecordID      string    `json:"record_id"`
	Reason        string    `json:"reason"`
	BindingDigest string    `json:"binding_digest"`
	Source        string    `json:"source"`
	CreatedAt     time.Time `json:"created_at"`
}

type Retest struct {
	Status      Status   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
}

type Finding struct {
	ID               string       `json:"id"`
	Title            string       `json:"title"`
	State            FindingState `json:"state"`
	EndpointIDs      []string     `json:"endpoint_ids,omitempty"`
	ParameterCaseIDs []string     `json:"parameter_case_ids,omitempty"`
	EvidenceIDs      []string     `json:"evidence_ids,omitempty"`
	Retest           *Retest      `json:"retest,omitempty"`
}

type Plan struct {
	Version         int             `json:"version"`
	ID              string          `json:"id"`
	Scope           ScopeSnapshot   `json:"scope"`
	Assets          []Asset         `json:"assets"`
	Features        []Feature       `json:"features"`
	Endpoints       []Endpoint      `json:"endpoints"`
	IdentityRoles   []IdentityRole  `json:"identity_roles"`
	BusinessStates  []BusinessState `json:"business_states"`
	ParameterCases  []ParameterCase `json:"parameter_cases"`
	PayloadFamilies []PayloadFamily `json:"payload_families"`
	TestCases       []TestCase      `json:"test_cases"`
	Attestations    []Attestation   `json:"attestations"`
	Waivers         []Waiver        `json:"waivers"`
	Findings        []Finding       `json:"findings"`
}

// Patch upserts records by ID. Omitted slices remain unchanged.
type Patch struct {
	Assets          []Asset         `json:"assets,omitempty"`
	Features        []Feature       `json:"features,omitempty"`
	Endpoints       []Endpoint      `json:"endpoints,omitempty"`
	IdentityRoles   []IdentityRole  `json:"identity_roles,omitempty"`
	BusinessStates  []BusinessState `json:"business_states,omitempty"`
	ParameterCases  []ParameterCase `json:"parameter_cases,omitempty"`
	PayloadFamilies []PayloadFamily `json:"payload_families,omitempty"`
	TestCases       []TestCase      `json:"test_cases,omitempty"`
	Findings        []Finding       `json:"findings,omitempty"`
}
