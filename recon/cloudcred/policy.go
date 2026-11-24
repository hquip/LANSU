package cloudcred

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const MaxPolicyBytes = 2 << 20

type Policy struct {
	Provider string          `json:"provider"`
	Kind     string          `json:"kind"`
	Document json.RawMessage `json:"document"`
}

type Check struct {
	Provider string `json:"provider"`
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

type Statement struct {
	Policy            int      `json:"policy"`
	Index             int      `json:"statement"`
	Provider          string   `json:"provider"`
	Kind              string   `json:"kind"`
	Effect            string   `json:"effect"`
	WildcardActions   bool     `json:"wildcard_actions"`
	WildcardResources bool     `json:"wildcard_resources"`
	NotAction         bool     `json:"not_action"`
	NotResource       bool     `json:"not_resource"`
	MissingConditions bool     `json:"missing_conditions"`
	RiskyActions      []string `json:"risky_actions,omitempty"`
}

type Decision struct {
	Provider     string `json:"provider"`
	Action       string `json:"action"`
	ResourceSHA  string `json:"resource_sha256,omitempty"`
	AllResources bool   `json:"all_resources,omitempty"`
	Result       string `json:"result"`
	Reason       string `json:"reason"`
	Sensitive    bool   `json:"privilege_sensitive,omitempty"`
}

type PolicyReport struct {
	Statements []Statement `json:"statements"`
	Decisions  []Decision  `json:"decisions"`
}

type stringList []string

func (s *stringList) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var item string
		if err := json.Unmarshal(data, &item); err != nil {
			return err
		}
		*s = []string{item}
		return nil
	}
	return json.Unmarshal(data, (*[]string)(s))
}

type rawStatement struct {
	Effect                                   string
	Action, NotAction, Resource, NotResource stringList
	Principal, NotPrincipal, Condition       json.RawMessage
}

type rule struct {
	Statement
	actions, resources []string
	conditional        bool
}

var policyKind = []string{"identity", "resource", "boundary", "session"}
var risky = map[string][]string{
	"aws":     {"iam:PassRole", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:CreateAccessKey", "sts:AssumeRole"},
	"aliyun":  {"ram:AttachPolicyToUser", "ram:AttachPolicyToRole", "ram:CreatePolicyVersion", "ram:CreateAccessKey", "sts:AssumeRole"},
	"tencent": {"cam:AttachUserPolicy", "cam:AttachRolePolicy", "cam:CreatePolicyVersion", "cam:CreateAccessKey", "cam:UpdateRolePolicy", "sts:AssumeRole"},
}

var concreteAction = regexp.MustCompile(`^(?:name/)?[A-Za-z0-9-]{1,64}:[A-Za-z0-9-]{1,96}$`)

type actionScope uint8

const (
	scopeUnknown actionScope = iota
	scopeResource
	scopeWildcardOnly
)

// AWS Service Authorization Reference, Resource types column. Unlisted actions stay unknown.
var awsActionScopes = map[string]actionScope{
	"ec2:describeavailabilityzones": scopeWildcardOnly,
	"ec2:describeinstances":         scopeWildcardOnly,
	"ec2:describeregions":           scopeWildcardOnly,
	"iam:attachrolepolicy":          scopeResource,
	"iam:attachuserpolicy":          scopeResource,
	"iam:createaccesskey":           scopeResource,
	"iam:createpolicyversion":       scopeResource,
	"iam:listusers":                 scopeWildcardOnly,
	"iam:passrole":                  scopeResource,
	"iam:putrolepolicy":             scopeResource,
	"iam:putuserpolicy":             scopeResource,
	"iam:setdefaultpolicyversion":   scopeResource,
	"s3:getobject":                  scopeResource,
	"s3:listallmybuckets":           scopeWildcardOnly,
	"sts:assumerole":                scopeResource,
}

// AnalyzePolicies evaluates concrete requests within the supplied policy set.
// A condition or principal binding that could change the result stays unresolved.
func AnalyzePolicies(policies []Policy, checks []Check) (PolicyReport, error) {
	out := PolicyReport{Statements: []Statement{}, Decisions: []Decision{}}
	if len(policies) > 32 || len(checks) > 64 {
		return out, errors.New("at most 32 policies and 64 checks are supported")
	}
	budget := MaxPolicyBytes
	var rules []rule
	kinds := map[string]map[string]bool{}
	for i, p := range policies {
		budget -= len(p.Document)
		if budget < 0 {
			return out, errors.New("policy documents exceed 2 MiB")
		}
		if _, ok := risky[p.Provider]; !ok || !slices.Contains(policyKind, p.Kind) {
			return out, fmt.Errorf("unsupported provider or kind in policy %d", i+1)
		}
		var doc struct{ Statement json.RawMessage }
		if json.Unmarshal(p.Document, &doc) != nil {
			return out, fmt.Errorf("invalid JSON in policy %d", i+1)
		}
		data := bytes.TrimSpace(doc.Statement)
		var statements []rawStatement
		if len(data) != 0 && data[0] == '{' {
			statements = make([]rawStatement, 1)
			if json.Unmarshal(data, &statements[0]) != nil {
				return out, fmt.Errorf("invalid statement in policy %d", i+1)
			}
		} else if len(data) == 0 || data[0] != '[' || json.Unmarshal(data, &statements) != nil {
			return out, fmt.Errorf("invalid statements in policy %d", i+1)
		}
		if len(rules)+len(statements) > 1024 {
			return out, errors.New("too many policy statements")
		}
		if kinds[p.Provider] == nil {
			kinds[p.Provider] = make(map[string]bool)
		}
		kinds[p.Provider][p.Kind] = true
		for j, st := range statements {
			r, err := parseRule(p, i+1, j+1, st)
			if err != nil {
				return out, err
			}
			rules, out.Statements = append(rules, r), append(out.Statements, r.Statement)
		}
	}
	if len(checks) == 0 {
		checks = policyChecks(rules)
	}
	for _, c := range checks {
		if !concreteAction.MatchString(c.Action) || !concreteResource(c.Resource) {
			return out, errors.New("checks require a concrete action and resource (or '*' for actions without resource scope)")
		}
		if _, ok := risky[c.Provider]; !ok {
			return out, errors.New("unsupported check provider")
		}
		d := decide(rules, kinds[c.Provider], c)
		out.Decisions = append(out.Decisions, d)
	}
	return out, nil
}

func parseRule(p Policy, i, j int, st rawStatement) (rule, error) {
	effect := strings.ToLower(st.Effect)
	a, res := st.Action, st.Resource
	notA, notR := len(st.NotAction) > 0, len(st.NotResource) > 0
	implicitResource := len(res) == 0 && !notR && p.Kind == "resource"
	if effect != "allow" && effect != "deny" || (len(a) > 0) == notA ||
		!implicitResource && (len(res) > 0) == notR {
		return rule{}, fmt.Errorf("invalid effect, action or resource selection in policy %d statement %d", i, j)
	}
	if implicitResource {
		res = []string{"*"}
	}
	if notA {
		a = st.NotAction
	}
	if notR {
		res = st.NotResource
	}
	for _, values := range []stringList{a, res} {
		if len(values) > 128 || slices.ContainsFunc(values, func(s string) bool { return s == "" || len(s) > 512 }) {
			return rule{}, fmt.Errorf("invalid action/resource pattern in policy %d statement %d", i, j)
		}
	}
	hasWildcard := func(s string) bool { return strings.ContainsAny(s, "*?") }
	hasCondition := meaningful(st.Condition)
	s := Statement{Policy: i, Index: j, Provider: p.Provider, Kind: p.Kind, Effect: effect,
		WildcardActions: slices.ContainsFunc(a, hasWildcard), WildcardResources: slices.ContainsFunc(res, hasWildcard),
		NotAction: notA, NotResource: notR, MissingConditions: effect == "allow" && !hasCondition}
	if effect == "allow" {
		for _, action := range risky[p.Provider] {
			if matches(a, action, true) != notA {
				s.RiskyActions = append(s.RiskyActions, action)
			}
		}
	}
	principalUnresolved := meaningful(st.Principal) || meaningful(st.NotPrincipal) || p.Kind == "resource"
	if p.Kind == "resource" && effect == "deny" && !implicitResource && !meaningful(st.NotPrincipal) &&
		bytes.Equal(bytes.TrimSpace(st.Principal), []byte(`"*"`)) {
		principalUnresolved = false
	}
	return rule{s, a, res, hasCondition || principalUnresolved ||
		slices.ContainsFunc(res, func(s string) bool { return strings.Contains(s, "${") })}, nil
}

func policyChecks(rules []rule) []Check {
	var checks []Check
	seen := make(map[Check]bool)
	for _, r := range rules {
		if r.Kind != "identity" || r.NotResource {
			continue
		}
		for _, a := range r.RiskyActions {
			for _, res := range r.resources {
				if !concreteResource(res) || res == "*" && policyActionScope(r.Provider, a) != scopeWildcardOnly {
					continue
				}
				c := Check{r.Provider, a, res}
				if !seen[c] {
					seen[c] = true
					checks = append(checks, c)
					if len(checks) == 64 {
						return checks
					}
				}
			}
		}
	}
	return checks
}

func concreteResource(s string) bool {
	return s != "" && len(s) <= 512 && !strings.ContainsAny(s, "?\r\n\t\x00") &&
		(s == "*" || !strings.Contains(s, "*") && !strings.Contains(s, "${"))
}

func policyActionScope(provider, action string) actionScope {
	if provider == "aws" {
		return awsActionScopes[normalizeAction(action)]
	}
	return scopeUnknown
}

func meaningful(v json.RawMessage) bool {
	s := bytes.TrimSpace(v)
	if len(s) == 0 || bytes.Equal(s, []byte("null")) {
		return false
	}
	var obj map[string]json.RawMessage
	return json.Unmarshal(s, &obj) != nil || len(obj) != 0
}

func decide(rules []rule, kinds map[string]bool, c Check) Decision {
	d := Decision{Provider: c.Provider, Action: normalizeAction(c.Action), AllResources: c.Resource == "*",
		Result: "implicit_deny", Reason: "no grant for this request in supplied policies",
		Sensitive: slices.ContainsFunc(risky[c.Provider], func(a string) bool { return strings.EqualFold(a, normalizeAction(c.Action)) })}
	if c.Resource == "*" {
		switch policyActionScope(c.Provider, c.Action) {
		case scopeResource:
			d.AllResources = false
			d.Result, d.Reason = "indeterminate", "a specific resource is required to evaluate this action"
			return d
		case scopeUnknown:
			d.AllResources = false
			d.Result, d.Reason = "indeterminate", "resource-level authorization support is unknown for this action"
			return d
		}
	}
	if !d.AllResources {
		sum := sha256.Sum256([]byte(c.Resource))
		d.ResourceSHA = hex.EncodeToString(sum[:])
	}
	if len(kinds) == 0 {
		d.Result, d.Reason = "indeterminate", "no matching provider policies supplied"
		return d
	}
	allow, maybe := map[string]bool{}, map[string]bool{}
	maybeDeny := false
	for _, r := range rules {
		if r.Provider != c.Provider || matches(r.actions, c.Action, true) == r.NotAction {
			continue
		}
		resourceVariable := slices.ContainsFunc(r.resources, func(s string) bool { return strings.Contains(s, "${") })
		if !resourceVariable && matches(r.resources, c.Resource, false) == r.NotResource {
			continue
		}
		if r.Effect == "deny" {
			if !r.conditional {
				d.Result, d.Reason = "explicit_deny", "matching unconditional deny"
				return d
			}
			maybeDeny = true
		} else if r.conditional {
			maybe[r.Kind] = true
		} else {
			allow[r.Kind] = true
		}
	}
	possible, granted := allow["identity"] || maybe["identity"], allow["identity"]
	for _, limit := range []string{"boundary", "session"} {
		if kinds[limit] {
			possible = possible && (allow[limit] || maybe[limit])
			granted = granted && allow[limit]
		}
	}
	switch {
	case granted && !maybeDeny:
		d.Result, d.Reason = "allow", "matching unconditional grant survives supplied boundaries and session policies"
	case possible || maybe["resource"] || !kinds["identity"]:
		d.Result, d.Reason = "indeterminate", "missing identity policy or unresolved conditions, resource-policy principal, or deny"
	}
	return d
}

func normalizeAction(s string) string { return strings.TrimPrefix(strings.ToLower(s), "name/") }

func matches(patterns []string, value string, action bool) bool {
	if action {
		value = normalizeAction(value)
	}
	for _, pattern := range patterns {
		if action {
			pattern = normalizeAction(pattern)
		}
		if glob(pattern, value) {
			return true
		}
	}
	return false
}

func glob(pattern, value string) bool {
	p, v, star, retry := 0, 0, -1, 0
	for v < len(value) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, retry = p, v
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == value[v]):
			p++
			v++
		case star >= 0:
			retry++
			p, v = star+1, retry
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}
