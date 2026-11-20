package cliapp

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
	pentestplan "xbai/plan"
	models "xbai/scope"
)

func validatePentestEvidenceReferences(dataDir, sessionID string, plan *pentestplan.Plan, gate pentestplan.GateResult) pentestplan.GateResult {
	record, _ := xbai.NewGraphStore(dataDir).Read(sessionID)
	known := map[string]xbai.GraphNode{}
	if record != nil {
		for _, node := range record.Nodes {
			if node.Data != nil && node.Data["provenance"] == "model_asserted" {
				continue
			}
			switch node.Type {
			case "request", "response", "parameter", "file", "retest", "traffic", "browser", "browser_action":
				known[node.ID] = node
			}
		}
	}
	responseEdges := map[string]map[string]bool{}
	if record != nil {
		for _, edge := range record.Edges {
			if edge.Label != "response" {
				continue
			}
			if responseEdges[edge.From] == nil {
				responseEdges[edge.From] = map[string]bool{}
			}
			responseEdges[edge.From][edge.To] = true
		}
	}
	endpoints := map[string]pentestplan.Endpoint{}
	for _, endpoint := range plan.Endpoints {
		endpoints[endpoint.ID] = endpoint
	}
	endpointAssets := planEndpointAssets(plan)
	parameters := map[string]pentestplan.ParameterCase{}
	for _, parameter := range plan.ParameterCases {
		parameters[parameter.ID] = parameter
	}
	attestations := map[string]pentestplan.Attestation{}
	for _, attestation := range plan.Attestations {
		attestations[attestation.TestCaseID] = attestation
	}
	allowed := func(values ...string) map[string]bool {
		out := make(map[string]bool, len(values))
		for _, value := range values {
			out[value] = true
		}
		return out
	}
	validate := func(owner string, ids []string, types map[string]bool) map[string]bool {
		seenTypes := map[string]bool{}
		for _, id := range ids {
			node, exists := known[id]
			if !exists {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "evidence_reference", ID: owner, Reason: "evidence " + id + " does not exist as trusted evidence in the current session graph"})
				continue
			}
			if !types[node.Type] {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "evidence_reference", ID: owner, Reason: "evidence " + id + " has incompatible node type " + node.Type})
				continue
			}
			seenTypes[node.Type] = true
		}
		return seenTypes
	}
	for _, node := range known {
		if !isTrustedActiveHTTPRequest(node) {
			continue
		}
		if _, reason := requestDeclaredPlanBinding(node, plan.Scope, endpoints, endpointAssets, plan.ParameterCases); reason != "" {
			gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "observed_request", ID: node.ID, Reason: reason})
		}
	}
	for _, item := range plan.Assets {
		validate("asset:"+item.ID, item.EvidenceIDs, allowed("request", "response", "file", "traffic", "browser"))
	}
	for _, item := range plan.Features {
		validate("feature:"+item.ID, item.EvidenceIDs, allowed("request", "response", "file", "browser", "browser_action"))
	}
	for _, item := range plan.Endpoints {
		validate("endpoint:"+item.ID, item.EvidenceIDs, allowed("request", "response"))
	}
	for _, item := range plan.IdentityRoles {
		validate("identity_role:"+item.ID, item.EvidenceIDs, allowed("request", "response"))
	}
	for _, item := range plan.BusinessStates {
		validate("business_state:"+item.ID, item.EvidenceIDs, allowed("request", "response"))
	}
	for _, item := range plan.ParameterCases {
		validate("parameter_case:"+item.ID, item.EvidenceIDs, allowed("parameter", "request", "response"))
	}
	for _, item := range plan.PayloadFamilies {
		validate("payload_family:"+item.ID, item.EvidenceIDs, allowed("request", "response", "retest"))
	}
	usedCaseEvidence := map[string]string{}
	for _, item := range plan.TestCases {
		types := validate("test_case:"+item.ID, item.EvidenceIDs, allowed("request", "response", "retest"))
		if item.Status == pentestplan.StatusTested && (!types["request"] || !types["response"]) {
			gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "test_case", ID: item.ID, Reason: "tested case requires both request and response evidence"})
		}
		attestation := attestations[item.ID]
		if item.Status == pentestplan.StatusTested && (attestation.ID == "" || !responseEdges[attestation.RequestEvidenceID][attestation.ResponseEvidenceID]) {
			gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "test_case", ID: item.ID, Reason: "request and response evidence are not linked"})
		}
		requestNode, requestExists := known[attestation.RequestEvidenceID]
		responseNode, responseExists := known[attestation.ResponseEvidenceID]
		matchedRequest := requestExists && responseExists && requestNode.Type == "request" && responseNode.Type == "response" && requestMatchesAssetTarget(requestNode, endpointAssets[item.EndpointID]) && requestInventoryCoveredByParameters(requestNode, endpoints[item.EndpointID], plan.ParameterCases) && requestMatchesTestCase(requestNode, endpoints[item.EndpointID], parameters[item.ParameterCaseID])
		if item.Status == pentestplan.StatusTested && !matchedRequest {
			gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "test_case", ID: item.ID, Reason: "request evidence does not match the declared endpoint method/path and parameter"})
		}
		for _, id := range item.EvidenceIDs {
			if previous, exists := usedCaseEvidence[id]; exists && previous != item.ID {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "test_case", ID: item.ID, Reason: "evidence " + id + " is reused by test case " + previous})
			} else {
				usedCaseEvidence[id] = item.ID
			}
		}
	}
	for _, finding := range plan.Findings {
		findingTypes := validate("finding:"+finding.ID, finding.EvidenceIDs, allowed("request", "response", "file"))
		confirmed := finding.State == pentestplan.FindingConfirmed || finding.State == pentestplan.FindingResolved
		if confirmed && (!findingTypes["request"] || !findingTypes["response"] || !hasEvidenceResponsePair(finding.EvidenceIDs, known, responseEdges)) {
			gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding", ID: finding.ID, Reason: "confirmed finding requires linked request and response evidence"})
		}
		if confirmed && !findingEvidenceMatchesDeclaredTarget(finding, finding.EvidenceIDs, known, responseEdges, plan.Scope, endpoints, endpointAssets, parameters, plan.ParameterCases) {
			gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding", ID: finding.ID, Reason: "confirmed finding evidence does not match its declared endpoint and parameter"})
		}
		if finding.Retest != nil {
			retestTypes := validate("finding_retest:"+finding.ID, finding.Retest.EvidenceIDs, allowed("request", "response", "retest"))
			if finding.Retest.Status == pentestplan.StatusTested && (!retestTypes["response"] || (!retestTypes["request"] && !retestTypes["retest"]) || !hasEvidenceResponsePair(finding.Retest.EvidenceIDs, known, responseEdges)) {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "tested retest requires linked request/retest and response evidence"})
			}
			if finding.Retest.Status == pentestplan.StatusTested && !findingEvidenceMatchesDeclaredTarget(finding, finding.Retest.EvidenceIDs, known, responseEdges, plan.Scope, endpoints, endpointAssets, parameters, plan.ParameterCases) {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "retest evidence does not match the finding's declared endpoint and parameter"})
			}
			original := make(map[string]struct{}, len(finding.EvidenceIDs))
			maxOriginalStep := -1
			for _, id := range finding.EvidenceIDs {
				original[id] = struct{}{}
				maxOriginalStep = max(maxOriginalStep, graphNodeStep(known[id]))
			}
			minRetestStep := int(^uint(0) >> 1)
			missingRetestStep := false
			for _, id := range finding.Retest.EvidenceIDs {
				if _, reused := original[id]; reused {
					gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "retest reuses original finding evidence " + id})
				}
				step := graphNodeStep(known[id])
				if step < 0 {
					missingRetestStep = true
				} else {
					minRetestStep = min(minRetestStep, step)
				}
			}
			if maxOriginalStep < 0 || missingRetestStep || minRetestStep == int(^uint(0)>>1) {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "finding/retest evidence lacks trustworthy step ordering"})
			} else if minRetestStep <= maxOriginalStep {
				gate.Issues = append(gate.Issues, pentestplan.GateIssue{Category: "finding_retest", ID: finding.ID, Reason: "retest evidence is not later than original evidence"})
			}
		}
	}
	sort.Slice(gate.Issues, func(i, j int) bool {
		if gate.Issues[i].Category != gate.Issues[j].Category {
			return gate.Issues[i].Category < gate.Issues[j].Category
		}
		if gate.Issues[i].ID != gate.Issues[j].ID {
			return gate.Issues[i].ID < gate.Issues[j].ID
		}
		return gate.Issues[i].Reason < gate.Issues[j].Reason
	})
	gate.Complete = len(gate.Issues) == 0
	return gate
}

func hasEvidenceResponsePair(ids []string, nodes map[string]xbai.GraphNode, edges map[string]map[string]bool) bool {
	selected := map[string]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	for _, from := range ids {
		if node := nodes[from]; node.Type != "request" && node.Type != "retest" {
			continue
		}
		for to := range edges[from] {
			if selected[to] && nodes[to].Type == "response" {
				return true
			}
		}
	}
	return false
}

func findingEvidenceMatchesDeclaredTarget(
	finding pentestplan.Finding,
	ids []string,
	nodes map[string]xbai.GraphNode,
	edges map[string]map[string]bool,
	scope pentestplan.ScopeSnapshot,
	endpoints map[string]pentestplan.Endpoint,
	endpointAssets map[string]pentestplan.Asset,
	parameters map[string]pentestplan.ParameterCase,
	allParameters []pentestplan.ParameterCase,
) bool {
	if len(finding.EndpointIDs) == 0 {
		return false
	}
	selected := make(map[string]bool, len(ids))
	for _, id := range ids {
		selected[id] = true
	}
	for _, requestID := range ids {
		request := nodes[requestID]
		if request.Type != "request" && request.Type != "retest" {
			continue
		}
		linkedResponse := false
		for responseID := range edges[requestID] {
			if selected[responseID] && nodes[responseID].Type == "response" {
				linkedResponse = true
				break
			}
		}
		if !linkedResponse {
			continue
		}
		boundEndpoint, reason := requestDeclaredPlanBinding(request, scope, endpoints, endpointAssets, allParameters)
		if reason != "" {
			continue
		}
		for _, endpointID := range finding.EndpointIDs {
			endpoint, exists := endpoints[endpointID]
			if !exists || endpoint.ID != boundEndpoint.ID {
				continue
			}
			if len(finding.ParameterCaseIDs) == 0 {
				return true
			}
			for _, parameterID := range finding.ParameterCaseIDs {
				parameter, exists := parameters[parameterID]
				if exists && parameter.EndpointID == endpoint.ID && requestMatchesTestCase(request, endpoint, parameter) {
					return true
				}
			}
		}
	}
	return false
}

func isTrustedActiveHTTPRequest(node xbai.GraphNode) bool {
	if node.Type != "request" && node.Type != "retest" || node.Data == nil || node.Data["provenance"] == "model_asserted" {
		return false
	}
	switch strings.TrimSpace(fmt.Sprint(node.Data["tool"])) {
	case "http_get", "http_request":
		return true
	default:
		return false
	}
}

func requestDeclaredPlanBinding(
	node xbai.GraphNode,
	scope pentestplan.ScopeSnapshot,
	endpoints map[string]pentestplan.Endpoint,
	endpointAssets map[string]pentestplan.Asset,
	parameters []pentestplan.ParameterCase,
) (pentestplan.Endpoint, string) {
	rawURL := strings.TrimSpace(fmt.Sprint(node.Data["url"]))
	modelScope := models.Scope{
		AllowedDomains: scope.AllowedDomains, AllowedURLs: scope.AllowedURLs,
		ExcludedTargets: scope.ExcludedTargets, ActiveAllowed: scope.ActiveTesting,
	}
	if _, ok := agentloop.URLInScope(rawURL, modelScope); !ok {
		return pentestplan.Endpoint{}, "active request URL is outside the immutable plan scope or invalid"
	}
	candidates := make([]pentestplan.Endpoint, 0, 1)
	for endpointID, endpoint := range endpoints {
		asset, exists := endpointAssets[endpointID]
		if exists && requestMatchesAssetTarget(node, asset) && requestMatchesEndpoint(node, endpoint) {
			candidates = append(candidates, endpoint)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })
	switch len(candidates) {
	case 0:
		return pentestplan.Endpoint{}, "active request does not map to any declared asset and endpoint"
	case 1:
	default:
		ids := make([]string, 0, len(candidates))
		for _, candidate := range candidates {
			ids = append(ids, candidate.ID)
		}
		return pentestplan.Endpoint{}, "active request ambiguously maps to multiple declared endpoints: " + strings.Join(ids, ",")
	}
	endpoint := candidates[0]
	if _, ok := trustedRequestParameterInventory(node); !ok {
		return pentestplan.Endpoint{}, "active request parameter inventory is missing, malformed, or incomplete"
	}
	if !requestInventoryCoveredByParameters(node, endpoint, parameters) {
		return pentestplan.Endpoint{}, "active request parameter inventory contains descriptors not covered by the mapped endpoint"
	}
	return endpoint, ""
}

func planEndpointAssets(plan *pentestplan.Plan) map[string]pentestplan.Asset {
	out := map[string]pentestplan.Asset{}
	if plan == nil {
		return out
	}
	assets := map[string]pentestplan.Asset{}
	for _, asset := range plan.Assets {
		assets[asset.ID] = asset
	}
	features := map[string]pentestplan.Feature{}
	for _, feature := range plan.Features {
		features[feature.ID] = feature
	}
	for _, endpoint := range plan.Endpoints {
		feature, exists := features[endpoint.FeatureID]
		if !exists {
			continue
		}
		if asset, exists := assets[feature.AssetID]; exists {
			out[endpoint.ID] = asset
		}
	}
	return out
}

func requestMatchesAssetTarget(node xbai.GraphNode, asset pentestplan.Asset) bool {
	rawTarget := strings.TrimSpace(asset.Target)
	if rawTarget == "" {
		return false
	}
	explicitScheme := strings.Contains(rawTarget, "://")
	parseTarget := rawTarget
	if !explicitScheme {
		parseTarget = "http://" + rawTarget
	}
	target, err := url.Parse(parseTarget)
	if err != nil || target == nil || target.Host == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" {
		return false
	}
	actual, err := url.Parse(strings.TrimSpace(fmt.Sprint(node.Data["url"])))
	if err != nil || actual == nil || actual.Host == "" || actual.User != nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSuffix(actual.Hostname(), "."), strings.TrimSuffix(target.Hostname(), ".")) {
		return false
	}
	if explicitScheme && !strings.EqualFold(actual.Scheme, target.Scheme) {
		return false
	}
	expectedPort := target.Port()
	if explicitScheme && expectedPort == "" {
		expectedPort = effectiveURLPort(target)
	}
	if expectedPort != "" && effectiveURLPort(actual) != expectedPort {
		return false
	}
	basePath := strings.TrimSuffix(target.EscapedPath(), "/")
	actualPath := strings.TrimSuffix(actual.EscapedPath(), "/")
	return basePath == "" || basePath == actualPath || strings.HasPrefix(actualPath, basePath+"/")
}

func effectiveURLPort(value *url.URL) string {
	if value == nil {
		return ""
	}
	if port := value.Port(); port != "" {
		return port
	}
	switch strings.ToLower(value.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func requestMatchesEndpoint(node xbai.GraphNode, endpoint pentestplan.Endpoint) bool {
	method := strings.ToUpper(strings.TrimSpace(fmt.Sprint(node.Data["method"])))
	if method == "" || method != strings.ToUpper(strings.TrimSpace(endpoint.Method)) {
		return false
	}
	rawURL := strings.TrimSpace(fmt.Sprint(node.Data["url"]))
	parsed, err := url.Parse(rawURL)
	return err == nil && parsed != nil && endpointPathMatches(endpoint.Path, parsed.Path)
}
