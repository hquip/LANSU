package cliapp

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	xbai "xbai/agentcore"
	pentestplan "xbai/plan"
)

func (a *App) attestCommand(f *flags) *cobra.Command {
	var requestEvidence, responseEvidence, payloadVariant string
	var responseDriven, parameterNameTested, versionTested bool
	cmd := &cobra.Command{
		Use:   "attest SESSION_ID TEST_CASE_ID",
		Short: "operator-attest one pentest matrix cell to an observed request/response pair",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			sessionID, testCaseID := strings.TrimSpace(args[0]), strings.TrimSpace(args[1])
			if err := xbai.ValidateSessionID(sessionID); err != nil {
				return err
			}
			store := pentestplan.NewStore(filepath.Join(st.dataDir, "pentest_plans"))
			plan, err := store.Load(sessionID)
			if err != nil {
				return err
			}
			bindingDigest, err := validateOperatorAttestation(
				st.dataDir, sessionID, plan, testCaseID, requestEvidence, responseEvidence,
				payloadVariant, responseDriven, parameterNameTested, versionTested,
			)
			if err != nil {
				return err
			}
			plan, err = store.Attest(
				sessionID, testCaseID, requestEvidence, responseEvidence, bindingDigest, payloadVariant,
				responseDriven, parameterNameTested, versionTested,
			)
			if err != nil {
				return err
			}
			gate, err := pentestplan.Gate(plan)
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{"session_id": sessionID, "test_case_id": testCaseID, "attested": true, "gate": gate})
			}
			fmt.Fprintf(a.Out, "attested %s/%s to %s -> %s\ngate complete=%v issues=%d\n", sessionID, testCaseID, requestEvidence, responseEvidence, gate.Complete, len(gate.Issues))
			return nil
		},
	}
	cmd.Flags().StringVar(&requestEvidence, "request-evidence", "", "trusted request node id from the same session graph")
	cmd.Flags().StringVar(&responseEvidence, "response-evidence", "", "trusted response node id linked to the request")
	cmd.Flags().StringVar(&payloadVariant, "payload-variant", "", "exact payload variant or mutation exercised by this evidence pair")
	cmd.Flags().BoolVar(&responseDriven, "response-driven", false, "confirm that response-derived input was exercised when required")
	cmd.Flags().BoolVar(&parameterNameTested, "parameter-name-tested", false, "confirm that the parameter name itself was exercised when required")
	cmd.Flags().BoolVar(&versionTested, "version-tested", false, "confirm that the version dimension was exercised when required")
	_ = cmd.MarkFlagRequired("request-evidence")
	_ = cmd.MarkFlagRequired("response-evidence")
	_ = cmd.MarkFlagRequired("payload-variant")
	return cmd
}

func (a *App) waiveCommand(f *flags) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "waive SESSION_ID CATEGORY RECORD_ID",
		Short: "operator-waive one not_applicable pentest coverage item",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			sessionID := strings.TrimSpace(args[0])
			if err := xbai.ValidateSessionID(sessionID); err != nil {
				return err
			}
			category := strings.ToLower(strings.TrimSpace(args[1]))
			recordID := strings.TrimSpace(args[2])
			reason = strings.TrimSpace(reason)
			store := pentestplan.NewStore(filepath.Join(st.dataDir, "pentest_plans"))
			plan, err := store.Load(sessionID)
			if err != nil {
				return err
			}
			bindingDigest, err := pentestplan.WaiverBindingDigest(plan, category, recordID, reason)
			if err != nil {
				return err
			}
			plan, err = store.Waive(sessionID, category, recordID, reason, bindingDigest)
			if err != nil {
				return err
			}
			gate, err := pentestplan.Gate(plan)
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{"session_id": sessionID, "category": category, "record_id": recordID, "waived": true, "gate": gate})
			}
			fmt.Fprintf(a.Out, "waived %s/%s/%s\ngate complete=%v issues=%d\n", sessionID, category, recordID, gate.Complete, len(gate.Issues))
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "operator reason for marking this coverage item not applicable")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

func validateOperatorAttestation(
	dataDir, sessionID string,
	plan *pentestplan.Plan,
	testCaseID, requestID, responseID, payloadVariant string,
	responseDriven, parameterNameTested, versionTested bool,
) (string, error) {
	if strings.TrimSpace(payloadVariant) == "" {
		return "", errors.New("payload variant is required")
	}
	var testCase *pentestplan.TestCase
	for i := range plan.TestCases {
		if plan.TestCases[i].ID == testCaseID {
			testCase = &plan.TestCases[i]
			break
		}
	}
	if testCase == nil {
		return "", fmt.Errorf("test case %q not found", testCaseID)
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
	parameter, exists := parameters[testCase.ParameterCaseID]
	if !exists {
		return "", fmt.Errorf("test case %q references unknown parameter case %q", testCase.ID, testCase.ParameterCaseID)
	}
	for _, kind := range parameter.Kinds {
		switch kind {
		case pentestplan.ParameterResponseDriven:
			if !responseDriven {
				return "", errors.New("--response-driven is required for this response-driven parameter case")
			}
		case pentestplan.ParameterName:
			if !parameterNameTested {
				return "", errors.New("--parameter-name-tested is required for this parameter-name test case")
			}
		case pentestplan.ParameterVersion:
			if !versionTested {
				return "", errors.New("--version-tested is required for this version test case")
			}
		}
	}
	record, err := xbai.NewGraphStore(dataDir).Read(sessionID)
	if err != nil {
		return "", err
	}
	nodes := map[string]xbai.GraphNode{}
	linked := false
	for _, node := range record.Nodes {
		if node.Data != nil && node.Data["provenance"] == "model_asserted" {
			continue
		}
		nodes[node.ID] = node
	}
	for _, edge := range record.Edges {
		linked = linked || edge.From == requestID && edge.To == responseID && edge.Label == "response"
	}
	request, requestOK := nodes[requestID]
	response, responseOK := nodes[responseID]
	if !requestOK || request.Type != "request" || !responseOK || response.Type != "response" || !linked {
		return "", errors.New("attestation evidence must be a trusted linked request -> response pair in the same session")
	}
	if !requestMatchesAssetTarget(request, endpointAssets[testCase.EndpointID]) {
		return "", errors.New("request evidence does not match the test case asset target")
	}
	if !requestInventoryCoveredByParameters(request, endpoints[testCase.EndpointID], plan.ParameterCases) {
		return "", errors.New("request parameter inventory contains descriptors not covered by declared parameter cases")
	}
	if !requestMatchesTestCase(request, endpoints[testCase.EndpointID], parameter) {
		return "", errors.New("request evidence does not match the test case endpoint and parameter location/shape")
	}
	bindingDigest, err := pentestplan.AttestationBindingDigest(plan, testCase.ID)
	if err != nil {
		return "", err
	}
	return bindingDigest, nil
}
