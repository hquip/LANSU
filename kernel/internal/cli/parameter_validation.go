package cliapp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	xbai "xbai/agentcore"
	pentestplan "xbai/plan"
)

func requestMatchesTestCase(node xbai.GraphNode, endpoint pentestplan.Endpoint, parameter pentestplan.ParameterCase) bool {
	if !requestMatchesEndpoint(node, endpoint) {
		return false
	}
	inventory, ok := trustedRequestParameterInventory(node)
	if !ok {
		return false
	}
	return requestMatchesParameterCaseInventory(inventory, endpoint, parameter)
}

// requestInventoryCoveredByParameters makes the host gate fail closed when a
// real request contains a descriptor that was never added to the endpoint's
// declared parameter inventory. It intentionally does not require the same
// request to attest every resulting TestCase; each descriptor only has to be
// represented by a matching ParameterCase on this endpoint.
func requestInventoryCoveredByParameters(node xbai.GraphNode, endpoint pentestplan.Endpoint, parameters []pentestplan.ParameterCase) bool {
	inventory, ok := trustedRequestParameterInventory(node)
	if !ok {
		return false
	}
	for _, item := range inventory {
		covered := false
		for _, parameter := range parameters {
			if parameter.EndpointID != endpoint.ID {
				continue
			}
			if parameterDescriptorMatchesCase(item, endpoint, parameter, inventory) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func trustedRequestParameterInventory(node xbai.GraphNode) ([]requestParameterDescriptor, bool) {
	if node.Data == nil || node.Data["parameter_inventory_complete"] != true {
		return nil, false
	}
	raw, exists := node.Data["parameter_inventory"]
	items, validArray := raw.([]any)
	if !exists || !validArray {
		return nil, false
	}
	inventory := requestParameterInventory(items)
	if len(inventory) != len(items) {
		return nil, false
	}
	for _, item := range inventory {
		if item.Location == "" || item.Name == "" || item.Path == "" || item.ValueType == "" {
			return nil, false
		}
	}
	return inventory, true
}

func requestMatchesParameterCaseInventory(inventory []requestParameterDescriptor, endpoint pentestplan.Endpoint, parameter pentestplan.ParameterCase) bool {
	for _, item := range inventory {
		if parameterDescriptorMatchesCase(item, endpoint, parameter, inventory) {
			return true
		}
	}
	return false
}

func parameterDescriptorMatchesCase(item requestParameterDescriptor, endpoint pentestplan.Endpoint, parameter pentestplan.ParameterCase, inventory []requestParameterDescriptor) bool {
	observableKinds := make([]pentestplan.ParameterKind, 0, len(parameter.Kinds))
	for _, kind := range parameter.Kinds {
		switch kind {
		case pentestplan.ParameterResponseDriven, pentestplan.ParameterName, pentestplan.ParameterVersion:
			// These semantic dimensions are confirmed explicitly by the operator
			// attestation; HTTP evidence_context only carries model assertions.
			continue
		}
		observableKinds = append(observableKinds, kind)
	}
	if len(observableKinds) == 0 {
		return true
	}
	hasPathKind := false
	for _, kind := range observableKinds {
		hasPathKind = hasPathKind || kind == pentestplan.ParameterPath
	}
	if hasPathKind {
		if item.Location == "path_matrix" {
			if item.Name != parameter.Name {
				return false
			}
		} else if !endpointHasPathParameter(endpoint.Path, parameter.Name) || !inventoryDescriptorMatchesPathTemplate(item, endpoint.Path, parameter.Name) {
			return false
		}
	} else if !parameterDescriptorMatchesName(item, parameter.Name) {
		return false
	}
	for _, kind := range observableKinds {
		if kind != pentestplan.ParameterPath && !parameterDescriptorMatchesKind(item, kind, inventory) {
			return false
		}
	}
	return true
}

func inventoryDescriptorMatchesPathTemplate(item requestParameterDescriptor, template, name string) bool {
	for index, segment := range strings.Split(strings.Trim(template, "/"), "/") {
		if segment != ":"+name && segment != "{"+name+"}" {
			continue
		}
		wantPath := "path[" + strconv.Itoa(index) + "]"
		if item.Location == "path" && item.Path == wantPath {
			return true
		}
	}
	return false
}

func endpointHasPathParameter(pathTemplate, name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for _, segment := range strings.Split(strings.Trim(pathTemplate, "/"), "/") {
		if segment == ":"+name || segment == "{"+name+"}" {
			return true
		}
	}
	return false
}

func endpointPathMatches(template, actual string) bool {
	templateParts := strings.Split(strings.Trim(strings.TrimSpace(template), "/"), "/")
	actualParts := strings.Split(strings.Trim(strings.TrimSpace(actual), "/"), "/")
	if len(templateParts) != len(actualParts) {
		return false
	}
	for index, part := range templateParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") || strings.HasPrefix(part, ":") {
			continue
		}
		if part != actualParts[index] {
			return false
		}
	}
	return true
}

func evidenceParameterNames(value any) []string {
	var out []string
	switch typed := value.(type) {
	case []string:
		out = append(out, typed...)
	case []any:
		for _, item := range typed {
			if name := strings.TrimSpace(fmt.Sprint(item)); name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

type requestParameterDescriptor struct {
	Location  string
	Name      string
	Path      string
	ValueType string
}

func requestParameterInventory(value any) []requestParameterDescriptor {
	var out []requestParameterDescriptor
	items, _ := value.([]any)
	for _, item := range items {
		fields, _ := item.(map[string]any)
		if fields == nil {
			continue
		}
		out = append(out, requestParameterDescriptor{
			Location:  strings.TrimSpace(fmt.Sprint(fields["location"])),
			Name:      strings.TrimSpace(fmt.Sprint(fields["name"])),
			Path:      strings.TrimSpace(fmt.Sprint(fields["path"])),
			ValueType: strings.TrimSpace(fmt.Sprint(fields["value_type"])),
		})
	}
	return out
}

func parameterDescriptorMatchesName(item requestParameterDescriptor, plannedName string) bool {
	plannedName = strings.TrimSpace(plannedName)
	if plannedName == "" {
		return false
	}
	switch item.Location {
	case "header", "cookie":
		return strings.EqualFold(item.Name, plannedName)
	case "json":
		if strings.HasPrefix(plannedName, "$") {
			return item.Path == plannedName
		}
		return item.Path == "$."+plannedName
	case "multipart_json", "multipart_form", "multipart_structured":
		if strings.HasPrefix(plannedName, "multipart[") {
			return item.Path == plannedName
		}
		return item.Name == plannedName && multipartDescriptorIsRoot(item)
	default:
		return item.Name == plannedName
	}
}

func parameterDescriptorMatchesKind(item requestParameterDescriptor, kind pentestplan.ParameterKind, inventory []requestParameterDescriptor) bool {
	switch kind {
	case pentestplan.ParameterPath:
		return item.Location == "path" || item.Location == "path_matrix"
	case pentestplan.ParameterQuery:
		return item.Location == "query"
	case pentestplan.ParameterHeader:
		return item.Location == "header"
	case pentestplan.ParameterCookie:
		return item.Location == "cookie"
	case pentestplan.ParameterForm:
		return item.Location == "form" || item.Location == "multipart_form"
	case pentestplan.ParameterJSON:
		return item.Location == "json" || item.Location == "multipart_json"
	case pentestplan.ParameterMultipart:
		return strings.HasPrefix(item.Location, "multipart_")
	case pentestplan.ParameterArray:
		if item.ValueType == "array" {
			return true
		}
		if (item.Location == "json" || item.Location == "multipart_json") && arrayIndexPathPattern.MatchString(item.Path) {
			return true
		}
		count := 0
		for _, candidate := range inventory {
			if candidate.Location == item.Location && candidate.Name == item.Name {
				count++
			}
		}
		return count > 1
	case pentestplan.ParameterNested:
		switch item.Location {
		case "json":
			path := strings.TrimPrefix(item.Path, "$")
			return strings.Count(path, ".")+strings.Count(path, "[") > 1
		case "query", "form":
			return strings.Contains(item.Name, ".") || strings.Contains(item.Name, "[")
		case "multipart_json", "multipart_form", "multipart_structured":
			return !multipartDescriptorIsRoot(item)
		default:
			return false
		}
	}
	return false
}

func multipartDescriptorIsRoot(item requestParameterDescriptor) bool {
	prefix := "multipart[" + strconv.Quote(item.Name) + "]"
	if !strings.HasPrefix(item.Path, prefix) {
		return false
	}
	rest := strings.TrimPrefix(item.Path, prefix)
	if len(rest) < 3 || rest[0] != '[' {
		return false
	}
	close := strings.IndexByte(rest, ']')
	if close <= 1 || close != len(rest)-1 {
		return false
	}
	_, err := strconv.Atoi(rest[1:close])
	return err == nil
}

func graphNodeStep(node xbai.GraphNode) int {
	if node.Data == nil {
		return -1
	}
	switch value := node.Data["step_no"].(type) {
	case int:
		return value
	case float64:
		return int(value)
	case json.Number:
		result, _ := strconv.Atoi(value.String())
		return result
	default:
		return -1
	}
}

func mergeStrings(left, right []string) []string {
	seen := map[string]struct{}{}
	for _, values := range [][]string{left, right} {
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				seen[value] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
