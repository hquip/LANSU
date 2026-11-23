package tool

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

const maxHTTPRequestBodyBytes int64 = 2 << 20

const maxHTTPResponseBytes int64 = 16 << 20

func NewProxyClient(proxyAddr string, timeout time.Duration) *http.Client {
	transport := &http.Transport{}
	if raw := strings.TrimSpace(proxyAddr); raw != "" {
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		if proxyURL, err := url.Parse(raw); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit interception proxy
		}
	}
	return &http.Client{
		Timeout: timeout, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type HTTPGetTool struct {
	Client   *http.Client
	MaxBytes int64
}

func NewHTTPGetTool() *HTTPGetTool {
	return &HTTPGetTool{Client: &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, MaxBytes: 16 << 10}
}

func (t *HTTPGetTool) Active() bool                  { return false }
func (t *HTTPGetTool) IsConcurrencySafe(string) bool { return true }
func (t *HTTPGetTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead, policy.EffectNetwork}
}
func (t *HTTPGetTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name: "http_get", Description: "Fetch an authorized HTTP(S) URL with GET and return a bounded response snapshot.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}, "required": []string{"url"}},
	}
}
func (t *HTTPGetTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	var input struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	normalized, ok := URLInScope(input.URL, scope)
	if !ok {
		return "", fmt.Errorf("url %q is out of scope or invalid; allowed_domains=%v", input.URL, scope.AllowedDomains)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	maxBytes := t.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 16 << 10
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normalized, strings.NewReader(""))
	if err != nil {
		return "", err
	}
	parameterInventory := outgoingHTTPRequestParameters(ctx, req)
	prefix := formatHTTPRequestEvidencePrefix(http.MethodGet, normalized, parameterInventory, nil)
	return doHTTPToolRequest(client, scope, req, prefix, maxBytes)
}

type HTTPRequestTool struct {
	Client                 *http.Client
	MaxBytes               int64
	RequireEvidenceContext bool
}

func NewHTTPRequestTool(proxyAddr string) *HTTPRequestTool {
	return &HTTPRequestTool{Client: NewProxyClient(proxyAddr, 25*time.Second), MaxBytes: 32 << 10}
}

func NewPentestHTTPRequestTool(proxyAddr string) *HTTPRequestTool {
	return &HTTPRequestTool{Client: NewProxyClient(proxyAddr, 25*time.Second), MaxBytes: 32 << 10, RequireEvidenceContext: true}
}

func (t *HTTPRequestTool) Active() bool { return true }
func (t *HTTPRequestTool) EffectsFor(args string) policy.Effects {
	return legacyHTTPEffects(args)
}
func (t *HTTPRequestTool) Spec() llm.ToolSpec {
	properties := map[string]any{
		"method": map[string]any{"type": "string"}, "url": map[string]any{"type": "string"},
		"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"oneOf": []map[string]any{{"type": "string"}, {"type": "array", "items": map[string]any{"type": "string"}}}}},
		"body":    map[string]any{"type": "string"},
		"evidence_context": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
			"identity_role_id": map[string]any{"type": "string"}, "business_state_id": map[string]any{"type": "string"},
			"parameter_case_id": map[string]any{"type": "string"}, "payload_family_id": map[string]any{"type": "string"},
			"payload_variant": map[string]any{"type": "string"}, "response_driven": map[string]any{"type": "boolean"},
			"parameter_name_tested": map[string]any{"type": "boolean"}, "version_tested": map[string]any{"type": "boolean"},
		}},
	}
	required := []string{"method", "url"}
	if t.RequireEvidenceContext {
		required = append(required, "evidence_context")
	}
	return llm.ToolSpec{
		Name: "http_request", Description: "Send an authorized HTTP(S) request with a custom method, headers, and body.",
		Parameters: map[string]any{"type": "object", "additionalProperties": false, "properties": properties, "required": required},
	}
}

type httpRequestEvidenceContext struct {
	IdentityRoleID      string `json:"identity_role_id"`
	BusinessStateID     string `json:"business_state_id"`
	ParameterCaseID     string `json:"parameter_case_id"`
	PayloadFamilyID     string `json:"payload_family_id"`
	PayloadVariant      string `json:"payload_variant"`
	ResponseDriven      bool   `json:"response_driven"`
	ParameterNameTested bool   `json:"parameter_name_tested"`
	VersionTested       bool   `json:"version_tested"`
}

func (t *HTTPRequestTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	var input struct {
		Method          string                      `json:"method"`
		URL             string                      `json:"url"`
		Headers         map[string]json.RawMessage  `json:"headers"`
		Body            string                      `json:"body"`
		EvidenceContext *httpRequestEvidenceContext `json:"evidence_context"`
	}
	decoder := json.NewDecoder(strings.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if t.RequireEvidenceContext {
		if err := validateHTTPRequestEvidenceContext(input.EvidenceContext); err != nil {
			return "", err
		}
	}
	if int64(len(input.Body)) > maxHTTPRequestBodyBytes {
		return "", fmt.Errorf("request body exceeds %d-byte limit", maxHTTPRequestBodyBytes)
	}
	normalized, ok := URLInScope(input.URL, scope)
	if !ok {
		return "", fmt.Errorf("url %q is out of scope or invalid; allowed_domains=%v", input.URL, scope.AllowedDomains)
	}
	method := strings.ToUpper(strings.TrimSpace(input.Method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, normalized, strings.NewReader(input.Body))
	if err != nil {
		return "", err
	}
	for name, rawValue := range input.Headers {
		values, valueErr := decodeHTTPHeaderValues(rawValue)
		if valueErr != nil {
			return "", fmt.Errorf("header %q: %w", name, valueErr)
		}
		for index, value := range values {
			if strings.EqualFold(name, "Host") {
				if index == 0 {
					req.Host = value
				}
				continue
			}
			req.Header.Add(name, value)
		}
	}
	if input.Body != "" && req.Header.Get("Content-Type") == "" && strings.Contains(input.Body, "=") && !strings.HasPrefix(strings.TrimSpace(input.Body), "{") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	parameterInventory := outgoingHTTPRequestParameters(ctx, req)
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	prefix := formatHTTPRequestEvidencePrefix(method, normalized, parameterInventory, input.EvidenceContext)
	return doHTTPToolRequest(client, scope, req, prefix, t.MaxBytes)
}

func decodeHTTPHeaderValues(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errors.New("value must be a string or string array")
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var multiple []string
	if err := json.Unmarshal(raw, &multiple); err != nil || len(multiple) == 0 {
		return nil, errors.New("value must be a string or string array")
	}
	return multiple, nil
}

func formatHTTPRequestEvidencePrefix(method, rawURL string, parameterInventory httpRequestParameterInventory, evidenceContext *httpRequestEvidenceContext) string {
	prefix := fmt.Sprintf("request: %s %s\n", strings.ToUpper(strings.TrimSpace(method)), strings.TrimSpace(rawURL))
	if len(parameterInventory.Parameters) > 0 {
		names := make([]string, 0, len(parameterInventory.Parameters))
		for _, parameter := range parameterInventory.Parameters {
			names = append(names, parameter.Name)
		}
		sort.Strings(names)
		prefix += "request_parameters: " + strings.Join(names, ",") + "\n"
	}
	if body, err := json.Marshal(parameterInventory.Parameters); err == nil {
		prefix += "request_parameter_inventory: " + string(body) + "\n"
	}
	prefix += fmt.Sprintf("request_parameter_inventory_complete: %t\n", parameterInventory.Complete)
	if body, err := json.Marshal(parameterInventory.ErrorCodes); err == nil {
		prefix += "request_parameter_inventory_errors: " + string(body) + "\n"
	}
	if evidenceContext != nil {
		if body, err := json.Marshal(evidenceContext); err == nil {
			prefix += "evidence_context: " + string(body) + "\n"
		}
	}
	return prefix
}

type httpRequestParameterEvidence struct {
	Location  string `json:"location"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	ValueType string `json:"value_type"`
}

type httpRequestParameterInventory struct {
	Parameters []httpRequestParameterEvidence
	Complete   bool
	ErrorCodes []string
}

func outgoingHTTPRequestParameters(ctx context.Context, request *http.Request) httpRequestParameterInventory {
	if request == nil || request.GetBody == nil {
		return httpRequestParameterInventory{ErrorCodes: []string{"request_body_unavailable"}}
	}
	body, err := request.GetBody()
	if err != nil {
		return httpRequestParameterInventory{ErrorCodes: []string{"request_body_unavailable"}}
	}
	defer body.Close()
	clone := request.Clone(ctx)
	clone.Body = body
	var raw bytes.Buffer
	if err := clone.Write(&raw); err != nil || raw.Len() > int(defaultHTTPAnalyzeRequestBytes) {
		return httpRequestParameterInventory{ErrorCodes: []string{"request_serialization_unavailable"}}
	}
	result, err := analyzeRawHTTPRequest(ctx, raw.String(), NewHTTPAnalyzeTool().normalizedLimits(), false)
	if err != nil {
		return httpRequestParameterInventory{ErrorCodes: []string{"request_analysis_failed"}}
	}
	all := make([]httpParameter, 0, len(result.PathParameters)+len(result.Query)+len(result.Headers)+len(result.Cookies)+len(result.Body.Form)+len(result.Body.JSON)+len(result.Body.MultipartFields)+len(result.Body.MultipartStructured)+len(result.Body.MultipartFiles))
	all = append(all, result.PathParameters...)
	all = append(all, result.Query...)
	for _, header := range result.Headers {
		all = append(all, httpParameter{Location: "header", Name: header.Name, Path: "header[" + strconv.Quote(header.Name) + "]", ValueType: "string"})
	}
	for _, cookie := range result.Cookies {
		all = append(all, httpParameter{Location: "cookie", Name: cookie.Name, Path: "cookie[" + strconv.Quote(cookie.Name) + "]", ValueType: "string"})
	}
	all = append(all, result.Body.Form...)
	all = append(all, result.Body.JSON...)
	all = append(all, result.Body.MultipartFields...)
	all = append(all, result.Body.MultipartStructured...)
	for _, file := range result.Body.MultipartFiles {
		all = append(all, httpParameter{Location: "multipart_file", Name: file.Name, Path: file.Path, ValueType: "file"})
	}
	out := make([]httpRequestParameterEvidence, 0, len(all))
	seen := map[string]struct{}{}
	for _, parameter := range all {
		key := strings.Join([]string{parameter.Location, parameter.Name, parameter.Path, parameter.ValueType}, "\x00")
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, httpRequestParameterEvidence{Location: parameter.Location, Name: parameter.Name, Path: parameter.Path, ValueType: parameter.ValueType})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Path < out[j].Path
	})
	errorSet := map[string]struct{}{}
	complete := !result.Limits.ParameterLimitReached
	for _, parseError := range result.ParseErrors {
		code := strings.TrimSpace(parseError.Code)
		if code == "" {
			code = "request_parse_error"
		}
		errorSet[code] = struct{}{}
		// Duplicate JSON members are all retained as distinct #N paths. Other
		// parser errors mean the emitted inventory cannot prove completeness.
		if code != "duplicate_json_key" {
			complete = false
		}
	}
	errorCodes := make([]string, 0, len(errorSet))
	for code := range errorSet {
		errorCodes = append(errorCodes, code)
	}
	sort.Strings(errorCodes)
	return httpRequestParameterInventory{Parameters: out, Complete: complete, ErrorCodes: errorCodes}
}

func validateHTTPRequestEvidenceContext(value *httpRequestEvidenceContext) error {
	if value == nil {
		return errors.New("evidence_context is required for pentest HTTP requests")
	}
	for name, field := range map[string]string{
		"identity_role_id": value.IdentityRoleID, "business_state_id": value.BusinessStateID,
		"parameter_case_id": value.ParameterCaseID, "payload_family_id": value.PayloadFamilyID,
		"payload_variant": value.PayloadVariant,
	} {
		if field = strings.TrimSpace(field); field == "" || len(field) > 256 {
			return fmt.Errorf("evidence_context.%s is required and must be at most 256 bytes", name)
		}
		for _, r := range field {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("evidence_context.%s contains control characters", name)
			}
		}
	}
	return nil
}

func readBoundedHTTPBody(reader io.Reader, maxBytes int64) ([]byte, bool, error) {
	if maxBytes <= 0 {
		maxBytes = 32 << 10
	}
	if maxBytes > maxHTTPResponseBytes {
		maxBytes = maxHTTPResponseBytes
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	truncated := int64(len(body)) > maxBytes
	if truncated {
		body = body[:int(maxBytes)]
	}
	return body, truncated, nil
}

func doHTTPToolRequest(client *http.Client, scope models.Scope, req *http.Request, prefix string, maxBytes int64) (string, error) {
	pacer := targetBlockPacer
	host := req.URL.Hostname()
	waited, err := pacer.wait(req.Context(), host, maxBlockBackoff)
	if err != nil {
		return "", err
	}
	client = scopedHTTPClient(client, scope, func(redirect *http.Request) error {
		delay, err := pacer.wait(redirect.Context(), redirect.URL.Hostname(), maxBlockBackoff-waited)
		waited += delay
		return err
	})
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL != nil {
		host = resp.Request.URL.Hostname()
	}
	body, truncated, err := readBoundedHTTPBody(resp.Body, maxBytes)
	if err != nil {
		if signal := ClassifyHTTPBlock(resp, nil); signal.Blocked() {
			pacer.observe(host, signal)
			notifyBlockObserver(host, signal)
		}
		return "", err
	}
	output, signal := formatHTTPResponse(prefix, resp, body, truncated, waited)
	pacer.observe(host, signal)
	notifyBlockObserver(host, signal)
	return output, nil
}

func scopedHTTPClient(client *http.Client, scope models.Scope, beforeRedirect func(*http.Request) error) *http.Client {
	if client == nil {
		client = &http.Client{}
	}
	copyClient := *client
	originalRedirect := client.CheckRedirect
	copyClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req == nil {
			return http.ErrUseLastResponse
		}
		if _, ok := URLInScope(req.URL.String(), scope); !ok {
			return fmt.Errorf("redirected URL is outside the authorized scope: %s", req.URL)
		}
		if originalRedirect == nil {
			return http.ErrUseLastResponse
		}
		if err := originalRedirect(req, via); err != nil {
			return err
		}
		return beforeRedirect(req)
	}
	return &copyClient
}

func formatHTTPResponse(prefix string, resp *http.Response, body []byte, truncated bool, waited time.Duration) (string, BlockSignal) {
	var out strings.Builder
	out.WriteString(prefix)
	fmt.Fprintf(&out, "status: %d\n", resp.StatusCode)
	signal := ClassifyHTTPBlock(resp, body)
	if signal.Blocked() {
		fmt.Fprintf(&out, "block_classification: %s\n", signal.Kind)
		if signal.Vendor != "" {
			fmt.Fprintf(&out, "block_vendor: %s\n", signal.Vendor)
		}
		fmt.Fprintf(&out, "block_confidence: %s\n", signal.Confidence)
		if signal.RetryAfter > 0 {
			seconds := (signal.RetryAfter-1)/time.Second + 1
			fmt.Fprintf(&out, "block_retry_after_seconds: %d\n", seconds)
		}
		encoded, _ := json.Marshal(signal.Evidence)
		fmt.Fprintf(&out, "block_evidence: %s\nblock_advice: %s\n", encoded, signal.Advice)
	}
	if waited > 0 {
		fmt.Fprintf(&out, "block_backoff_waited_ms: %d\n", waited.Milliseconds())
	}
	for _, name := range []string{"Server", "Content-Type", "Location", "Set-Cookie", "WWW-Authenticate", "X-Powered-By"} {
		for _, value := range resp.Header.Values(name) {
			display := policy.RedactText(value)
			if strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "WWW-Authenticate") {
				display = "[REDACTED]"
			}
			fmt.Fprintf(&out, "%s: %s\n", name, display)
		}
	}
	out.WriteString("body (truncated):\n")
	// HTTP responses are untrusted input and frequently contain reflected
	// credentials or session material. Redact before the body enters the model,
	// event graph, or terminal; the raw response is never persisted by this
	// tool.
	out.WriteString(policy.RedactText(string(body)))
	if truncated {
		out.WriteString("\n...[response body truncated]")
	}
	return out.String(), signal
}
