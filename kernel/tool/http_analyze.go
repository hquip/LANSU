package tool

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

const (
	defaultHTTPAnalyzeRequestBytes   = int64(2 << 20)
	defaultHTTPAnalyzeBodyBytes      = int64(1 << 20)
	defaultHTTPAnalyzeParameters     = 2048
	defaultHTTPAnalyzeJSONDepth      = 64
	defaultHTTPAnalyzeMultipartDepth = 8
	defaultHTTPAnalyzeValueBytes     = 4096
)

var versionValuePattern = regexp.MustCompile(`(?i)^(?:(?:v\d+(?:(?:\.\d+){0,3}|(?:alpha|beta|rc)\d*)|\d+\.\d+(?:\.\d+){0,2})(?:[-+][0-9a-z][0-9a-z._-]*)?|\d{4}-\d{2}-\d{2})$`)

// HTTPAnalyzeTool parses a captured HTTP request without issuing network
// traffic. Limits are configurable for embedding and deterministic tests.
type HTTPAnalyzeTool struct {
	MaxRequestBytes   int64
	MaxBodyBytes      int64
	MaxParameters     int
	MaxJSONDepth      int
	MaxMultipartDepth int
	MaxValueBytes     int
}

func (t *HTTPAnalyzeTool) IsConcurrencySafe(string) bool { return true }

func NewHTTPAnalyzeTool() *HTTPAnalyzeTool {
	return &HTTPAnalyzeTool{
		MaxRequestBytes:   defaultHTTPAnalyzeRequestBytes,
		MaxBodyBytes:      defaultHTTPAnalyzeBodyBytes,
		MaxParameters:     defaultHTTPAnalyzeParameters,
		MaxJSONDepth:      defaultHTTPAnalyzeJSONDepth,
		MaxMultipartDepth: defaultHTTPAnalyzeMultipartDepth,
		MaxValueBytes:     defaultHTTPAnalyzeValueBytes,
	}
}

func (t *HTTPAnalyzeTool) Active() bool { return false }

func (t *HTTPAnalyzeTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead}
}

func (t *HTTPAnalyzeTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "http_analyze",
		Description: "Parse a captured raw HTTP request offline into a bounded, redacted attack-surface inventory. No network request is sent.",
		Parameters: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"raw_request": map[string]any{
					"type":        "string",
					"description": "A complete HTTP/1.x request including the request line, headers, blank line, and framed body.",
				},
				"include_sensitive_values": map[string]any{
					"type":        "boolean",
					"default":     false,
					"description": "Include sensitive values in the analysis. Defaults to false; names, locations, and types are always retained.",
				},
			},
			"required": []string{"raw_request"},
		},
	}
}

func (t *HTTPAnalyzeTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	limits := t.normalizedLimits()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// A JSON string can encode each raw byte as a six-byte \u00xx sequence.
	if int64(len(args)) > limits.requestBytes*6+4096 {
		return "", fmt.Errorf("http_analyze arguments exceed encoded size limit")
	}
	var input struct {
		RawRequest             string `json:"raw_request"`
		IncludeSensitiveValues bool   `json:"include_sensitive_values"`
	}
	decoder := json.NewDecoder(strings.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return "", errors.New("invalid arguments: multiple JSON values")
		}
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if input.RawRequest == "" {
		return "", errors.New("raw_request is required")
	}
	result, err := analyzeRawHTTPRequest(ctx, input.RawRequest, limits, input.IncludeSensitiveValues)
	if err != nil {
		return "", err
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode HTTP analysis: %w", err)
	}
	return string(encoded), nil
}

type httpAnalyzeLimits struct {
	requestBytes   int64
	bodyBytes      int64
	parameters     int
	jsonDepth      int
	multipartDepth int
	valueBytes     int
}

func (t *HTTPAnalyzeTool) normalizedLimits() httpAnalyzeLimits {
	limits := httpAnalyzeLimits{
		requestBytes:   defaultHTTPAnalyzeRequestBytes,
		bodyBytes:      defaultHTTPAnalyzeBodyBytes,
		parameters:     defaultHTTPAnalyzeParameters,
		jsonDepth:      defaultHTTPAnalyzeJSONDepth,
		multipartDepth: defaultHTTPAnalyzeMultipartDepth,
		valueBytes:     defaultHTTPAnalyzeValueBytes,
	}
	if t == nil {
		return limits
	}
	if t.MaxRequestBytes > 0 {
		limits.requestBytes = t.MaxRequestBytes
	}
	if t.MaxBodyBytes > 0 {
		limits.bodyBytes = t.MaxBodyBytes
	}
	if t.MaxParameters > 0 {
		limits.parameters = t.MaxParameters
	}
	if t.MaxJSONDepth > 0 {
		limits.jsonDepth = t.MaxJSONDepth
	}
	if t.MaxMultipartDepth > 0 {
		limits.multipartDepth = t.MaxMultipartDepth
	}
	if t.MaxValueBytes > 0 {
		limits.valueBytes = t.MaxValueBytes
	}
	return limits
}

type httpAnalysisResult struct {
	Method                   string                `json:"method"`
	Scheme                   string                `json:"scheme"`
	Host                     string                `json:"host"`
	Port                     string                `json:"port"`
	Protocol                 string                `json:"protocol"`
	Path                     string                `json:"path"`
	RawPath                  string                `json:"raw_path"`
	PathSegments             []string              `json:"path_segments"`
	PathParameters           []httpParameter       `json:"path_parameters"`
	Query                    []httpParameter       `json:"query"`
	Headers                  []httpHeader          `json:"headers"`
	Cookies                  []httpCookie          `json:"cookies"`
	Trailers                 []httpHeader          `json:"trailers"`
	Body                     httpBodyAnalysis      `json:"body"`
	ParameterNames           []string              `json:"parameter_names"`
	VersionLikeParameters    []httpParameterSignal `json:"version_like_parameters"`
	AuthenticationParameters []httpParameterSignal `json:"authentication_parameters"`
	ParseErrors              []httpParseError      `json:"parse_errors"`
	Limits                   httpAnalysisStats     `json:"limits"`
}

type httpBodyAnalysis struct {
	SizeBytes             int64               `json:"size_bytes"`
	ContentType           string              `json:"content_type"`
	ContentTypeSensitive  bool                `json:"content_type_sensitive"`
	ContentTypeRedacted   bool                `json:"content_type_redacted"`
	ContentTypeTruncated  bool                `json:"content_type_truncated"`
	MediaType             string              `json:"media_type"`
	ContentTypeParameters []httpNamedValue    `json:"content_type_parameters"`
	Form                  []httpParameter     `json:"form"`
	JSON                  []httpParameter     `json:"json"`
	MultipartFields       []httpParameter     `json:"multipart_fields"`
	MultipartStructured   []httpParameter     `json:"multipart_structured"`
	MultipartFiles        []httpMultipartFile `json:"multipart_files"`
}

type httpParameter struct {
	Location       string `json:"location"`
	Name           string `json:"name"`
	Path           string `json:"path"`
	Value          any    `json:"value"`
	ValueType      string `json:"value_type"`
	Sensitive      bool   `json:"sensitive"`
	Redacted       bool   `json:"redacted"`
	ValueTruncated bool   `json:"value_truncated"`
}

type httpHeader struct {
	Name           string   `json:"name"`
	Values         []string `json:"values"`
	Sensitive      bool     `json:"sensitive"`
	Redacted       bool     `json:"redacted"`
	ValueTruncated bool     `json:"value_truncated"`
}

type httpCookie struct {
	Name           string `json:"name"`
	Value          string `json:"value"`
	Sensitive      bool   `json:"sensitive"`
	Redacted       bool   `json:"redacted"`
	ValueTruncated bool   `json:"value_truncated"`
}

type httpNamedValue struct {
	Name           string `json:"name"`
	Value          string `json:"value"`
	Sensitive      bool   `json:"sensitive"`
	Redacted       bool   `json:"redacted"`
	ValueTruncated bool   `json:"value_truncated"`
}

type httpMultipartFile struct {
	Name                 string `json:"name"`
	Path                 string `json:"path"`
	Filename             string `json:"filename"`
	ContentType          string `json:"content_type"`
	ContentTypeSensitive bool   `json:"content_type_sensitive"`
	ContentTypeRedacted  bool   `json:"content_type_redacted"`
	ContentTypeTruncated bool   `json:"content_type_truncated"`
	SizeBytes            int64  `json:"size_bytes"`
	Sensitive            bool   `json:"sensitive"`
	FilenameRedacted     bool   `json:"filename_redacted"`
	FilenameTruncated    bool   `json:"filename_truncated"`
}

type httpParameterSignal struct {
	Name     string   `json:"name"`
	Location string   `json:"location"`
	Path     string   `json:"path"`
	Reasons  []string `json:"reasons"`
}

type httpParseError struct {
	Location string `json:"location"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

type httpAnalysisStats struct {
	MaxRequestBytes       int64 `json:"max_request_bytes"`
	MaxBodyBytes          int64 `json:"max_body_bytes"`
	MaxParameters         int   `json:"max_parameters"`
	MaxJSONDepth          int   `json:"max_json_depth"`
	MaxMultipartDepth     int   `json:"max_multipart_depth"`
	MaxValueBytes         int   `json:"max_value_bytes"`
	RequestBytes          int64 `json:"request_bytes"`
	BodyBytes             int64 `json:"body_bytes"`
	ParametersObserved    int   `json:"parameters_observed"`
	ParametersEmitted     int   `json:"parameters_emitted"`
	ParameterLimitReached bool  `json:"parameter_limit_reached"`
	ValuesTruncated       int   `json:"values_truncated"`
}

type parameterCollector struct {
	max              int
	maxValueBytes    int
	includeSensitive bool
	observed         int
	emitted          int
	truncated        bool
	valuesTruncated  int
	names            map[string]struct{}
	versions         []httpParameterSignal
	authentication   []httpParameterSignal
}

func analyzeRawHTTPRequest(ctx context.Context, raw string, limits httpAnalyzeLimits, includeSensitive bool) (httpAnalysisResult, error) {
	result := newHTTPAnalysisResult(limits, len(raw))
	if int64(len(raw)) > limits.requestBytes {
		return result, fmt.Errorf("raw HTTP request exceeds %d-byte limit", limits.requestBytes)
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}

	reader := bufio.NewReader(strings.NewReader(raw))
	req, err := http.ReadRequest(reader)
	if err != nil {
		return result, fmt.Errorf("invalid raw HTTP request: %s", classifyHTTPRequestError(err))
	}
	defer req.Body.Close()
	rawHeaders, err := readHTTPHeaderBlock(raw)
	if err != nil {
		return result, fmt.Errorf("invalid raw HTTP headers: %s", classifyHTTPRequestError(err))
	}
	appendHTTPFramingErrors(rawHeaders, &result.ParseErrors)
	if req.ContentLength > limits.bodyBytes {
		return result, fmt.Errorf("HTTP request body exceeds %d-byte limit", limits.bodyBytes)
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, limits.bodyBytes+1))
	if err != nil {
		return result, fmt.Errorf("invalid raw HTTP request: %s", classifyHTTPRequestBodyError(err))
	}
	if int64(len(body)) > limits.bodyBytes {
		return result, fmt.Errorf("HTTP request body exceeds %d-byte limit", limits.bodyBytes)
	}
	trailing, err := io.ReadAll(reader)
	if err != nil {
		return result, fmt.Errorf("read HTTP request framing: %w", err)
	}
	if len(trailing) > 0 {
		return result, errors.New("invalid raw HTTP request: unframed bytes follow the request body")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}

	collector := &parameterCollector{
		max:              limits.parameters,
		maxValueBytes:    limits.valueBytes,
		includeSensitive: includeSensitive,
		names:            make(map[string]struct{}),
	}

	result.Method = req.Method
	result.Scheme = strings.ToLower(req.URL.Scheme)
	result.Protocol = req.Proto
	result.Path = req.URL.Path
	result.RawPath = req.URL.EscapedPath()
	result.PathSegments = decodedPathSegments(req.URL)
	result.PathParameters, result.Path, result.RawPath, result.PathSegments = collectPathParameters(req.URL, collector, limits, &result.ParseErrors)
	authority := req.URL.Host
	if authority == "" {
		authority = req.Host
	}
	result.Host, result.Port = splitHTTPAuthority(authority)
	result.Body.SizeBytes = int64(len(body))
	result.Limits.BodyBytes = int64(len(body))

	result.Query = collectURLValues("query", req.URL.RawQuery, collector, &result.ParseErrors)
	result.Headers = collectHTTPHeaders("header", rawHeaders, collector)
	result.Cookies = collectHTTPCookies(rawHeaders.Values("Cookie"), collector, &result.ParseErrors)
	result.Trailers = collectHTTPHeaders("trailer", textproto.MIMEHeader(req.Trailer), collector)
	parseHTTPBody(ctx, body, rawHeaders, collector, limits, &result)
	if err := ctx.Err(); err != nil {
		return result, err
	}

	if collector.truncated {
		result.ParseErrors = append(result.ParseErrors, httpParseError{
			Location: "request",
			Code:     "parameter_limit_exceeded",
			Message:  fmt.Sprintf("parameter inventory stopped at the %d-parameter limit", limits.parameters),
		})
	}
	result.ParameterNames = collector.sortedNames()
	result.VersionLikeParameters = sortedParameterSignals(collector.versions)
	result.AuthenticationParameters = sortedParameterSignals(collector.authentication)
	result.Limits.ParametersObserved = collector.observed
	result.Limits.ParametersEmitted = collector.emitted
	result.Limits.ParameterLimitReached = collector.truncated
	result.Limits.ValuesTruncated = collector.valuesTruncated
	return result, nil
}

func newHTTPAnalysisResult(limits httpAnalyzeLimits, requestBytes int) httpAnalysisResult {
	return httpAnalysisResult{
		PathSegments:             []string{},
		PathParameters:           []httpParameter{},
		Query:                    []httpParameter{},
		Headers:                  []httpHeader{},
		Cookies:                  []httpCookie{},
		Trailers:                 []httpHeader{},
		ParameterNames:           []string{},
		VersionLikeParameters:    []httpParameterSignal{},
		AuthenticationParameters: []httpParameterSignal{},
		ParseErrors:              []httpParseError{},
		Body: httpBodyAnalysis{
			ContentTypeParameters: []httpNamedValue{},
			Form:                  []httpParameter{},
			JSON:                  []httpParameter{},
			MultipartFields:       []httpParameter{},
			MultipartStructured:   []httpParameter{},
			MultipartFiles:        []httpMultipartFile{},
		},
		Limits: httpAnalysisStats{
			MaxRequestBytes:   limits.requestBytes,
			MaxBodyBytes:      limits.bodyBytes,
			MaxParameters:     limits.parameters,
			MaxJSONDepth:      limits.jsonDepth,
			MaxMultipartDepth: limits.multipartDepth,
			MaxValueBytes:     limits.valueBytes,
			RequestBytes:      int64(requestBytes),
		},
	}
}

func readHTTPHeaderBlock(raw string) (textproto.MIMEHeader, error) {
	reader := textproto.NewReader(bufio.NewReader(strings.NewReader(raw)))
	if _, err := reader.ReadLine(); err != nil {
		return nil, err
	}
	return reader.ReadMIMEHeader()
}

func appendHTTPFramingErrors(headers textproto.MIMEHeader, parseErrors *[]httpParseError) {
	contentLengths := headers.Values("Content-Length")
	transferEncodings := headers.Values("Transfer-Encoding")
	if len(contentLengths) > 0 && len(transferEncodings) > 0 {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: "header",
			Code:     "ambiguous_message_framing",
			Message:  "request contains both Content-Length and Transfer-Encoding headers",
		})
	}
	if len(contentLengths) > 1 {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: "header.content-length",
			Code:     "duplicate_content_length",
			Message:  "request contains multiple Content-Length header fields",
		})
	}
	if len(headers.Values("Trailer")) > 0 && !headerTokenPresent(transferEncodings, "chunked") {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: "header.trailer",
			Code:     "trailer_without_chunked_encoding",
			Message:  "Trailer header is present without chunked transfer encoding",
		})
	}
}

func headerTokenPresent(values []string, want string) bool {
	for _, value := range values {
		for {
			token, rest, more := strings.Cut(value, ",")
			if strings.EqualFold(strings.TrimSpace(token), want) {
				return true
			}
			if !more {
				break
			}
			value = rest
		}
	}
	return false
}

func collectURLValues(location, raw string, collector *parameterCollector, parseErrors *[]httpParseError) []httpParameter {
	return collectURLValuesAt(location, raw, location, collector, parseErrors)
}

func collectURLValuesAt(location, raw, basePath string, collector *parameterCollector, parseErrors *[]httpParseError) []httpParameter {
	out := []httpParameter{}
	if raw == "" || collector.stopped() {
		return out
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: location,
			Code:     "invalid_url_encoding",
			Message:  "one or more URL-encoded parameters could not be parsed: " + safeURLParseMessage(err),
		})
	}
	names := sortedMapKeys(values)
	for _, name := range names {
		for index, value := range values[name] {
			path := basePath + "[" + strconv.Quote(name) + "][" + strconv.Itoa(index) + "]"
			parameter, ok := collector.add(location, name, path, value, "string", false, true)
			if !ok {
				return out
			}
			out = append(out, parameter)
		}
	}
	return out
}

func collectHTTPHeaders(location string, headers textproto.MIMEHeader, collector *parameterCollector) []httpHeader {
	out := []httpHeader{}
	if len(headers) == 0 || collector.stopped() {
		return out
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, textproto.CanonicalMIMEHeaderKey(name))
	}
	sort.Slice(names, func(i, j int) bool {
		left, right := strings.ToLower(names[i]), strings.ToLower(names[j])
		if left == right {
			return names[i] < names[j]
		}
		return left < right
	})
	for _, name := range names {
		values := headers.Values(name)
		baseSensitive := sensitiveHeaderName(name)
		field := httpHeader{Name: name, Values: []string{}, Sensitive: baseSensitive}
		if len(values) == 0 {
			path := location + "[" + strconv.Quote(name) + "]"
			if !collector.observeName(location, name, path) {
				return out
			}
			out = append(out, field)
			continue
		}
		for index, value := range values {
			path := location + "[" + strconv.Quote(name) + "][" + strconv.Itoa(index) + "]"
			valueSensitive := baseSensitive
			if strings.EqualFold(name, "Content-Type") {
				mimeSensitive, mimeErr := mimeValueSensitivity(value)
				valueSensitive = valueSensitive || mimeSensitive || mimeErr != nil
			}
			parameter, ok := collector.add(location, name, path, value, "string", valueSensitive, true)
			if !ok {
				if len(field.Values) > 0 {
					out = append(out, field)
				}
				return out
			}
			field.Values = append(field.Values, parameter.Value.(string))
			field.Sensitive = field.Sensitive || parameter.Sensitive
			field.Redacted = field.Redacted || parameter.Redacted
			field.ValueTruncated = field.ValueTruncated || parameter.ValueTruncated
		}
		out = append(out, field)
	}
	return out
}

func collectHTTPCookies(lines []string, collector *parameterCollector, parseErrors *[]httpParseError) []httpCookie {
	out := []httpCookie{}
	cookieIndex := 0
	for lineIndex, line := range lines {
		remaining := textproto.TrimString(line)
		for partIndex := 0; ; partIndex++ {
			if collector.stopped() {
				return out
			}
			part, rest, more := strings.Cut(remaining, ";")
			part = textproto.TrimString(part)
			if part != "" {
				request := &http.Request{Header: http.Header{"Cookie": []string{part}}}
				cookies := request.Cookies()
				if len(cookies) != 1 || cookies[0] == nil {
					if !collector.reject() {
						return out
					}
					*parseErrors = append(*parseErrors, httpParseError{
						Location: fmt.Sprintf("header.cookie[%d][%d]", lineIndex, partIndex),
						Code:     "invalid_cookie",
						Message:  "Cookie header segment could not be parsed",
					})
				} else {
					cookie := cookies[0]
					path := "cookie[" + strconv.Quote(cookie.Name) + "][" + strconv.Itoa(cookieIndex) + "]"
					parameter, ok := collector.add("cookie", cookie.Name, path, cookie.Value, "string", true, true)
					if !ok {
						return out
					}
					out = append(out, httpCookie{
						Name:           cookie.Name,
						Value:          parameter.Value.(string),
						Sensitive:      true,
						Redacted:       parameter.Redacted,
						ValueTruncated: parameter.ValueTruncated,
					})
					cookieIndex++
				}
			}
			if !more {
				break
			}
			remaining = rest
		}
	}
	return out
}

func parseHTTPBody(ctx context.Context, body []byte, headers textproto.MIMEHeader, collector *parameterCollector, limits httpAnalyzeLimits, result *httpAnalysisResult) {
	contentTypes := headers.Values("Content-Type")
	if len(contentTypes) == 0 {
		return
	}
	if len(contentTypes) > 1 {
		result.ParseErrors = append(result.ParseErrors, httpParseError{
			Location: "body.content_type",
			Code:     "multiple_content_types",
			Message:  "multiple Content-Type header values make body interpretation ambiguous; the first value was used",
		})
	}
	rawContentType, contentTypeTruncated := boundedString(contentTypes[0], limits.valueBytes)
	contentTypeSensitive, contentTypeErr := mimeValueSensitivity(contentTypes[0])
	result.Body.ContentTypeSensitive = contentTypeSensitive || contentTypeErr != nil
	if result.Body.ContentTypeSensitive && !collector.includeSensitive {
		result.Body.ContentType = "[REDACTED]"
		result.Body.ContentTypeRedacted = true
	} else {
		result.Body.ContentType = rawContentType
		result.Body.ContentTypeTruncated = contentTypeTruncated
	}
	mediaType, parameters, err := mime.ParseMediaType(contentTypes[0])
	if err != nil {
		result.ParseErrors = append(result.ParseErrors, httpParseError{
			Location: "body.content_type",
			Code:     "invalid_content_type",
			Message:  "Content-Type could not be parsed",
		})
		return
	}
	mediaType = strings.ToLower(mediaType)
	result.Body.MediaType = mediaType
	if !collector.stopped() {
		for _, name := range sortedMapKeys(parameters) {
			path := "body.content_type.parameters[" + strconv.Quote(name) + "]"
			parameter, ok := collector.add("content_type", name, path, parameters[name], "string", false, true)
			if !ok {
				break
			}
			result.Body.ContentTypeParameters = append(result.Body.ContentTypeParameters, httpNamedValue{
				Name:           name,
				Value:          parameter.Value.(string),
				Sensitive:      parameter.Sensitive,
				Redacted:       parameter.Redacted,
				ValueTruncated: parameter.ValueTruncated,
			})
		}
	}
	if len(body) == 0 || collector.stopped() || ctx.Err() != nil {
		return
	}
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		result.Body.Form = collectURLValues("form", string(body), collector, &result.ParseErrors)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		parseJSONBodyAt(body, collector, limits.jsonDepth, "json", "body.json", "$", "", false, &result.Body.JSON, &result.ParseErrors)
	case mediaType == "multipart/form-data":
		boundary := parameters["boundary"]
		if boundary == "" {
			result.ParseErrors = append(result.ParseErrors, httpParseError{
				Location: "body.multipart",
				Code:     "missing_multipart_boundary",
				Message:  "multipart/form-data body has no boundary parameter",
			})
			return
		}
		parseMultipartBody(body, boundary, collector, limits, &result.Body, &result.ParseErrors)
	}
}

func parseJSONBodyAt(body []byte, collector *parameterCollector, maxDepth int, location, errorLocation, basePath, rootName string, inheritedSensitive bool, out *[]httpParameter, parseErrors *[]httpParseError) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: errorLocation,
			Code:     "invalid_json",
			Message:  safeJSONParseMessage(err),
		})
		return
	}
	depthExceeded := false
	if err := walkJSONToken(decoder, first, location, basePath, rootName, inheritedSensitive, false, 0, maxDepth, collector, out, parseErrors, &depthExceeded); err != nil {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: errorLocation,
			Code:     "invalid_json",
			Message:  safeJSONParseMessage(err),
		})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: errorLocation,
			Code:     "multiple_json_values",
			Message:  "JSON body contains data after the first top-level value",
		})
		return
	}
	if depthExceeded {
		*parseErrors = append(*parseErrors, httpParseError{
			Location: errorLocation,
			Code:     "json_depth_limit_exceeded",
			Message:  fmt.Sprintf("JSON traversal stopped at the maximum depth of %d", maxDepth),
		})
	}
}

func walkJSONToken(decoder *json.Decoder, token json.Token, location, path, name string, inheritedSensitive, observe bool, depth, maxDepth int, collector *parameterCollector, out *[]httpParameter, parseErrors *[]httpParseError, depthExceeded *bool) error {
	withinDepth := depth <= maxDepth
	if !withinDepth {
		*depthExceeded = true
		collector.observeOmitted()
	}
	sensitive := inheritedSensitive || sensitiveParameterName(name)
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		if withinDepth && !collector.stopped() {
			parameter, ok := collector.add(location, name, path, token, jsonValueType(token), sensitive, true)
			if ok {
				*out = append(*out, parameter)
			}
		}
		return nil
	}
	switch delimiter {
	case '{':
		return walkJSONObject(decoder, location, path, name, sensitive, observe, withinDepth, depth, maxDepth, collector, out, parseErrors, depthExceeded)
	case '[':
		return walkJSONArray(decoder, location, path, name, sensitive, observe, withinDepth, depth, maxDepth, collector, out, parseErrors, depthExceeded)
	default:
		return errors.New("unexpected closing delimiter")
	}
}

func walkJSONObject(decoder *json.Decoder, location, path, name string, sensitive, observe, withinDepth bool, depth, maxDepth int, collector *parameterCollector, out *[]httpParameter, parseErrors *[]httpParseError, depthExceeded *bool) error {
	next, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := next.(json.Delim); ok && delimiter == '}' {
		if withinDepth && !collector.stopped() {
			parameter, added := collector.add(location, name, path, map[string]any{}, "object", sensitive, true)
			if added {
				*out = append(*out, parameter)
			}
		}
		return nil
	}
	if withinDepth && observe && !collector.stopped() {
		collector.observeName(location, name, path)
	}
	var seen map[string]int
	if withinDepth && !collector.stopped() {
		seen = make(map[string]int)
	}
	for {
		key, ok := next.(string)
		if !ok {
			return errors.New("JSON object member name is not a string")
		}
		memberPath := jsonObjectPath(path, key)
		if seen != nil && !collector.stopped() {
			seen[key]++
			if seen[key] > 1 {
				memberPath += "#" + strconv.Itoa(seen[key])
				*parseErrors = append(*parseErrors, httpParseError{
					Location: memberPath,
					Code:     "duplicate_json_key",
					Message:  "JSON object contains a duplicate member name",
				})
			}
		}
		valueToken, err := decoder.Token()
		if err != nil {
			return err
		}
		if err := walkJSONToken(decoder, valueToken, location, memberPath, key, sensitive, true, depth+1, maxDepth, collector, out, parseErrors, depthExceeded); err != nil {
			return err
		}
		next, err = decoder.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := next.(json.Delim); ok && delimiter == '}' {
			return nil
		}
	}
}

func walkJSONArray(decoder *json.Decoder, location, path, name string, sensitive, observe, withinDepth bool, depth, maxDepth int, collector *parameterCollector, out *[]httpParameter, parseErrors *[]httpParseError, depthExceeded *bool) error {
	next, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := next.(json.Delim); ok && delimiter == ']' {
		if withinDepth && !collector.stopped() {
			parameter, added := collector.add(location, name, path, []any{}, "array", sensitive, true)
			if added {
				*out = append(*out, parameter)
			}
		}
		return nil
	}
	if withinDepth && observe && !collector.stopped() {
		collector.observeName(location, name, path)
	}
	for index := 0; ; index++ {
		itemPath := path + "[" + strconv.Itoa(index) + "]"
		if err := walkJSONToken(decoder, next, location, itemPath, name, sensitive, true, depth+1, maxDepth, collector, out, parseErrors, depthExceeded); err != nil {
			return err
		}
		next, err = decoder.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := next.(json.Delim); ok && delimiter == ']' {
			return nil
		}
	}
}

func parseMultipartBody(body []byte, boundary string, collector *parameterCollector, limits httpAnalyzeLimits, analysis *httpBodyAnalysis, parseErrors *[]httpParseError) {
	parseMultipartBodyAt(body, boundary, collector, limits, analysis, parseErrors, 0, "", "", false)
}

func parseMultipartBodyAt(body []byte, boundary string, collector *parameterCollector, limits httpAnalyzeLimits, analysis *httpBodyAnalysis, parseErrors *[]httpParseError, depth int, parentName, parentPath string, nested bool) {
	if depth > limits.multipartDepth {
		*parseErrors = append(*parseErrors, httpParseError{Location: parentPath, Code: "multipart_depth_limit_exceeded", Message: fmt.Sprintf("nested multipart exceeds the maximum depth of %d", limits.multipartDepth)})
		return
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for partIndex := 0; ; partIndex++ {
		if collector.stopped() {
			return
		}
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			*parseErrors = append(*parseErrors, httpParseError{
				Location: "body.multipart",
				Code:     "invalid_multipart",
				Message:  "multipart part headers or boundaries could not be parsed",
			})
			return
		}
		dispositionType, dispositionParameters, dispositionErr := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		name, hasName := dispositionParameters["name"]
		filename, hasFilename := dispositionParameters["filename"]
		path := "multipart.parts[" + strconv.Itoa(partIndex) + "]"
		if nested {
			path = parentPath + ".parts[" + strconv.Itoa(partIndex) + "]"
		}
		if !nested && hasName {
			path = "multipart[" + strconv.Quote(name) + "][" + strconv.Itoa(partIndex) + "]"
		}
		content, readErr := io.ReadAll(io.LimitReader(part, limits.bodyBytes+1))
		_ = part.Close()
		if readErr != nil {
			*parseErrors = append(*parseErrors, httpParseError{
				Location: path,
				Code:     "multipart_part_read_failed",
				Message:  "multipart part content could not be read",
			})
			return
		}
		if int64(len(content)) > limits.bodyBytes {
			*parseErrors = append(*parseErrors, httpParseError{
				Location: path,
				Code:     "multipart_part_too_large",
				Message:  fmt.Sprintf("multipart part exceeds the %d-byte body limit", limits.bodyBytes),
			})
			return
		}
		if dispositionErr != nil {
			if !collector.reject() {
				return
			}
			*parseErrors = append(*parseErrors, httpParseError{
				Location: path,
				Code:     "invalid_multipart_content_disposition",
				Message:  "multipart part Content-Disposition could not be parsed",
			})
			continue
		}
		validDisposition := strings.EqualFold(dispositionType, "form-data") || nested && (strings.EqualFold(dispositionType, "attachment") || strings.EqualFold(dispositionType, "inline"))
		if !validDisposition {
			if name != "" {
				if !collector.observeName("multipart_part", name, path) {
					return
				}
			} else if !collector.reject() {
				return
			}
			*parseErrors = append(*parseErrors, httpParseError{
				Location: path,
				Code:     "invalid_multipart_disposition_type",
				Message:  "multipart/form-data part does not use a form-data Content-Disposition",
			})
			continue
		}
		if nested && (!hasName || name == "") {
			name = parentName
			hasName = name != ""
		}
		if !hasName || name == "" {
			if !collector.reject() {
				return
			}
			*parseErrors = append(*parseErrors, httpParseError{
				Location: path,
				Code:     "missing_multipart_name",
				Message:  "multipart/form-data part has no non-empty name parameter",
			})
			continue
		}

		partContentType := part.Header.Get("Content-Type")
		contentType, contentTypeTruncated := boundedString(partContentType, limits.valueBytes)
		contentTypeSensitive := false
		contentTypeRedacted := false
		partMediaType := ""
		var partContentTypeParameters map[string]string
		var contentTypeErr error
		if partContentType != "" {
			partMediaType, partContentTypeParameters, contentTypeErr = mime.ParseMediaType(partContentType)
			partMediaType = strings.ToLower(partMediaType)
			if contentTypeErr != nil {
				contentTypeSensitive = true
			} else {
				for parameterName := range partContentTypeParameters {
					contentTypeSensitive = contentTypeSensitive || sensitiveParameterName(parameterName)
				}
			}
		}

		if !hasFilename {
			structuredContent := partMediaType != "" && partMediaType != "text/plain"
			value := any(string(content))
			valueType := "string"
			if structuredContent {
				value = "[STRUCTURED " + partMediaType + "]"
				valueType = "structured"
			}
			parameter, ok := collector.add("multipart_field", name, path, value, valueType, contentTypeSensitive, true)
			if !ok {
				return
			}
			analysis.MultipartFields = append(analysis.MultipartFields, parameter)
			if contentTypeErr != nil {
				*parseErrors = append(*parseErrors, httpParseError{
					Location: path + ".content_type",
					Code:     "invalid_multipart_content_type",
					Message:  "multipart part Content-Type could not be parsed; the field value was redacted by default",
				})
			} else if structuredContent && !collector.stopped() {
				sensitive := contentTypeSensitive || sensitiveParameterName(name)
				switch {
				case partMediaType == "application/json" || strings.HasSuffix(partMediaType, "+json"):
					parseJSONBodyAt(content, collector, limits.jsonDepth, "multipart_json", path, path, name, sensitive, &analysis.MultipartStructured, parseErrors)
				case partMediaType == "application/x-www-form-urlencoded":
					analysis.MultipartStructured = append(analysis.MultipartStructured, collectURLValuesAt("multipart_form", string(content), path, collector, parseErrors)...)
				case strings.HasPrefix(partMediaType, "multipart/"):
					boundary := partContentTypeParameters["boundary"]
					if boundary == "" {
						*parseErrors = append(*parseErrors, httpParseError{Location: path, Code: "missing_nested_multipart_boundary", Message: "nested multipart field has no boundary parameter"})
					} else {
						parseMultipartBodyAt(content, boundary, collector, limits, analysis, parseErrors, depth+1, name, path, true)
					}
				default:
					*parseErrors = append(*parseErrors, httpParseError{
						Location: path,
						Code:     "unsupported_structured_multipart_field",
						Message:  "multipart field uses a structured Content-Type that is not parsed recursively",
					})
				}
			}
			continue
		}
		sensitive := sensitiveParameterName(name)
		parameter, ok := collector.add("multipart_file", name, path, filename, "file", sensitive, true)
		if !ok {
			return
		}
		safeFilename, _ := parameter.Value.(string)
		if partContentType != "" {
			if contentTypeErr != nil {
				*parseErrors = append(*parseErrors, httpParseError{
					Location: path + ".content_type",
					Code:     "invalid_multipart_content_type",
					Message:  "multipart part Content-Type could not be parsed",
				})
			}
			if contentTypeSensitive && !collector.includeSensitive {
				contentType = "[REDACTED]"
				contentTypeRedacted = true
				contentTypeTruncated = false
			}
		}
		if contentTypeTruncated {
			collector.valuesTruncated++
		}
		analysis.MultipartFiles = append(analysis.MultipartFiles, httpMultipartFile{
			Name:                 name,
			Path:                 path,
			Filename:             safeFilename,
			ContentType:          contentType,
			ContentTypeSensitive: contentTypeSensitive,
			ContentTypeRedacted:  contentTypeRedacted,
			ContentTypeTruncated: contentTypeTruncated,
			SizeBytes:            int64(len(content)),
			Sensitive:            parameter.Sensitive,
			FilenameRedacted:     parameter.Redacted,
			FilenameTruncated:    parameter.ValueTruncated,
		})
	}
}

func (c *parameterCollector) add(location, name, path string, value any, valueType string, sensitive, hasValue bool) (httpParameter, bool) {
	if !c.reserve(true) {
		return httpParameter{}, false
	}
	sensitive = sensitive || sensitiveParameterName(name) || location == "cookie"
	parameter := httpParameter{
		Location:  location,
		Name:      name,
		Path:      path,
		Value:     value,
		ValueType: valueType,
		Sensitive: sensitive,
	}
	if hasValue {
		if sensitive && !c.includeSensitive {
			parameter.Value = "[REDACTED]"
			parameter.Redacted = true
		} else if stringValue, ok := value.(string); ok {
			parameter.Value, parameter.ValueTruncated = boundedString(stringValue, c.maxValueBytes)
			if parameter.ValueTruncated {
				c.valuesTruncated++
			}
		} else if numberValue, ok := value.(json.Number); ok {
			bounded, truncated := boundedString(numberValue.String(), c.maxValueBytes)
			if truncated {
				parameter.Value = bounded
				parameter.ValueTruncated = true
				c.valuesTruncated++
			}
		}
	} else {
		parameter.Value = nil
	}
	if name != "" {
		c.names[name] = struct{}{}
	}
	c.recordSignals(location, name, path, value, hasValue)
	return parameter, true
}

func (c *parameterCollector) observeName(location, name, path string) bool {
	if !c.reserve(true) {
		return false
	}
	if name != "" {
		c.names[name] = struct{}{}
		c.recordSignals(location, name, path, nil, false)
	}
	return true
}

func (c *parameterCollector) observeOmitted() bool {
	return c.reserve(false)
}

func (c *parameterCollector) reject() bool {
	return c.reserve(false)
}

func (c *parameterCollector) reserve(emitted bool) bool {
	if c == nil || c.truncated {
		return false
	}
	c.observed++
	if c.observed > c.max {
		c.truncated = true
		return false
	}
	if emitted {
		c.emitted++
	}
	return true
}

func (c *parameterCollector) recordSignals(location, name, path string, value any, hasValue bool) {
	versionReasons := []string{}
	if isVersionParameterName(name) {
		versionReasons = append(versionReasons, "name")
	}
	if hasValue && isVersionLikeValue(value) {
		versionReasons = append(versionReasons, "value")
	}
	if len(versionReasons) > 0 {
		c.versions = append(c.versions, httpParameterSignal{Name: name, Location: location, Path: path, Reasons: versionReasons})
	}
	authReasons := authenticationReasons(name, location)
	if len(authReasons) > 0 {
		c.authentication = append(c.authentication, httpParameterSignal{Name: name, Location: location, Path: path, Reasons: authReasons})
	}
}
func (c *parameterCollector) stopped() bool {
	return c == nil || c.truncated
}

func (c *parameterCollector) sortedNames() []string {
	out := make([]string, 0, len(c.names))
	for name := range c.names {
		out = append(out, name)
	}
	sort.SliceStable(out, func(i, j int) bool {
		left, right := strings.ToLower(out[i]), strings.ToLower(out[j])
		if left == right {
			return out[i] < out[j]
		}
		return left < right
	})
	return out
}

func sortedParameterSignals(signals []httpParameterSignal) []httpParameterSignal {
	out := append([]httpParameterSignal(nil), signals...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func decodedPathSegments(parsed *url.URL) []string {
	if parsed == nil {
		return []string{}
	}
	escaped := parsed.EscapedPath()
	if escaped == "" || escaped == "/" {
		return []string{}
	}
	if strings.HasPrefix(escaped, "/") {
		escaped = escaped[1:]
	}
	rawSegments := strings.Split(escaped, "/")
	segments := make([]string, 0, len(rawSegments))
	for _, segment := range rawSegments {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			decoded = segment
		}
		segments = append(segments, decoded)
	}
	return segments
}

func collectPathParameters(parsed *url.URL, collector *parameterCollector, limits httpAnalyzeLimits, parseErrors *[]httpParseError) ([]httpParameter, string, string, []string) {
	if parsed == nil {
		return []httpParameter{}, "", "", []string{}
	}
	originalPath, originalRaw := parsed.Path, parsed.EscapedPath()
	segments := decodedPathSegments(parsed)
	out := make([]httpParameter, 0, len(segments))
	safeSegments := make([]string, 0, len(segments))
	changed := false
	previousName := ""
	for index, segment := range segments {
		if collector.stopped() {
			safeSegments = append(safeSegments, "[OMITTED]")
			changed = true
			continue
		}
		parts := strings.Split(segment, ";")
		base := parts[0]
		name := "path_segment_" + strconv.Itoa(index)
		sensitive := sensitiveParameterName(previousName)
		if key, _, ok := strings.Cut(base, "="); ok && sensitiveParameterName(key) {
			name, sensitive = key, true
		}
		parameter, ok := collector.add("path", name, "path["+strconv.Itoa(index)+"]", base, "string", sensitive, true)
		if !ok {
			safeSegments = append(safeSegments, "[OMITTED]")
			changed = true
			continue
		}
		out = append(out, parameter)
		safeBase, _ := parameter.Value.(string)
		changed = changed || parameter.Redacted || parameter.ValueTruncated
		safeParts := []string{safeBase}
		if !sensitive && sensitiveParameterName(base) {
			previousName = base
		} else {
			previousName = ""
		}
		for matrixIndex, matrix := range parts[1:] {
			key, value, hasValue := strings.Cut(matrix, "=")
			if !hasValue {
				key, value = matrix, ""
			}
			matrixPath := "path[" + strconv.Itoa(index) + "].matrix[" + strconv.Quote(key) + "][" + strconv.Itoa(matrixIndex) + "]"
			matrixParameter, added := collector.add("path_matrix", key, matrixPath, value, "string", false, true)
			if !added {
				safeParts = append(safeParts, "[OMITTED]")
				changed = true
				continue
			}
			out = append(out, matrixParameter)
			safeValue, _ := matrixParameter.Value.(string)
			changed = changed || matrixParameter.Redacted || matrixParameter.ValueTruncated
			if hasValue {
				safeParts = append(safeParts, key+"="+safeValue)
			} else {
				safeParts = append(safeParts, key)
			}
		}
		safeSegments = append(safeSegments, strings.Join(safeParts, ";"))
	}
	if !changed {
		return out, originalPath, originalRaw, segments
	}
	safePath := strings.Join(safeSegments, "/")
	if strings.HasPrefix(originalPath, "/") {
		safePath = "/" + safePath
	}
	if strings.HasSuffix(originalPath, "/") && !strings.HasSuffix(safePath, "/") {
		safePath += "/"
	}
	boundedPath, truncated := boundedString(safePath, limits.valueBytes*16)
	if truncated {
		*parseErrors = append(*parseErrors, httpParseError{Location: "path", Code: "path_output_truncated", Message: "redacted path output exceeded its bounded display limit"})
	}
	safeURL := &url.URL{Path: boundedPath}
	return out, boundedPath, safeURL.EscapedPath(), safeSegments
}

func splitHTTPAuthority(authority string) (string, string) {
	parsed := &url.URL{Host: strings.TrimSpace(authority)}
	return parsed.Hostname(), parsed.Port()
}

func sortedMapKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func boundedString(value string, maxBytes int) (string, bool) {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value, false
	}
	value = value[:maxBytes]
	for !utf8.ValidString(value) && len(value) > 0 {
		value = value[:len(value)-1]
	}
	return value, true
}

func jsonValueType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "boolean"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	default:
		return "unknown"
	}
}

func jsonObjectPath(parent, name string) string {
	if isSimpleJSONIdentifier(name) {
		return parent + "." + name
	}
	return parent + "[" + strconv.Quote(name) + "]"
}

func isSimpleJSONIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		if index == 0 {
			if r != '_' && !unicode.IsLetter(r) {
				return false
			}
			continue
		}
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func identifierTokens(value string) []string {
	runes := []rune(strings.TrimSpace(value))
	var tokens []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			tokens = append(tokens, strings.ToLower(string(current)))
			current = current[:0]
		}
	}
	for index, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(current) > 0 && unicode.IsUpper(r) {
			previous := runes[index-1]
			nextLower := index+1 < len(runes) && unicode.IsLower(runes[index+1])
			if unicode.IsLower(previous) || unicode.IsDigit(previous) || (unicode.IsUpper(previous) && nextLower) {
				flush()
			}
		}
		current = append(current, r)
	}
	flush()
	return tokens
}

func sensitiveParameterName(name string) bool {
	tokens := identifierTokens(name)
	for _, token := range tokens {
		switch token {
		case "password", "passwd", "pwd", "passphrase", "secret", "token", "jwt", "bearer", "auth", "authorization", "credential", "credentials", "session", "cookie", "csrf", "xsrf", "otp", "signature":
			return true
		}
	}
	compact := strings.Join(tokens, "")
	switch compact {
	case "key", "apikey", "accesskey", "privatekey", "clientsecret", "clientassertion", "sessionid", "jsessionid", "phpsessid", "auth", "authorization", "proxyauthorization", "sid", "sig":
		return true
	}
	for _, suffix := range []string{"apikey", "accesskey", "privatekey", "secretkey", "clientsecret", "clientassertion", "sessionid", "authtoken", "accesstoken", "idtoken"} {
		if strings.HasSuffix(compact, suffix) {
			return true
		}
	}
	return false
}

func sensitiveHeaderName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token":
		return true
	default:
		return sensitiveParameterName(name)
	}
}

func mimeValueSensitivity(value string) (bool, error) {
	_, parameters, err := mime.ParseMediaType(value)
	if err != nil {
		return false, err
	}
	for name := range parameters {
		if sensitiveParameterName(name) {
			return true, nil
		}
	}
	return false, nil
}

func authenticationReasons(name, location string) []string {
	reasons := []string{}
	if location == "cookie" {
		reasons = append(reasons, "cookie")
	}
	tokens := identifierTokens(name)
	compact := strings.Join(tokens, "")
	authName := false
	for _, token := range tokens {
		switch token {
		case "auth", "authentication", "authorization", "username", "login", "password", "passwd", "passphrase", "token", "jwt", "bearer", "session", "cookie", "credential", "credentials", "csrf", "xsrf", "otp", "mfa", "nonce", "signature":
			authName = true
		}
	}
	if !authName {
		switch compact {
		case "apikey", "accesskey", "clientid", "clientsecret", "clientassertion", "sessionid", "jsessionid", "phpsessid", "proxyauthorization", "sid", "sig":
			authName = true
		}
	}
	if !authName {
		for _, suffix := range []string{"apikey", "accesskey", "authtoken", "accesstoken", "idtoken", "sessionid", "clientsecret", "clientassertion"} {
			if strings.HasSuffix(compact, suffix) {
				authName = true
				break
			}
		}
	}
	if authName {
		reasons = append(reasons, "name")
	}
	return reasons
}

func isVersionParameterName(name string) bool {
	tokens := identifierTokens(name)
	for _, token := range tokens {
		if token == "version" || token == "ver" {
			return true
		}
	}
	compact := strings.Join(tokens, "")
	if compact == "v" || compact == "apiversion" || compact == "protocolversion" || compact == "schemaversion" {
		return true
	}
	if len(compact) > 1 && compact[0] == 'v' {
		for _, r := range compact[1:] {
			if !unicode.IsDigit(r) {
				return false
			}
		}
		return true
	}
	return false
}

func isVersionLikeValue(value any) bool {
	var text string
	switch typed := value.(type) {
	case string:
		text = typed
	case json.Number:
		text = typed.String()
	default:
		return false
	}
	return versionValuePattern.MatchString(strings.TrimSpace(text))
}

func safeURLParseMessage(err error) string {
	if err == nil {
		return "unknown URL decoding error"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "invalid semicolon"):
		return "semicolon separators are not accepted"
	case strings.Contains(lower, "invalid url escape"):
		return "invalid percent escape"
	default:
		return "URL decoder rejected the input"
	}
}

func safeJSONParseMessage(err error) string {
	if err == nil {
		return "JSON decoder rejected the input"
	}
	if errors.Is(err, io.EOF) {
		return "JSON body is empty"
	}
	var syntaxError *json.SyntaxError
	if errors.As(err, &syntaxError) {
		return fmt.Sprintf("invalid JSON syntax at byte offset %d", syntaxError.Offset)
	}
	var typeError *json.UnmarshalTypeError
	if errors.As(err, &typeError) {
		return fmt.Sprintf("invalid JSON value at byte offset %d", typeError.Offset)
	}
	return "JSON decoder rejected the input"
}

func classifyHTTPRequestError(err error) string {
	if err == nil {
		return "request parser rejected input"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "request is incomplete"
	case strings.Contains(lower, "missing required host"):
		return "required Host header is missing"
	case strings.Contains(lower, "malformed http request"):
		return "request line is malformed"
	case strings.Contains(lower, "malformed mime header"):
		return "header syntax is malformed"
	case strings.Contains(lower, "invalid url escape"):
		return "request target contains an invalid percent escape"
	case strings.Contains(lower, "invalid method"):
		return "HTTP method is invalid"
	case strings.Contains(lower, "unsupported protocol version"), strings.Contains(lower, "malformed http version"):
		return "HTTP protocol version is invalid"
	case strings.Contains(lower, "content-length"):
		return "Content-Length framing is invalid"
	case strings.Contains(lower, "transfer-encoding"):
		return "Transfer-Encoding framing is invalid"
	default:
		return "request parser rejected input"
	}
}

func classifyHTTPRequestBodyError(err error) string {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "request body framing is incomplete"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "trailer"), strings.Contains(lower, "mime header"):
		return "request trailers are malformed"
	case strings.Contains(lower, "chunk"):
		return "chunked request body framing is malformed"
	default:
		return "request body framing is malformed"
	}
}
