// Package contract inventories declarations in local API contracts without
// executing source code or contacting any service.
package contract

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const MaxInputBytes = 2 << 20
const maxEndpoints = 10000

var errTooManyEndpoints = errors.New("contract exceeds 10000 endpoint declarations")

type Format string

const (
	OpenAPI Format = "openapi"
	Swagger Format = "swagger"
	GraphQL Format = "graphql"
	Postman Format = "postman"
	WSDL    Format = "wsdl"
	JS      Format = "js"
)

type Parameter struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Type     string `json:"type"`
	Required bool   `json:"required"`
}

type Operation struct {
	Name       string      `json:"name"`
	Kind       string      `json:"kind,omitempty"`
	Parameters []Parameter `json:"parameters,omitempty"`
}

type Endpoint struct {
	Method       string      `json:"method"`
	Path         string      `json:"path"`
	Base         string      `json:"base,omitempty"`
	Parameters   []Parameter `json:"parameters,omitempty"`
	ContentTypes []string    `json:"content_types,omitempty"`
	AuthHints    []string    `json:"auth_hints,omitempty"`
	Operations   []Operation `json:"operations,omitempty"`
	Source       Format      `json:"source"`
}

// Parse auto-detects structured documents. JavaScript uses explicit format
// selection. A location is an optional declared GraphQL transport URL;
// it is never requested. An unspecified transport is reported with no base.
func Parse(input []byte, format Format, location string) ([]Endpoint, error) {
	if len(input) > MaxInputBytes {
		return nil, errors.New("contract exceeds 2 MiB")
	}
	if format == "" && bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(input, []byte{0xef, 0xbb, 0xbf})), []byte("<")) {
		format = WSDL
	}
	var endpoints []Endpoint
	var err error
	switch format {
	case JS:
		endpoints, err = parseJS(string(input))
	case WSDL:
		endpoints, err = parseWSDL(input)
	case "", OpenAPI, Swagger, GraphQL, Postman:
		var doc map[string]any
		decoder := yaml.NewDecoder(bytes.NewReader(input))
		if decoder.Decode(&doc) != nil {
			return nil, errors.New("invalid JSON or YAML contract")
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return nil, errors.New("expected one JSON or YAML document")
		}
		detected := detect(doc)
		if detected == "" || (format != "" && format != detected) {
			return nil, errors.New("unrecognized or mismatched contract format")
		}
		format = detected
		switch format {
		case OpenAPI, Swagger:
			endpoints, err = parseOpenAPI(doc, format)
		case GraphQL:
			endpoints = parseGraphQL(doc, location)
		case Postman:
			endpoints = parsePostman(doc)
		}
	default:
		return nil, errors.New("unsupported contract format")
	}
	if err != nil {
		return nil, err
	}
	if len(endpoints) > maxEndpoints {
		return nil, errTooManyEndpoints
	}
	return normalize(endpoints, format), nil
}

func detect(doc map[string]any) Format {
	switch {
	case strings.HasPrefix(str(doc["openapi"]), "3."):
		return OpenAPI
	case str(doc["swagger"]) == "2.0":
		return Swagger
	case graphSchema(doc) != nil:
		return GraphQL
	case strings.Contains(str(obj(doc["info"])["schema"]), "/v2."):
		return Postman
	}
	return ""
}

type endpointKey struct{ base, method, path string }

func normalize(in []Endpoint, format Format) []Endpoint {
	out := make([]Endpoint, 0)
	seen := map[endpointKey]int{}
	for _, ep := range in {
		ep.Method = strings.ToUpper(ep.Method)
		if !method(ep.Method) || ep.Path == "" {
			continue
		}
		ep.Source = format
		ep.Parameters = slices.Clone(ep.Parameters)
		ep.ContentTypes = slices.Clone(ep.ContentTypes)
		ep.AuthHints = slices.Clone(ep.AuthHints)
		ep.Operations = slices.Clone(ep.Operations)
		for _, m := range pathParam.FindAllStringSubmatch(ep.Path, -1) {
			name := m[1] + m[2]
			if !slices.ContainsFunc(ep.Parameters, func(p Parameter) bool {
				return p.Location == "path" && p.Name == name
			}) {
				ep.Parameters = append(ep.Parameters, Parameter{name, "path", "string", true})
			}
		}
		key := endpointKey{ep.Base, ep.Method, ep.Path}
		if i, exists := seen[key]; exists {
			prior := &out[i]
			prior.Parameters = append(prior.Parameters, ep.Parameters...)
			prior.ContentTypes = append(prior.ContentTypes, ep.ContentTypes...)
			prior.AuthHints = append(prior.AuthHints, ep.AuthHints...)
			prior.Operations = append(prior.Operations, ep.Operations...)
			continue
		}
		seen[key] = len(out)
		out = append(out, ep)
	}
	for i := range out {
		ep := &out[i]
		slices.Sort(ep.ContentTypes)
		ep.ContentTypes = slices.Compact(ep.ContentTypes)
		slices.Sort(ep.AuthHints)
		ep.AuthHints = slices.Compact(ep.AuthHints)
		ep.Parameters = sortParams(ep.Parameters)
		slices.SortStableFunc(ep.Operations, func(a, b Operation) int {
			return strings.Compare(a.Kind+" "+a.Name, b.Kind+" "+b.Name)
		})
		ep.Operations = slices.CompactFunc(ep.Operations, func(a, b Operation) bool {
			return a.Kind == b.Kind && a.Name == b.Name
		})
		for j := range ep.Operations {
			ep.Operations[j].Parameters = sortParams(slices.Clone(ep.Operations[j].Parameters))
		}
	}
	slices.SortFunc(out, func(a, b Endpoint) int {
		if c := strings.Compare(a.Base, b.Base); c != 0 {
			return c
		}
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Method, b.Method)
	})
	return out
}

func sortParams(in []Parameter) []Parameter {
	slices.SortStableFunc(in, func(a, b Parameter) int {
		return strings.Compare(a.Location+" "+a.Name, b.Location+" "+b.Name)
	})
	return slices.CompactFunc(in, func(a, b Parameter) bool {
		return a.Location == b.Location && a.Name == b.Name
	})
}

var pathParam = regexp.MustCompile(`\{([A-Za-z_][\w.-]*)\}|(?:^|/):([A-Za-z_][\w.-]*)`)
var baseToken = regexp.MustCompile(`^\{\{[A-Za-z_][\w.-]*\}\}`)

func splitLocation(raw string) (base, path string, params []Parameter) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	if token := baseToken.FindString(raw); token != "" {
		base, raw = token, strings.TrimPrefix(raw, token)
	}
	head, _, _ := strings.Cut(raw, "#")
	head, query, _ := strings.Cut(head, "?")
	for _, pair := range strings.Split(query, "&") {
		key, _, _ := strings.Cut(pair, "=")
		if name, err := url.QueryUnescape(key); err == nil && name != "" {
			params = append(params, Parameter{name, "query", "string", false})
		}
	}
	if scheme, rest, ok := strings.Cut(head, "://"); base == "" && ok {
		if scheme != "https" && scheme != "http" {
			return "", "", nil
		}
		base, head = splitAuthority(scheme+"://", rest)
		if base == "" {
			return "", "", nil
		}
	} else if rest, ok := strings.CutPrefix(head, "//"); base == "" && ok {
		base, head = splitAuthority("//", rest)
		if base == "" {
			return "", "", nil
		}
	}
	if head == "" {
		head = "/"
	}
	return base, head, params
}

func splitAuthority(prefix, rest string) (base, path string) {
	host, tail, _ := strings.Cut(rest, "/")
	if _, withoutUser, ok := strings.Cut(host, "@"); ok {
		host = withoutUser
	}
	if host == "" {
		return "", ""
	}
	return prefix + host, "/" + tail
}

func method(value string) bool {
	switch strings.ToUpper(value) {
	case "GET", "HEAD", "POST", "PATCH", "PUT", "OPTIONS", "DELETE", "TRACE", "CONNECT":
		return true
	default:
		return false
	}
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func arr(v any) []any          { a, _ := v.([]any); return a }
func str(v any) string         { s, _ := v.(string); return s }
func flag(v any) bool          { b, _ := v.(bool); return b }
func keys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}
