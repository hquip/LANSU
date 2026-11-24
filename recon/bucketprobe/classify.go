package bucketprobe

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const maxSnippet = 32 << 10

type Classification string

const (
	PublicList     Classification = "public_list"
	PublicRead     Classification = "public_read"
	ACLPublic      Classification = "acl_public"
	PolicyReadable Classification = "policy_readable"
	Denied         Classification = "denied"
	Inconclusive   Classification = "inconclusive"
)

type ProbeResult struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	// A non-nil map is the complete header set of the captured request,
	// including an empty set. Response headers alone cannot prove anonymity.
	RequestHeaders map[string]string `json:"request_headers"`
}

type Evidence struct {
	Method         string         `json:"method"`
	URL            string         `json:"url"`
	Status         int            `json:"status"`
	Snippet        string         `json:"snippet"`
	Classification Classification `json:"classification"`
}

type Report struct {
	Provider        string           `json:"provider"`
	Style           string           `json:"style"`
	Classifications []Classification `json:"classifications"`
	Evidence        []Evidence       `json:"evidence"`
}

type bucketEndpoint struct {
	provider, style, name, path string
}

var providerHosts = []struct {
	provider string
	pattern  *regexp.Regexp
}{
	{"s3", regexp.MustCompile(`^(?:(.+)\.)?s3(?:[.-][a-z0-9-]+)*(?:\.amazonaws\.com(?:\.cn)?)$`)},
	{"oss", regexp.MustCompile(`^(?:(.+)\.)?oss(?:-[a-z0-9-]+)?\.aliyuncs\.com$`)},
	{"cos", regexp.MustCompile(`^(?:(.+)\.)?cos(?:\.[a-z0-9-]+)?\.myqcloud\.com$`)},
}

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, errors.New("invalid HTTP(S) URL")
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return nil, errors.New("invalid URL query")
	}
	return u, nil
}

func identifyBucket(u *url.URL) (bucketEndpoint, error) {
	host := strings.ToLower(u.Hostname())
	path := strings.TrimSuffix(u.Path, "/")
	for _, p := range providerHosts {
		m := p.pattern.FindStringSubmatch(host)
		if m == nil {
			continue
		}
		if m[1] != "" && path == "" {
			return bucketEndpoint{p.provider, "virtual_hosted", m[1], ""}, nil
		}
		if m[1] == "" && strings.HasPrefix(path, "/") && strings.Count(path, "/") == 1 && len(path) > 1 {
			return bucketEndpoint{p.provider, "path_style", path[1:], path}, nil
		}
		break
	}
	return bucketEndpoint{}, errors.New("expected an S3, OSS, or COS bucket base URL")
}

// Classify analyzes supplied captures only. It does not verify capture provenance.
func Classify(bucketURL string, results []ProbeResult) (Report, error) {
	base, err := parseURL(bucketURL)
	if err != nil {
		return Report{}, err
	}
	bucket, err := identifyBucket(base)
	if err != nil {
		return Report{}, err
	}
	report := Report{Provider: bucket.provider, Style: bucket.style, Evidence: []Evidence{}}
	for _, r := range results {
		u, err := parseURL(r.URL)
		if err != nil {
			return Report{}, err
		}
		method := strings.ToUpper(r.Method)
		if method != "GET" && method != "HEAD" {
			return Report{}, errors.New("only GET and HEAD captures are supported")
		}
		classification := Inconclusive
		root := u.Path == bucket.path || u.Path == bucket.path+"/"
		object := strings.HasPrefix(u.Path, bucket.path+"/") && !root && !slices.Contains(strings.Split(u.Path, "/"), "..")
		if u.Scheme == base.Scheme && strings.EqualFold(u.Host, base.Host) && (root || object) && anonymous(u, r.RequestHeaders) {
			classification = classifyResponse(bucket, root, method, u.Query(), r)
		}
		snippet := ""
		if object && method == "GET" && r.Body != "" {
			snippet = "[object response body omitted]"
		} else {
			snippet = redact(r.Body)
		}
		if len(snippet) > maxSnippet {
			snippet = strings.ToValidUTF8(snippet[:maxSnippet], "")
		}
		report.Evidence = append(report.Evidence, Evidence{method, evidenceURL(u), r.Status, snippet, classification})
		if !slices.Contains(report.Classifications, classification) {
			report.Classifications = append(report.Classifications, classification)
		}
	}
	if len(results) == 0 {
		report.Classifications = []Classification{Inconclusive}
	}
	return report, nil
}

func anonymous(u *url.URL, headers map[string]string) bool {
	if u.User != nil || headers == nil {
		return false
	}
	for key, value := range headers {
		switch strings.ToLower(key) {
		case "host":
			if !strings.EqualFold(value, u.Host) {
				return false
			}
		case "accept", "accept-encoding", "user-agent", "connection", "cache-control", "pragma", "range", "date":
		default:
			return false
		}
	}
	for key, values := range u.Query() {
		if len(values) != 1 || !safeQueryValue(key, values[0]) {
			return false
		}
	}
	return true
}

func safeQueryValue(key, value string) bool {
	switch key {
	case "acl", "policy":
		return value == ""
	case "list-type":
		return value == "2"
	case "max-keys":
		n, err := strconv.ParseUint(value, 10, 16)
		return err == nil && n <= 1000
	}
	return false
}

func header(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func classifyResponse(bucket bucketEndpoint, root bool, method string, query url.Values, r ProbeResult) Classification {
	if r.Status == 403 || r.Status == 404 {
		return Denied
	}
	if r.Status != 200 || strings.Contains(strings.ToLower(header(r.Headers, "Content-Type")), "html") {
		return Inconclusive
	}
	if !root && len(query) == 0 && (method == "GET" || method == "HEAD" && r.Body == "") {
		prefix := strings.ToLower(strings.TrimSpace(r.Body[:min(len(r.Body), 1024)]))
		if strings.HasPrefix(prefix, "<html") || strings.HasPrefix(prefix, "<!doctype html") {
			return Inconclusive
		}
		requestID := map[string]string{"s3": "X-Amz-Request-Id", "oss": "X-Oss-Request-Id", "cos": "X-Cos-Request-Id"}[bucket.provider]
		if n, err := strconv.ParseInt(header(r.Headers, "Content-Length"), 10, 64); err == nil && n >= 0 &&
			header(r.Headers, requestID) != "" && header(r.Headers, "ETag") != "" {
			return PublicRead
		}
	}
	if !root || method != "GET" {
		return Inconclusive
	}
	switch {
	case query.Has("acl") && len(query) == 1:
		var acl struct {
			XMLName xml.Name `xml:"AccessControlPolicy"`
			Grants  []struct {
				URI        string `xml:"Grantee>URI"`
				Permission string `xml:"Permission"`
			} `xml:"AccessControlList>Grant"`
		}
		if bucket.provider == "oss" {
			var oss struct {
				XMLName xml.Name `xml:"AccessControlPolicy"`
				Grant   string   `xml:"AccessControlList>Grant"`
			}
			if xml.Unmarshal([]byte(r.Body), &oss) == nil && (oss.Grant == "public-read" || oss.Grant == "public-read-write") {
				return ACLPublic
			}
		} else if xml.Unmarshal([]byte(r.Body), &acl) == nil {
			for _, grant := range acl.Grants {
				if (grant.URI == "http://acs.amazonaws.com/groups/global/AllUsers" ||
					(bucket.provider == "cos" && grant.URI == "http://cam.qcloud.com/groups/global/AllUsers")) &&
					slices.Contains([]string{"READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL"}, grant.Permission) {
					return ACLPublic
				}
			}
		}
	case query.Has("policy") && len(query) == 1:
		var policy struct {
			Statement []struct {
				Effect   string
				Action   json.RawMessage
				Resource json.RawMessage
			}
		}
		if json.Unmarshal([]byte(r.Body), &policy) == nil {
			for _, stmt := range policy.Statement {
				if (stmt.Effect == "Allow" || stmt.Effect == "Deny") && len(stmt.Action) > 0 && len(stmt.Resource) > 0 {
					return PolicyReadable
				}
			}
		}
	case !query.Has("acl") && !query.Has("policy"):
		if listingMetadata(r.Body, bucket.name) {
			return PublicList
		}
	}
	return Inconclusive
}

func listingMetadata(body, bucket string) bool {
	dec := xml.NewDecoder(strings.NewReader(body))
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		root, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if root.Name.Local != "ListBucketResult" {
			return false
		}
		break
	}
	var foundName, foundTruncated bool
	for !foundName || !foundTruncated {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch elem := token.(type) {
		case xml.StartElement:
			switch elem.Name.Local {
			case "Name":
				var name string
				if dec.DecodeElement(&name, &elem) != nil || name != bucket {
					return false
				}
				foundName = true
			case "IsTruncated":
				var flag bool
				if dec.DecodeElement(&flag, &elem) != nil {
					return false
				}
				foundTruncated = true
			default:
				if dec.Skip() != nil {
					return false
				}
			}
		case xml.EndElement:
			return false
		}
	}
	return true
}

var (
	namedSecret = regexp.MustCompile(`(?i)((?:secret|token|password)[[:alnum:]_-]*["']?\s*(?:[:=]|>)\s*)(?:"((?:\\.|[^"\\\r\n])*)"|'((?:\\.|[^'\\\r\n])*)'|([^\s"'<>;,}&]+))`)
	accessKey   = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	longSecret  = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
)

func mask(value string) string {
	runes := []rune(value)
	if len(runes) <= 4 {
		return "****"
	}
	return "****" + string(runes[len(runes)-4:])
}

func redact(raw string) string {
	out := namedSecret.ReplaceAllStringFunc(raw, func(match string) string {
		parts := namedSecret.FindStringSubmatch(match)
		switch {
		case parts[2] != "":
			return parts[1] + "\"" + mask(parts[2]) + "\""
		case parts[3] != "":
			return parts[1] + "'" + mask(parts[3]) + "'"
		case parts[4] != "":
			return parts[1] + mask(parts[4])
		default:
			return match
		}
	})
	return longSecret.ReplaceAllStringFunc(accessKey.ReplaceAllStringFunc(out, mask), mask)
}

func evidenceURL(u *url.URL) string {
	copy := *u
	copy.User, copy.Fragment, copy.RawFragment = nil, "", ""
	copy.Host = redact(u.Host)
	copy.Path, copy.RawPath = redact(u.Path), ""
	query := u.Query()
	redactedQuery := make(url.Values, len(query))
	for key, values := range query {
		for _, value := range values {
			if !safeQueryValue(key, value) {
				value = mask(value)
			}
			redactedQuery.Add(redact(key), value)
		}
	}
	copy.RawQuery = redactedQuery.Encode()
	return copy.String()
}
