package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const findingSignatureVersion = 1

// FindingSignatureInput is optional metadata about an observation, not proof of a root cause.
type FindingSignatureInput struct {
	Endpoint           string `json:"endpoint"`
	Method             string `json:"method"`
	ParamName          string `json:"param_name"`
	ParamLocation      string `json:"param_location"`
	AuthBoundary       string `json:"auth_boundary"`
	PayloadFingerprint string `json:"payload_fingerprint"`
}

type findingSignature struct {
	Endpoint, Method, Path, ParamLocation, ParamName, AuthBoundary, Key string
}

var (
	findingMethod = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)
	findingParam  = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,128}$`)
	findingHexID  = regexp.MustCompile(`^(?i:0x[0-9a-f]+|[0-9a-f]{8,})$`)
)

func findingDigest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func normalizeFindingPathSegment(raw string) string {
	var normalized strings.Builder
	const digits = "0123456789ABCDEF"
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) {
			v, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
			if err == nil {
				c := byte(v)
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
					normalized.WriteByte(c)
				} else {
					normalized.WriteByte('%')
					normalized.WriteByte(digits[c>>4])
					normalized.WriteByte(digits[c&15])
				}
				i += 2
				continue
			}
		}
		normalized.WriteByte(raw[i])
	}
	return normalized.String()
}

// findingEndpoint returns a query-free route for correlation and a concrete
// endpoint identity for hashing retries. It does not normalize outbound requests.
func findingEndpoint(raw string) (origin, path, concrete string) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > 8192 {
		return "", "", ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return "", "", ""
	}
	if u.IsAbs() {
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		port := u.Port()
		if host == "" || (scheme != "http" && scheme != "https") {
			return "", "", ""
		}
		if port == "" {
			port = "80"
			if scheme == "https" {
				port = "443"
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", ""
		}
		origin = scheme + "://" + net.JoinHostPort(host, strconv.Itoa(n))
	} else if u.Host != "" || !strings.HasPrefix(raw, "/") {
		return "", "", ""
	}
	escaped := u.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	parts := strings.Split(escaped, "/")
	for i, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil {
			return "", "", ""
		}
		switch {
		case reNumeric.MatchString(decoded), reUUID.MatchString(decoded), findingHexID.MatchString(decoded),
			decoded == "{id}", decoded == "{uuid}", decoded == "{hex}":
			parts[i] = "{id}"
		case strings.HasPrefix(decoded, "eyJ") && strings.Count(decoded, ".") == 2:
			parts[i] = "{token}"
		default:
			parts[i] = normalizeFindingPathSegment(part)
		}
	}
	concrete = origin + escaped
	if u.ForceQuery || u.RawQuery != "" {
		concrete += "?" + u.RawQuery
	}
	return origin, strings.Join(parts, "/"), concrete
}

func (s FindingSignatureInput) normalized(class string) (findingSignature, string) {
	var out findingSignature
	origin, path, concrete := findingEndpoint(s.Endpoint)
	out.Path = path
	if origin != "" {
		out.Endpoint = origin + path
	}
	out.Method = normalizedFindingMethod(s.Method)
	switch loc := strings.ToLower(strings.TrimSpace(s.ParamLocation)); loc {
	case "query", "path", "body", "header", "cookie":
		out.ParamLocation = loc
	}
	if name := strings.TrimSpace(s.ParamName); findingParam.MatchString(name) {
		out.ParamName = name
		if out.ParamLocation == "header" {
			out.ParamName = strings.ToLower(name)
		}
	}
	switch boundary := strings.ToLower(strings.TrimSpace(s.AuthBoundary)); boundary {
	case "anonymous", "authenticated", "cross-user", "cross-tenant", "same-tenant", "admin", "user-to-admin", "service":
		out.AuthBoundary = boundary
	}
	if class != "" && out.Method != "" && out.Path != "" && out.ParamLocation != "" && out.ParamName != "" && out.AuthBoundary != "" {
		out.Key = findingDigest([]any{findingSignatureVersion, class, out.Method, out.Path, out.ParamLocation, out.ParamName, out.AuthBoundary})
	}
	if origin == "" {
		concrete = ""
	}
	return out, concrete
}

func normalizedFindingMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if findingMethod.MatchString(method) {
		return method
	}
	return ""
}

func (s FindingSignatureInput) withTrafficEndpoint(evidence []PreparedTrafficEvidence) FindingSignatureInput {
	if strings.TrimSpace(s.Endpoint) != "" {
		return s
	}
	var best []TrafficEvidenceSnapshot
	priority := map[string]int{"proof": 3, "verification": 2, "supporting": 1}
	rank := 0
	for _, e := range evidence {
		if n := priority[e.Ref.Role]; n > rank {
			rank, best = n, []TrafficEvidenceSnapshot{e.Snapshot}
		} else if n == rank {
			best = append(best, e.Snapshot)
		}
	}
	if len(best) == 0 {
		return s
	}
	first := best[0]
	origin, _, key := findingEndpoint(first.URL)
	method := strings.ToUpper(strings.TrimSpace(first.Method))
	if origin == "" || !findingMethod.MatchString(method) || (s.Method != "" && !strings.EqualFold(strings.TrimSpace(s.Method), method)) {
		return s
	}
	for _, ex := range best[1:] {
		_, _, other := findingEndpoint(ex.URL)
		if other != key || !strings.EqualFold(strings.TrimSpace(ex.Method), method) {
			return s
		}
	}
	s.Endpoint, s.Method = first.URL, method
	return s
}

func findingRetryKey(in RecordFindingInput, signature findingSignature, concrete, class string, evidence []PreparedTrafficEvidence) string {
	if in.TaskID <= 0 || in.IntentID <= 0 || concrete == "" || signature.Method == "" || class == "" ||
		strings.TrimSpace(in.Worker) == "" || (strings.TrimSpace(in.Evidence) == "" && strings.TrimSpace(in.Signature.PayloadFingerprint) == "" && len(evidence) == 0) {
		return ""
	}
	type trafficIdentity struct {
		Ref      TrafficRef
		Snapshot string
	}
	var traffic []trafficIdentity
	for _, e := range evidence {
		traffic = append(traffic, trafficIdentity{e.Ref, TrafficSnapshotID(e.Snapshot)})
	}
	assets := slices.Clone(in.AssetIDs)
	slices.Sort(assets)
	fingerprint := findingDigest([]any{
		in.Worker, in.EvidenceHintID, in.Name, in.Severity, in.Summary, in.Evidence, in.Signature.PayloadFingerprint,
		in.Signature.ParamLocation, in.Signature.ParamName, in.Signature.AuthBoundary, slices.Compact(assets), traffic,
	})
	return findingDigest([]any{1, in.TaskID, in.IntentID, signature.Method, concrete, class, fingerprint})
}
