package tool

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	policy "xbai/permission"
)

type BlockKind string

const (
	RateLimited        BlockKind = "rate_limited"
	WAFBlocked         BlockKind = "waf_blocked"
	Challenge          BlockKind = "challenge"
	AuthDenied         BlockKind = "auth_denied"
	DeniedUnclassified BlockKind = "denied_unclassified"
)

type BlockSignal struct {
	Kind       BlockKind
	Vendor     string
	Confidence string
	StatusCode int
	RetryAfter time.Duration
	Evidence   []string
	Advice     string
}

func (s BlockSignal) Blocked() bool { return s.Kind != "" }

var wafFingerprints = []struct {
	vendor, header, value string
}{
	{"cloudflare", "cf-mitigated", "challenge"},
	{"cloudflare", "cf-ray", ""},
	{"cloudflare", "server", "cloudflare"},
	{"imperva", "x-iinfo", ""},
	{"imperva", "x-cdn", "incapsula"},
	{"akamai", "server", "akamaighost"},
	{"akamai", "x-akamai-*", ""},
	{"aws waf", "x-amzn-waf-action", ""},
	{"aws waf", "x-amzn-requestid", ""},
	{"sucuri", "x-sucuri-id", ""},
	{"safedog", "server", "safedog"},
	{"safedog", "safedog-flow-item", ""},
	{"yunjiasu", "server", "yunjiasu"},
	{"yunjiasu", "x-yunjiasu-*", ""},
	{"aliyun", "server", "tengine"},
	{"aliyun", "server", "ali-swift"},
	{"wallarm", "server", "nginx-wallarm"},
	{"fortiweb", "server", "fortiweb"},
	{"f5 big-ip asm", "server", "bigip"},
	{"f5 big-ip asm", "x-wa-info", ""},
	{"nws", "x-nws-*", ""},
	{"nws", "server", "nwsh"},
	{"safeline", "x-safeline-*", ""},
	{"generic waf", "x-waf-*", ""},
	{"generic waf", "wzws-ray", ""},
}

func ClassifyHTTPBlock(resp *http.Response, body []byte) BlockSignal {
	if resp == nil {
		return BlockSignal{}
	}
	status := resp.StatusCode
	header := resp.Header
	retry, hasRetry := parseBlockRetryAfter(blockHeader(header, "retry-after"), time.Now())
	remaining := blockHeader(header, "x-ratelimit-remaining")
	signal := func(kind BlockKind, confidence, vendor, advice string, evidence ...string) BlockSignal {
		for i := range evidence {
			evidence[i] = policy.RedactText(evidence[i])
		}
		return BlockSignal{Kind: kind, Vendor: vendor, Confidence: confidence, StatusCode: status, RetryAfter: retry, Evidence: evidence, Advice: advice}
	}
	const rateAdvice = "目标限流或配额已耗尽。暂停当前方向；如提供 Retry-After，不要在该期限内重试。"
	switch {
	case status == http.StatusTooManyRequests:
		return signal(RateLimited, "high", "", rateAdvice, "HTTP 429")
	case status == http.StatusServiceUnavailable && hasRetry:
		return signal(RateLimited, "medium", "", rateAdvice, "HTTP 503 with Retry-After")
	}
	// A quota header states how much quota is left, not why this request failed.
	// It is only consulted once challenge/WAF/authorization evidence has been
	// ruled out, so an explicit denial is never reported as a rate limit.
	quotaExhausted := remaining == "0"

	// Only inspect the response preview and emit fixed labels, never raw values.
	const maxBlockPreview = 64 << 10
	preview := body[:min(len(body), maxBlockPreview)]
	text := strings.ToLower(string(preview))
	const challengeAdvice = "目标返回人机验证挑战。停止当前方向，不要尝试绕过。"
	if strings.EqualFold(blockHeader(header, "cf-mitigated"), "challenge") {
		return signal(Challenge, "high", "cloudflare", challengeAdvice, "header cf-mitigated")
	}
	action := strings.ToLower(blockHeader(header, "x-amzn-waf-action"))
	if action == "challenge" || action == "captcha" {
		return signal(Challenge, "high", "aws waf", challengeAdvice, "header x-amzn-waf-action")
	}
	if strings.HasPrefix(strings.ToLower(blockHeader(header, "content-type")), "text/html") {
		if marker := blockMarker(text, "challenge-platform", "cdn-cgi/challenge", "checking your browser", "verify you are human", "滑动验证", "人机验证"); marker != "" {
			// Such prose also appears in ordinary help pages, so on a successful
			// response it needs a WAF/CDN fingerprint to count as a challenge.
			if vendor, evidence := blockFingerprint(header); vendor != "" || status >= http.StatusBadRequest {
				return signal(Challenge, "high", vendor, challengeAdvice, append(evidence, "body marker "+marker)...)
			}
		}
	}

	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusTeapot, http.StatusMisdirectedRequest:
	default:
		if quotaExhausted {
			return signal(RateLimited, "medium", "", rateAdvice, "header x-ratelimit-remaining is zero")
		}
		return BlockSignal{}
	}

	const wafAdvice = "疑似或已确认目标安全策略拦截。停止当前方向，由授权方核对 WAF 日志及规则。"
	vendor, evidence := blockFingerprint(header)
	if action == "block" {
		return signal(WAFBlocked, "high", "aws waf", wafAdvice, "header x-amzn-waf-action")
	}
	if blockHeader(header, "www-authenticate") != "" {
		return signal(AuthDenied, "high", "", "目标要求或拒绝业务授权。停止并核对已获授权的身份和权限。", "header www-authenticate")
	}
	if blockAuthEnvelope(blockHeader(header, "content-type"), preview) {
		return signal(AuthDenied, "high", "", "业务权限拒绝。停止并核对已获授权的身份和权限。", "JSON authorization error")
	}
	if marker := blockMarker(text, "访问被拦截", "请求被拦截", "您的请求可能对网站造成安全威胁", "已被安全策略", "触发了网站的安全策略", "request blocked", "forbidden by waf", "has been blocked"); marker != "" {
		confidence := "medium"
		if vendor != "" {
			confidence = "high"
		}
		return signal(WAFBlocked, confidence, vendor, wafAdvice, append(evidence, "body marker "+marker)...)
	}
	if quotaExhausted {
		return signal(RateLimited, "medium", "", rateAdvice, "header x-ratelimit-remaining is zero")
	}
	return signal(DeniedUnclassified, "low", "", "证据不足，无法判定是 WAF 拦截还是业务拒绝。停止并核对目标日志，不要连续重试。", "HTTP "+strconv.Itoa(status))
}

func blockHeader(header http.Header, name string) string {
	for key, values := range header {
		if strings.EqualFold(key, name) && len(values) != 0 {
			return strings.TrimSpace(values[0])
		}
	}
	return ""
}

func blockMarker(text string, markers ...string) string {
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			return marker
		}
	}
	return ""
}

func blockFingerprint(header http.Header) (string, []string) {
	for _, fp := range wafFingerprints {
		prefix, wildcard := strings.CutSuffix(fp.header, "*")
		if wildcard {
			for name := range header {
				if strings.HasPrefix(strings.ToLower(name), prefix) {
					return fp.vendor, []string{"header " + fp.header}
				}
			}
			continue
		}
		value := strings.ToLower(blockHeader(header, fp.header))
		if value != "" && strings.Contains(value, fp.value) {
			return fp.vendor, []string{"header " + fp.header}
		}
	}
	for name, values := range header {
		if !strings.EqualFold(name, "set-cookie") {
			continue
		}
		for _, value := range values {
			key, _, _ := strings.Cut(value, "=")
			key = strings.ToLower(strings.TrimSpace(key))
			switch {
			case strings.HasPrefix(key, "incap_ses_"):
				return "imperva", []string{"cookie name incap_ses_*"}
			case key == "fortiwafsid":
				return "fortiweb", []string{"cookie name fortiwafsid"}
			case len(key) > 2 && strings.HasPrefix(key, "ts") && strings.Trim(key[2:], "0123456789abcdef") == "":
				return "f5 big-ip asm", []string{"cookie name TS*"}
			}
		}
	}
	return "", nil
}

func blockAuthEnvelope(contentType string, body []byte) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return false
	}
	for _, key := range []string{"error", "code", "message", "detail", "title"} {
		if blockMarker(strings.ToLower(string(fields[key])), "permission", "unauthorized", "forbidden", "无权限", "权限不足", "未授权", "请先登录", "登录已过期", "access_denied", "invalid_token", "expired_token") != "" {
			return true
		}
	}
	return false
}

func parseBlockRetryAfter(value string, now time.Time) (time.Duration, bool) {
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		const max = time.Duration(1<<63 - 1)
		if seconds > uint64(max/time.Second) {
			return max, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, date.Sub(now)), true
	}
	return 0, false
}
