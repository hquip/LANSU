package identity

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// defaultVerifyTTL is the cache validity window after a successful Verify().
// Previously hardcoded to 5 minutes, which caused valid multi-hour/multi-day
// sessions to show up as "expired" every 5 minutes during unattended runs.
// Even after this TTL elapses, AuthorizedSnapshot transparently re-verifies
// against the probe URL rather than immediately failing with an expired error.
const defaultVerifyTTL = 2 * time.Hour

type Response struct {
	Status          int                 `json:"status"`
	Headers         map[string][]string `json:"headers"`
	Data            any                 `json:"data"`
	Auth            map[string]any      `json:"auth"`
	NetworkRequests int                 `json:"network_requests_sent"`
}

func (s *Store) clientFor(htmlProbe bool) *http.Client {
	var client http.Client
	if s.Client != nil {
		client = *s.Client
	}
	if htmlProbe {
		client.Timeout = 30 * time.Second
		if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
			cloned := tr.Clone()
			// Allow transparent gzip so multi-MB HTML consoles (e.g. 3.4MB GCP Console)
			// transfer in <1s instead of stalling uncompressed over MITM proxies.
			cloned.DisableCompression = false
			client.Transport = cloned
		}
	} else {
		client.Timeout = 15 * time.Second
	}
	client.Jar = nil // identities and anonymous controls never share a client cookie jar.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func (s *Store) client() *http.Client {
	return s.clientFor(false)
}
func originAllowed(target string, p Profile) bool {
	if sameOrigin(target, p.Origin) {
		return true
	}
	for _, extra := range p.BrowserOrigins {
		if sameOrigin(target, extra) {
			return true
		}
	}
	// A Google account's .google.com root cookies (SID/SAPISID/__Secure-1PSID/PSIDTS)
	// authenticate across all first-party https://*.google.com and *.googleapis.com
	// services. Per-host cookie domain filtering in headers() still ensures host-only
	// cookies (e.g. console.cloud.google.com OSID) are never sent to sibling hosts.
	if isGoogleSharedScope(p.Origin, target) {
		return true
	}
	return false
}

func isGoogleAuthHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "google.com" || strings.HasSuffix(h, ".google.com") || h == "googleapis.com" || strings.HasSuffix(h, ".googleapis.com")
}

// isGoogleSharedScope reports whether both profileOrigin and target are HTTPS
// Google first-party hosts that share .google.com root session authentication.
func isGoogleSharedScope(profileOrigin, target string) bool {
	pu, perr := url.Parse(strings.TrimSpace(profileOrigin))
	tu, terr := url.Parse(strings.TrimSpace(target))
	if perr != nil || terr != nil || pu == nil || tu == nil {
		return false
	}
	if !strings.EqualFold(pu.Scheme, "https") || !strings.EqualFold(tu.Scheme, "https") {
		return false
	}
	return isGoogleAuthHost(pu.Hostname()) && isGoogleAuthHost(tu.Hostname())
}

// sapisidOriginForTarget chooses the Origin string hashed into SAPISIDHASH.
// First-party Google API proxies (*.clients6.google.com / *.googleapis.com)
// expect the calling web app's origin (p.Origin), whereas direct sibling Google
// web apps (e.g. drive.google.com, aistudio.google.com, cloud.google.com) expect
// their own scheme://host origin.
func sapisidOriginForTarget(profileOrigin string, targetURL *url.URL) string {
	if targetURL == nil || targetURL.Host == "" {
		return profileOrigin
	}
	host := strings.ToLower(targetURL.Hostname())
	if strings.HasSuffix(host, ".clients6.google.com") || host == "googleapis.com" || strings.HasSuffix(host, ".googleapis.com") {
		return profileOrigin
	}
	return strings.ToLower(targetURL.Scheme) + "://" + strings.ToLower(targetURL.Host)
}

// buildGoogleSAPISIDAuth derives the standard browser Authorization header
// (SAPISIDHASH / SAPISID1PHASH / SAPISID3PHASH) for Google first-party APIs
// (e.g. cloudconsole-pa.clients6.google.com) without exposing SAPISID to the LLM.
func buildGoogleSAPISIDAuth(cookies []Cookie, origin string, now time.Time) string {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return ""
	}
	var sapisid, p1, p3 string
	for _, ck := range cookies {
		if ck.Value == "" {
			continue
		}
		switch ck.Name {
		case "SAPISID":
			sapisid = ck.Value
		case "__Secure-1PAPISID":
			p1 = ck.Value
		case "__Secure-3PAPISID":
			p3 = ck.Value
		}
	}
	if sapisid == "" && p3 != "" {
		sapisid = p3
	}
	if sapisid == "" && p1 != "" {
		sapisid = p1
	}
	if sapisid == "" {
		return ""
	}
	ts := now.Unix()
	hashOf := func(val string) string {
		sum := sha1.Sum([]byte(fmt.Sprintf("%d %s %s", ts, val, origin)))
		return fmt.Sprintf("%d_%s", ts, hex.EncodeToString(sum[:]))
	}
	parts := []string{"SAPISIDHASH " + hashOf(sapisid)}
	if p1 != "" {
		parts = append(parts, "SAPISID1PHASH "+hashOf(p1))
	}
	if p3 != "" {
		parts = append(parts, "SAPISID3PHASH "+hashOf(p3))
	}
	return strings.Join(parts, " ")
}

func applyResponseCookies(p Profile, c *Credentials, resp *http.Response) bool {
	if resp == nil || c == nil {
		return false
	}
	respCookies := resp.Cookies()
	if len(respCookies) == 0 {
		return false
	}
	u, _ := url.Parse(p.Origin)
	originHost := ""
	if u != nil {
		originHost = strings.ToLower(u.Hostname())
	}
	changed := false
	for _, ck := range respCookies {
		if ck == nil || ck.Name == "" || !validHeader(ck.Name) || strings.ContainsAny(ck.Value, "\r\n;") {
			continue
		}
		// Skip explicit deletion cookies (MaxAge < 0 or empty value) so a stray
		// non-session deletion does not wipe valid credentials; real revocation
		// is still caught by Verify().
		if ck.MaxAge < 0 || ck.Value == "" {
			continue
		}
		if ck.Domain != "" && originHost != "" {
			dom := strings.TrimPrefix(strings.ToLower(ck.Domain), ".")
			if originHost != dom && !strings.HasSuffix(originHost, "."+dom) {
				continue
			}
		}
		var expires float64
		if !ck.Expires.IsZero() {
			expires = float64(ck.Expires.Unix())
		}
		next := Cookie{
			Name:     ck.Name,
			Value:    ck.Value,
			Domain:   ck.Domain,
			Path:     ck.Path,
			Expires:  expires,
			HTTPOnly: ck.HttpOnly,
			Secure:   ck.Secure,
		}
		before, _ := json.Marshal(c.Cookies)
		c.Cookies = replaceCookie(c.Cookies, next)
		after, _ := json.Marshal(c.Cookies)
		if !bytes.Equal(before, after) {
			changed = true
		}
	}
	return changed
}

func (s *Store) headers(p Profile, c Credentials, target string) (http.Header, error) {
	if !originAllowed(target, p) {
		return nil, errors.New("身份引用不能发送到其他源")
	}
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.Fragment != "" {
		return nil, errors.New("请求地址无效")
	}
	headers := http.Header{}
	for name, value := range c.Headers {
		headers.Set(name, value)
	}
	var cookies []string
	var activeCookies []Cookie
	now := float64(time.Now().Unix())
	targetHost := strings.ToLower(u.Hostname())
	sameAsProfileOrigin := sameOrigin(target, p.Origin)
	for _, cookie := range c.Cookies {
		if cookie.Expires > 0 && cookie.Expires <= now {
			continue
		}
		if cookie.Secure && u.Scheme != "https" {
			continue
		}
		// Enforce RFC 6265 domain matching when sending across sibling Google
		// subdomains: host-only cookies (empty Domain) stay pinned to p.Origin,
		// while Domain=.google.com cookies match all *.google.com siblings.
		if !sameAsProfileOrigin {
			dom := strings.TrimSpace(cookie.Domain)
			if dom == "" {
				continue
			}
			cleanDom := strings.TrimPrefix(strings.ToLower(dom), ".")
			if targetHost != cleanDom && !strings.HasSuffix(targetHost, "."+cleanDom) {
				continue
			}
		}
		path := cookie.Path
		if path == "" {
			path = "/"
		}
		requestPath := u.EscapedPath()
		if requestPath == "" {
			requestPath = "/"
		}
		if !strings.HasPrefix(requestPath, path) || (len(requestPath) > len(path) && !strings.HasSuffix(path, "/") && requestPath[len(path)] != '/') {
			continue
		}
		cookies = append(cookies, cookie.Name+"="+cookie.Value)
		activeCookies = append(activeCookies, cookie)
	}
	if len(cookies) > 0 {
		headers.Set("Cookie", strings.Join(cookies, "; "))
	}
	if u.Scheme == "https" && isGoogleAuthHost(targetHost) && headers.Get("Authorization") == "" {
		sapisidOrigin := sapisidOriginForTarget(p.Origin, u)
		if auth := buildGoogleSAPISIDAuth(activeCookies, sapisidOrigin, time.Now()); auth != "" {
			headers.Set("Authorization", auth)
			if headers.Get("Origin") == "" {
				headers.Set("Origin", sapisidOrigin)
			}
			if headers.Get("X-Origin") == "" {
				headers.Set("X-Origin", sapisidOrigin)
			}
		}
	}
	return headers, nil
}
func readResponse(response *http.Response) ([]byte, error) {
	return readResponseLimit(response, 1<<20)
}

func readResponseLimit(response *http.Response, maxBytes int64) ([]byte, error) {
	defer response.Body.Close()
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errors.New("响应超过预算或未完整读取")
	}
	return raw, nil
}

// isRollingOrAuxiliaryCookie returns true for short-lived rolling tokens or
// non-root auxiliary cookies (especially Google PSIDTS/SIDCC/OTZ/NID/COMPASS)
// whose short TTL must NOT prematurely mark a healthy persistent session expired.
func isRollingOrAuxiliaryCookie(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	switch u {
	case "__SECURE-1PSIDTS", "__SECURE-3PSIDTS", "SIDCC", "__SECURE-1PSIDCC", "__SECURE-3PSIDCC",
		"OTZ", "NID", "AEC", "SOCS", "CONSENT", "DV", "1P_JAR", "OGPC", "OGP", "COMPASS",
		"SEARCH_SAMESITE", "ENID", "UULE", "G_ENABLED_IDPS":
		return true
	}
	return false
}

func computeValidUntil(verifiedAt time.Time, cookies []Cookie) time.Time {
	validUntil := verifiedAt.Add(defaultVerifyTTL)
	hasLongLived := false
	for _, ck := range cookies {
		if ck.Expires <= 0 {
			hasLongLived = true
			continue
		}
		exp := time.Unix(int64(ck.Expires), 0)
		if exp.Sub(verifiedAt) >= 30*time.Minute && !isRollingOrAuxiliaryCookie(ck.Name) {
			hasLongLived = true
		}
	}
	for _, cookie := range cookies {
		if cookie.Expires <= 0 || isRollingOrAuxiliaryCookie(cookie.Name) {
			continue
		}
		expiry := time.Unix(int64(cookie.Expires), 0)
		// If long-lived root auth cookies (e.g. SID/__Secure-1PSID/SAPISID) are
		// present, ignore stray <15m auxiliary cookies when computing cache TTL.
		if hasLongLived && expiry.Sub(verifiedAt) < 15*time.Minute {
			continue
		}
		if expiry.After(verifiedAt) && expiry.Before(validUntil) {
			validUntil = expiry
		}
	}
	return validUntil
}

func htmlBodyContainsSubject(raw []byte, expected string) bool {
	needle := strings.ToLower(strings.TrimSpace(expected))
	if needle == "" {
		return false
	}
	hay := strings.ToLower(string(raw))
	if strings.Contains(hay, needle) {
		return true
	}
	// Google bootstrap scripts frequently escape '@' as \u0040, \x40, or &#64;.
	normalized := strings.NewReplacer(`\u0040`, "@", `\x40`, "@", "&#64;", "@", "&#x40;", "@").Replace(hay)
	return strings.Contains(normalized, needle)
}

func isHTMLContainsProbe(p Probe) bool {
	sp := strings.ToLower(strings.TrimSpace(p.SubjectPath))
	return sp == "html:contains" || sp == "html" || sp == "google" || sp == "body:contains"
}
func jsonValue(raw []byte, path string) (any, bool) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return nil, false
	}
	if path == "" || len(path) > 256 {
		return nil, false
	}
	for _, part := range strings.Split(path, ".") {
		switch current := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = current[part]
			if !ok {
				return nil, false
			}
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(current) {
				return nil, false
			}
			value = current[index]
		default:
			return nil, false
		}
	}
	return value, true
}
func scalar(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case json.Number:
		return string(v)
	}
	return ""
}
func roleMatches(value any, expected string) bool {
	if scalar(value) == expected {
		return true
	}
	if values, ok := value.([]any); ok {
		for _, v := range values {
			if scalar(v) == expected {
				return true
			}
		}
	}
	return false
}
func (s *Store) Verify(ctx context.Context, taskID int64, id string) (Profile, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, err
	}
	headers, err := s.headers(p, c, p.Probe.URL)
	if err != nil {
		return p, err
	}
	request, err := http.NewRequestWithContext(ctx, "GET", p.Probe.URL, nil)
	if err != nil {
		return p, errors.New("身份探针无效")
	}
	htmlProbe := isHTMLContainsProbe(p.Probe)
	request.Header = headers
	if htmlProbe {
		if request.Header.Get("Accept") == "" {
			request.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		}
		if request.Header.Get("User-Agent") == "" {
			request.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
		}
	} else {
		request.Header.Set("Accept", "application/json")
	}
	request.Header.Set("Cache-Control", "no-cache")
	httpClient := s.clientFor(htmlProbe)
	response, err := httpClient.Do(request)
	p.State = "needs_recheck"
	p.Subject = ""
	p.Role = ""
	p.ValidUntil = time.Time{}
	p.Reason = "身份探针未能确认"
	if err != nil {
		p.Reason = "身份探针连接失败，不能判断目标权限"
		return s.save(ctx, p, c)
	}
	maxRead := int64(1 << 20)
	if htmlProbe {
		maxRead = 6 << 20 // Google Cloud Console bootstrap HTML is ~3.4 MiB
	}
	raw, readErr := readResponseLimit(response, maxRead)
	applyResponseCookies(p, &c, response)
	if readErr != nil {
		p.Reason = "身份探针响应不完整"
		return s.save(ctx, p, c)
	}
	if response.StatusCode == 401 || response.StatusCode == 403 {
		p.State = "needs_login"
		p.Reason = "身份探针未接受当前登录态"
		return s.save(ctx, p, c)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if response.StatusCode >= 300 && response.StatusCode < 400 {
			p.State = "needs_login"
			p.Reason = "身份探针返回登录重定向，需要重新登录或刷新保活"
		} else {
			p.Reason = "身份探针返回非成功状态，不跟随跳转"
		}
		return s.save(ctx, p, c)
	}
	var resolvedSubject string
	if htmlProbe {
		bodyStr := string(raw)
		if strings.Contains(bodyStr, "Page load error") && strings.Contains(bodyStr, "Google Cloud Console") {
			p.State = "needs_login"
			p.Reason = "目标返回 Google ESF Page load error，会话缺失 OSID 或多号串号"
			return s.save(ctx, p, c)
		}
		if !htmlBodyContainsSubject(raw, p.Probe.ExpectedSubject) {
			p.State = "identity_mismatch"
			p.Reason = "页面响应未包含预期账号标识，请确认已完整登录目标账号"
			return s.save(ctx, p, c)
		}
		resolvedSubject = p.Probe.ExpectedSubject
	} else {
		subject, ok := jsonValue(raw, p.Probe.SubjectPath)
		if !ok || scalar(subject) == "" {
			p.Reason = "未取得实际用户标识，HTML登录页或状态码不能证明登录"
			return s.save(ctx, p, c)
		}
		if scalar(subject) != p.Probe.ExpectedSubject {
			p.State = "identity_mismatch"
			p.Reason = "实际用户标识与预期账号不符"
			return s.save(ctx, p, c)
		}
		resolvedSubject = scalar(subject)
		if p.Probe.ExpectedRole != "" {
			role, found := jsonValue(raw, p.Probe.RolePath)
			if !found || !roleMatches(role, p.Probe.ExpectedRole) {
				p.State = "role_mismatch"
				p.Reason = "实际角色与预期不符"
				return s.save(ctx, p, c)
			}
			p.Role = p.Probe.ExpectedRole
		}
	}
	anonymous, _ := http.NewRequestWithContext(ctx, "GET", p.Probe.URL, nil)
	if htmlProbe {
		anonymous.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		anonymous.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
	} else {
		anonymous.Header.Set("Accept", "application/json")
	}
	anonymous.Header.Set("Cache-Control", "no-cache")
	control, controlErr := httpClient.Do(anonymous)
	if controlErr != nil {
		// Retry anonymous control once on transient proxy/EOF hiccup.
		anonymous2, _ := http.NewRequestWithContext(ctx, "GET", p.Probe.URL, nil)
		anonymous2.Header = anonymous.Header.Clone()
		control, controlErr = httpClient.Do(anonymous2)
	}
	if controlErr != nil {
		p.Reason = "匿名身份对照未完成，暂不能确认探针可靠性"
		return s.save(ctx, p, c)
	}
	controlRaw, controlErr := readResponseLimit(control, maxRead)
	if controlErr != nil || control.StatusCode >= 500 {
		p.Reason = "匿名对照结果不完整，不能确认身份"
		return s.save(ctx, p, c)
	}
	if htmlProbe {
		if control.StatusCode >= 200 && control.StatusCode < 300 &&
			htmlBodyContainsSubject(controlRaw, p.Probe.ExpectedSubject) {
			p.Reason = "匿名页面同样包含预期标识，不能作为登录证明"
			return s.save(ctx, p, c)
		}
	} else {
		if anonymousSubject, found := jsonValue(controlRaw, p.Probe.SubjectPath); found && scalar(anonymousSubject) == p.Probe.ExpectedSubject {
			p.Reason = "身份探针对匿名请求也返回相同账号，不能作为登录证明"
			return s.save(ctx, p, c)
		}
	}
	p.State = "verified"
	p.Subject = resolvedSubject
	p.VerifiedAt = time.Now().UTC()
	p.ValidUntil = computeValidUntil(p.VerifiedAt, c.Cookies)
	p.Reason = "服务端用户标识及配置的角色已核对"
	return s.save(ctx, p, c)
}
func (s *Store) AuthorizedHeaders(ctx context.Context, taskID int64, id, target string) (Profile, http.Header, error) {
	p, _, headers, err := s.AuthorizedSnapshot(ctx, taskID, id, target)
	return p, headers, err
}

// AuthorizedSnapshot keeps the credentials used for dispatch and redaction on
// the same revision even if another worker rotates or revokes the identity.
// When a previously verified session's cache TTL elapsed (expired / needs_recheck)
// and credentials + probe URL are still present, it transparently re-verifies
// once so long-running unattended tasks do not stall on artificial cache expiry.
func (s *Store) AuthorizedSnapshot(ctx context.Context, taskID int64, id, target string) (Profile, Credentials, http.Header, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, c, nil, err
	}
	needsRefresh := (p.State == "verified" && time.Now().After(p.ValidUntil)) || p.State == "expired" || p.State == "needs_recheck"
	if needsRefresh && p.Probe.URL != "" && (len(c.Cookies) > 0 || len(c.Headers) > 0) {
		if refreshed, vErr := s.Verify(ctx, taskID, id); vErr == nil && refreshed.State == "verified" {
			if reloadedP, reloadedC, lErr := s.Load(ctx, taskID, id); lErr == nil {
				p, c = reloadedP, reloadedC
			}
		}
	}
	if p.State != "verified" || time.Now().After(p.ValidUntil) {
		return p, c, nil, errors.New("身份未验证、已失效或需要重检；先调用 auth_verify_identity，不能把此情况当作目标阴性结果")
	}
	headers, err := s.headers(p, c, target)
	if err == nil && len(headers) == 0 {
		return p, c, nil, errors.New("当前请求路径或过期条件下没有可用登录态，请重新核对身份")
	}
	return p, c, headers, err
}
func (s *Store) Request(ctx context.Context, taskID int64, id, method, target string, headers map[string]string, body any) (Response, error) {
	var result Response
	p, credentials, auth, err := s.AuthorizedSnapshot(ctx, taskID, id, target)
	if err != nil {
		return result, err
	}
	method = strings.ToUpper(method)
	if method == "" {
		method = "GET"
	}
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return result, errors.New("不支持的请求方法")
	}
	var raw []byte
	switch value := body.(type) {
	case nil:
	case string:
		raw = []byte(value)
	default:
		raw, err = json.Marshal(body)
		if err != nil {
			return result, errors.New("请求正文无效")
		}
	}
	if len(raw) > 1<<20 {
		return result, errors.New("请求正文超过预算")
	}
	request, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(raw))
	if err != nil {
		return result, errors.New("请求地址无效")
	}
	for name, value := range headers {
		if privateField(name) || auth.Get(name) != "" {
			return result, errors.New("身份引用请求不能再混入其他账号认证头")
		}
		if !validHeader(name) || strings.ContainsAny(value, "\r\n") || strings.EqualFold(name, "host") || strings.EqualFold(name, "content-length") {
			return result, errors.New("请求头无效")
		}
		request.Header.Set(name, value)
	}
	for name, values := range auth {
		request.Header[name] = append([]string{}, values...)
	}
	if body != nil {
		if _, ok := body.(string); !ok && request.Header.Get("Content-Type") == "" {
			request.Header.Set("Content-Type", "application/json")
		}
	}
	response, err := s.client().Do(request)
	result.NetworkRequests = 1
	if err != nil {
		return result, errors.New("身份请求未完整返回，业务结果未知，不自动重试")
	}
	data, err := readResponse(response)
	if err != nil {
		return result, err
	}
	result.Status = response.StatusCode
	result.Headers = redactHeaders(response.Header, credentials)
	result.Auth = map[string]any{"profile_id": p.ID, "subject": p.Subject, "role": p.Role, "verified_at": p.VerifiedAt, "requires_recheck": response.StatusCode == 401}
	var value any
	if json.Unmarshal(data, &value) == nil {
		result.Data = Scrub(value, credentials)
	} else {
		result.Data = Scrub(string(data), credentials)
	}
	rotated := applyResponseCookies(p, &credentials, response)
	if response.StatusCode == 401 {
		p.State = "needs_recheck"
		p.Reason = "业务请求返回401；需身份探针复核，不直接认定会话失效"
		p.ValidUntil = time.Time{}
		_, _ = s.save(ctx, p, credentials)
	} else if rotated {
		// Persist rotated session cookies (e.g. Google __Secure-1PSIDTS / OSID)
		// back into the encrypted vault so long-running tasks stay authenticated.
		_, _ = s.save(ctx, p, credentials)
	}
	return result, nil
}
func redactHeaders(headers http.Header, c Credentials) map[string][]string {
	result := map[string][]string{}
	for name, values := range headers {
		credentialHeader := false
		for key := range c.Headers {
			if strings.EqualFold(name, key) {
				credentialHeader = true
				break
			}
		}
		if privateField(name) || credentialHeader {
			result[name] = []string{"[REDACTED]"}
		} else {
			for _, value := range values {
				result[name] = append(result[name], Scrub(value, c).(string))
			}
		}
	}
	return result
}
func privateField(name string) bool {
	name = strings.ToLower(strings.ReplaceAll(name, "-", "_"))
	return strings.Contains(name, "cookie") || strings.Contains(name, "password") || strings.Contains(name, "token") || name == "authorization" || name == "proxy_authorization" || name == "api_key" || name == "secret"
}
func Scrub(value any, c Credentials) any {
	secrets := []string{c.Password}
	for _, value := range c.Headers {
		secrets = append(secrets, value)
		if strings.HasPrefix(value, "Bearer ") {
			secrets = append(secrets, strings.TrimPrefix(value, "Bearer "))
		}
	}
	for _, cookie := range c.Cookies {
		secrets = append(secrets, cookie.Value)
	}
	var walk func(any) any
	walk = func(value any) any {
		switch v := value.(type) {
		case map[string]any:
			out := map[string]any{}
			for key, item := range v {
				if privateField(key) {
					out[key] = "[REDACTED]"
				} else {
					out[key] = walk(item)
				}
			}
			return out
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				out[i] = walk(item)
			}
			return out
		case string:
			for _, cookie := range c.Cookies {
				if cookie.Name != "" && cookie.Value != "" {
					v = strings.ReplaceAll(v, cookie.Name+"="+cookie.Value, cookie.Name+"=[REDACTED]")
				}
			}
			for _, secret := range secrets {
				if len(secret) >= 8 {
					v = strings.ReplaceAll(v, secret, "[REDACTED]")
				}
			}
			return v
		}
		return value
	}
	return walk(value)
}
func (s *Store) Login(ctx context.Context, taskID int64, id string) (Profile, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, err
	}
	if p.Login.URL == "" || c.Username == "" || c.Password == "" {
		return p, errors.New("未配置登录接口或账号密码；可用浏览器或导入现有登录态")
	}
	usernameField := p.Login.UsernameField
	if usernameField == "" {
		usernameField = "username"
	}
	passwordField := p.Login.PasswordField
	if passwordField == "" {
		passwordField = "password"
	}
	contentType := "application/json"
	var raw []byte
	if p.Login.BodyType == "form" {
		values := url.Values{usernameField: []string{c.Username}, passwordField: []string{c.Password}}
		raw = []byte(values.Encode())
		contentType = "application/x-www-form-urlencoded"
	} else {
		raw, _ = json.Marshal(map[string]string{usernameField: c.Username, passwordField: c.Password})
	}
	request, _ := http.NewRequestWithContext(ctx, "POST", p.Login.URL, bytes.NewReader(raw))
	request.Header.Set("Content-Type", contentType)
	response, err := s.client().Do(request)
	if err != nil {
		return p, errors.New("登录结果未知，不自动重试")
	}
	body, err := readResponse(response)
	if err != nil {
		return p, err
	}
	p.State = "needs_human"
	p.Reason = "登录尚未完成，可能需要验证码、扫码、MFA或浏览器流程"
	p.ValidUntil = time.Time{}
	for _, cookie := range response.Cookies() {
		c.Cookies = replaceCookie(c.Cookies, Cookie{Name: cookie.Name, Value: cookie.Value, Domain: cookie.Domain, Path: cookie.Path, Expires: float64(cookie.Expires.Unix()), HTTPOnly: cookie.HttpOnly, Secure: cookie.Secure})
	}
	if p.Login.TokenPath != "" {
		value, ok := jsonValue(body, p.Login.TokenPath)
		if ok && scalar(value) != "" {
			header := p.Login.TokenHeader
			if header == "" {
				header = "Authorization"
			}
			prefix := p.Login.TokenPrefix
			if prefix == "" && header == "Authorization" {
				prefix = "Bearer "
			}
			if c.Headers == nil {
				c.Headers = map[string]string{}
			}
			c.Headers[header] = prefix + scalar(value)
		}
	}
	p, err = s.save(ctx, p, c)
	if err != nil {
		return p, err
	}
	if response.StatusCode >= 200 && response.StatusCode < 400 && (len(c.Cookies) > 0 || len(c.Headers) > 0) {
		return s.Verify(ctx, taskID, id)
	}
	return p, nil
}
func replaceCookie(cookies []Cookie, next Cookie) []Cookie {
	for i, old := range cookies {
		if old.Name == next.Name && old.Path == next.Path {
			cookies[i] = next
			return cookies
		}
	}
	return append(cookies, next)
}
func (s *Store) MarkHuman(ctx context.Context, taskID int64, id, reason string) (Profile, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, err
	}
	p.State = "needs_human"
	p.Reason = reason
	p.ValidUntil = time.Time{}
	return s.save(ctx, p, c)
}
