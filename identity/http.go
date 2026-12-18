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

func (s *Store) client() *http.Client {
	var client http.Client
	if s.Client != nil {
		client = *s.Client
	}
	client.Timeout = 15 * time.Second
	client.Jar = nil // identities and anonymous controls never share a client cookie jar.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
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
	return false
}

func isGoogleAuthHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "google.com" || strings.HasSuffix(h, ".google.com") || h == "googleapis.com" || strings.HasSuffix(h, ".googleapis.com")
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
	for _, cookie := range c.Cookies {
		if cookie.Expires > 0 && cookie.Expires <= now {
			continue
		}
		if cookie.Secure && u.Scheme != "https" {
			continue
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
	if u.Scheme == "https" && isGoogleAuthHost(u.Hostname()) && headers.Get("Authorization") == "" {
		if auth := buildGoogleSAPISIDAuth(activeCookies, p.Origin, time.Now()); auth != "" {
			headers.Set("Authorization", auth)
			if headers.Get("Origin") == "" {
				headers.Set("Origin", p.Origin)
			}
			if headers.Get("X-Origin") == "" {
				headers.Set("X-Origin", p.Origin)
			}
		}
	}
	return headers, nil
}
func readResponse(response *http.Response) ([]byte, error) {
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("响应超过预算或未完整读取")
	}
	return raw, nil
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
	request.Header = headers
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-cache")
	response, err := s.client().Do(request)
	p.State = "needs_recheck"
	p.Subject = ""
	p.Role = ""
	p.ValidUntil = time.Time{}
	p.Reason = "身份探针未能确认"
	if err != nil {
		p.Reason = "身份探针连接失败，不能判断目标权限"
		return s.save(ctx, p, c)
	}
	raw, readErr := readResponse(response)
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
		p.Reason = "身份探针返回非成功状态，不跟随跳转"
		return s.save(ctx, p, c)
	}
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
	if p.Probe.ExpectedRole != "" {
		role, found := jsonValue(raw, p.Probe.RolePath)
		if !found || !roleMatches(role, p.Probe.ExpectedRole) {
			p.State = "role_mismatch"
			p.Reason = "实际角色与预期不符"
			return s.save(ctx, p, c)
		}
		p.Role = p.Probe.ExpectedRole
	}
	anonymous, _ := http.NewRequestWithContext(ctx, "GET", p.Probe.URL, nil)
	anonymous.Header.Set("Accept", "application/json")
	anonymous.Header.Set("Cache-Control", "no-cache")
	control, controlErr := s.client().Do(anonymous)
	if controlErr != nil {
		p.Reason = "匿名身份对照未完成，暂不能确认探针可靠性"
		return s.save(ctx, p, c)
	}
	controlRaw, controlErr := readResponse(control)
	if controlErr != nil || control.StatusCode >= 500 {
		p.Reason = "匿名对照结果不完整，不能确认身份"
		return s.save(ctx, p, c)
	}
	if anonymousSubject, found := jsonValue(controlRaw, p.Probe.SubjectPath); found && scalar(anonymousSubject) == p.Probe.ExpectedSubject {
		p.Reason = "身份探针对匿名请求也返回相同账号，不能作为登录证明"
		return s.save(ctx, p, c)
	}
	p.State = "verified"
	p.Subject = scalar(subject)
	p.VerifiedAt = time.Now().UTC()
	p.ValidUntil = p.VerifiedAt.Add(defaultVerifyTTL)
	for _, cookie := range c.Cookies {
		if cookie.Expires > 0 {
			expiry := time.Unix(int64(cookie.Expires), 0)
			if expiry.After(p.VerifiedAt) && expiry.Before(p.ValidUntil) {
				p.ValidUntil = expiry
			}
		}
	}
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
