// Package wxauth implements standalone WeChat PCSDK QR OAuth, login_buffer
// exchange/refresh, credential persistence, and WMPF LaunchConfig field-27
// envelope minting without requiring the official PC WeChat client.
package wxauth

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultYYBHost     = "https://yybadaccess.3g.qq.com"
	loginBufferPath    = "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth"
	refreshTokenPath   = "/pc_yyb/pcyyb_refresh_token"
	sdkRefreshPath     = "/pc_yyb_auth/pcyyb_refresh_token_auth"
	checkLoginPath     = "/pc_yyb/pcyyb_check_login"
	userInfoPath       = "/pc_yyb/pcyyb_get_user_info"
	loginBusinessID    = "pc_yyb_auth"
	loginAccessKey     = "wgrdg373hy26ww2"
	sdkScope           = "snsapi_runtime_pcsdk"
	pcsdkOpenAppID     = "wxd44977328b36e647"
	defaultHTTPTimeout = 25 * time.Second
)

// WXAppCredentials holds the PCSDK-scoped cookie namespace separate from the
// primary YYB login cookies.
type WXAppCredentials struct {
	OpenID       string `json:"openid"`
	AccessToken  string `json:"accesstoken"`
	RefreshToken string `json:"refreshtoken"`
	LoginType    string `json:"logintype"`
	Scope        string `json:"scope"`
	ExpiresAt    int64  `json:"expires_at"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Credentials stores the OAuth cookie identities needed to mint login_buffer
// tickets and LaunchConfig field-27 envelopes.
type Credentials struct {
	OpenID       string           `json:"openid"`
	AccessToken  string           `json:"accesstoken"`
	RefreshToken string           `json:"refreshtoken"`
	LoginType    string           `json:"logintype"`
	Nickname     string           `json:"nickname"`
	Scope        string           `json:"scope"`
	AppID        string           `json:"appid"`
	Guid         string           `json:"guid"`
	Cookie       string           `json:"cookie,omitempty"`
	ExpiresAt    int64            `json:"expires_at"`
	ExpiresIn    int64            `json:"expires_in"`
	RefreshedAt  int64            `json:"refresh_refreshed_at"`
	WXApp        WXAppCredentials `json:"wxapp"`
}

func cookieValues(raw string) (map[string]string, []string) {
	values := map[string]string{}
	order := []string{}
	for _, part := range strings.Split(raw, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if !ok || name == "" {
			continue
		}
		if _, exists := values[name]; exists {
			continue
		}
		value = strings.Trim(value, "\"")
		if decoded, err := url.PathUnescape(value); err == nil {
			value = decoded
		}
		values[name] = value
		order = append(order, name)
	}
	return values, order
}

// CredentialsFromMap parses a cookie string and/or explicit map fields into Credentials.
func CredentialsFromMap(m map[string]any) Credentials {
	raw := stringFromMap(m, "cookie")
	cookies, _ := cookieValues(raw)
	str := func(k string) string {
		if v, ok := m[k].(string); ok {
			return v
		}
		return cookies[k]
	}
	num := func(k string) int64 {
		if v := int64FromMap(m, k); v != 0 {
			return v
		}
		v, _ := strconv.ParseInt(cookies[k], 10, 64)
		return v
	}
	expiry := num("expires_at")
	if expiry == 0 {
		expiry = num("access_token_expire_time")
	}
	return Credentials{
		OpenID:       str("openid"),
		AccessToken:  str("accesstoken"),
		RefreshToken: str("refreshtoken"),
		LoginType:    defaultString(str("logintype"), "WX"),
		Nickname:     str("nickname"),
		Scope:        str("scope"),
		AppID:        str("appid"),
		Guid:         str("guid"),
		Cookie:       raw,
		ExpiresAt:    expiry,
		ExpiresIn:    num("expires_in"),
		RefreshedAt:  num("refresh_refreshed_at"),
		WXApp: WXAppCredentials{
			OpenID:       str("wxapp_openid"),
			AccessToken:  str("wxapp_accesstoken"),
			RefreshToken: str("wxapp_refreshtoken"),
			LoginType:    str("wxapp_logintype"),
			Scope:        str("wxapp_scope"),
			ExpiresAt:    num("wxapp_access_token_expire_time"),
			ExpiresIn:    num("wxapp_expires_in"),
		},
	}
}

// CookieHeader reconstructs the Cookie header sent to yybadaccess.3g.qq.com.
func (c Credentials) CookieHeader() string {
	values, order := cookieValues(c.Cookie)
	set := func(k, v string) {
		if _, ok := values[k]; !ok {
			order = append(order, k)
		}
		values[k] = v
	}
	set("openid", c.OpenID)
	set("accesstoken", c.AccessToken)
	set("refreshtoken", c.RefreshToken)
	set("logintype", c.LoginType)
	set("scope", c.Scope)
	set("guid", c.Guid)
	if c.AppID != "" {
		set("appid", c.AppID)
	}
	if c.Nickname != "" {
		set("nickname", c.Nickname)
	}
	if c.ExpiresAt > 0 {
		set("access_token_expire_time", strconv.FormatInt(c.ExpiresAt, 10))
	}
	if c.ExpiresIn > 0 {
		set("expires_in", strconv.FormatInt(c.ExpiresIn, 10))
	}
	if c.WXApp.OpenID != "" || values["wxapp_openid"] != "" {
		set("wxapp_openid", c.WXApp.OpenID)
		set("wxapp_accesstoken", c.WXApp.AccessToken)
		set("wxapp_refreshtoken", c.WXApp.RefreshToken)
		set("wxapp_logintype", c.WXApp.LoginType)
		set("wxapp_scope", c.WXApp.Scope)
		if c.WXApp.ExpiresAt > 0 {
			set("wxapp_access_token_expire_time", strconv.FormatInt(c.WXApp.ExpiresAt, 10))
		}
	}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		if values[k] != "" {
			parts = append(parts, k+"="+url.PathEscape(values[k]))
		}
	}
	return strings.Join(parts, "; ")
}

// EffectiveScope returns the active PCSDK scope string.
func (c Credentials) EffectiveScope() string {
	if c.WXApp.LoginType == "WX" && c.WXApp.OpenID != "" {
		return c.WXApp.Scope
	}
	return c.Scope
}

// HasPCSDKScope reports whether snsapi_runtime_pcsdk is granted.
func (c Credentials) HasPCSDKScope() bool {
	return hasScope(c.EffectiveScope(), sdkScope)
}

// Expired reports whether the main access token is expired within skew.
func (c Credentials) Expired(skew time.Duration) bool {
	return c.ExpiresAt <= 0 || time.Now().Add(skew).Unix() >= c.ExpiresAt
}

func hasScope(scope, want string) bool {
	scope = strings.ReplaceAll(scope, "%2C", ",")
	for _, s := range strings.FieldsFunc(scope, func(r rune) bool { return r == ',' || r == ' ' }) {
		if s == want {
			return true
		}
	}
	return false
}

var (
	ErrScopeRequired = errors.New("缺少 PCSDK 授权（snsapi_runtime_pcsdk），请重新扫码登录")
	ErrGuidRequired  = errors.New("缺少客户端 guid，请重新扫码登录")
)

// ProtocolError records a rejected HTTP status or protocol code from the login backend.
type ProtocolError struct {
	Stage      string
	Code       int
	HTTPStatus int
	Message    string
}

func (e *ProtocolError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("%s HTTP status=%d", e.Stage, e.HTTPStatus)
	}
	if strings.TrimSpace(e.Message) != "" {
		return fmt.Sprintf("%s rejected; code=%d (%s)", e.Stage, e.Code, strings.TrimSpace(e.Message))
	}
	return fmt.Sprintf("%s rejected; code=%d", e.Stage, e.Code)
}

// RequiresReauthorization reports whether the error means the user must scan QR again.
func RequiresReauthorization(err error) bool {
	if errors.Is(err, ErrScopeRequired) || errors.Is(err, ErrGuidRequired) {
		return true
	}
	var e *ProtocolError
	if !errors.As(err, &e) {
		return false
	}
	if e.HTTPStatus == 401 || e.HTTPStatus == 403 {
		return true
	}
	switch e.Code {
	case -109, -101, -102, 40001, 40014, 40188, 42001, 42002:
		return true
	}
	if e.Code < 0 && (e.Stage == "refresh_main" || e.Stage == "refresh_wxapp" || e.Stage == "refresh_main_auth") {
		return true
	}
	return false
}

// LoginBufferResult pairs a freshly minted base64 login_buffer with its credentials.
type LoginBufferResult struct {
	LoginBuffer string
	Credentials Credentials
	Refreshed   bool
}

// LoginBufferClient exchanges and refreshes OAuth cookies for WMPF login_buffer tickets.
type LoginBufferClient struct {
	httpClient *http.Client
	endpoint   string
}

func NewLoginBufferClient(timeout time.Duration) *LoginBufferClient {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return NewLoginBufferClientWithHTTPClient(&http.Client{Timeout: timeout}, DefaultYYBHost)
}

func NewLoginBufferClientWithHTTPClient(hc *http.Client, endpoint string) *LoginBufferClient {
	if hc == nil {
		hc = &http.Client{Timeout: defaultHTTPTimeout}
	}
	if strings.TrimSpace(endpoint) == "" {
		endpoint = DefaultYYBHost
	}
	return &LoginBufferClient{httpClient: hc, endpoint: strings.TrimRight(endpoint, "/")}
}

// FetchLoginBuffer exchanges PCSDK OAuth credentials for a base64 login_buffer
// accepted by IILinkAuthManager::ThirdAppLogin.
func (c *LoginBufferClient) FetchLoginBuffer(ctx context.Context, creds Credentials) (string, error) {
	token, scope, typ := creds.AccessToken, creds.Scope, creds.LoginType
	if creds.WXApp.LoginType == "WX" && creds.WXApp.OpenID != "" {
		token, scope, typ = creds.WXApp.AccessToken, creds.WXApp.Scope, creds.WXApp.LoginType
	}
	if typ != "WX" || !hasScope(scope, sdkScope) {
		return "", ErrScopeRequired
	}
	if creds.Guid == "" {
		return "", ErrGuidRequired
	}
	if token == "" {
		return "", errors.New("PCSDK access token 缺失")
	}
	obj := map[string]any{
		"extInfo": map[string]any{
			"listS": map[string]any{
				"unionid":      map[string]any{"value": []any{nil}},
				"user_id":      map[string]any{"value": []string{creds.Guid}},
				"access_token": map[string]any{"value": []string{token}},
			},
			"listI": map[string]any{
				"user_type": map[string]any{"value": []int{1}},
			},
		},
	}
	data, err := c.post(ctx, "login_buffer", c.endpoint+loginBufferPath, loginBusinessID, loginAccessKey, obj, creds)
	if err != nil {
		return "", err
	}
	values := stringSlicePath(data, "ext_info", "list_s", "login_buffer", "value")
	if len(values) == 0 || values[0] == "" {
		return "", errors.New("login_buffer 响应为空")
	}
	if decoded, err := base64.StdEncoding.DecodeString(values[0]); err != nil || len(decoded) == 0 {
		return "", errors.New("login_buffer 编码无效")
	}
	return values[0], nil
}

func (c *LoginBufferClient) updateCredentials(ctx context.Context, creds Credentials, check, sdk bool) (Credentials, error) {
	return c.updateCredentialsWithAuth(ctx, creds, check, sdk, false)
}

func (c *LoginBufferClient) updateCredentialsWithAuth(ctx context.Context, creds Credentials, check, sdk, mainUseSDKAuth bool) (Credentials, error) {
	oid, access, refresh, typ := creds.OpenID, creds.AccessToken, creds.RefreshToken, creds.LoginType
	endpoint, business, key, stage := c.endpoint+refreshTokenPath, "pc_yyb", "", "refresh_main"
	if check {
		endpoint, stage = c.endpoint+checkLoginPath, "check_main"
	} else if !sdk && mainUseSDKAuth {
		endpoint, business, key, stage = c.endpoint+sdkRefreshPath, loginBusinessID, loginAccessKey, "refresh_main_auth"
	}
	if sdk {
		oid, access, refresh, typ = creds.WXApp.OpenID, creds.WXApp.AccessToken, creds.WXApp.RefreshToken, creds.WXApp.LoginType
		endpoint, business, key, stage = c.endpoint+sdkRefreshPath, loginBusinessID, loginAccessKey, "refresh_wxapp"
	}
	if oid == "" || typ == "" {
		return creds, errors.New("登录身份缺失")
	}
	if !check && refresh == "" {
		return creds, errors.New("refresh_token 缺失")
	}
	obj := map[string]any{
		"userInfo": map[string]any{
			"openId":       oid,
			"refreshToken": refresh,
			"accessToken":  access,
			"loginType":    typ,
		},
	}
	data, err := c.post(ctx, stage, endpoint, business, key, obj, creds)
	if err != nil {
		return creds, err
	}
	info, ok := data["user_info"].(map[string]any)
	if !ok {
		return creds, errors.New("续期响应缺少 user_info")
	}
	token := stringFromMap(info, "access_token")
	expires := int64FromMap(info, "expires_in")
	preserveExpiry := check && expires == 0 && creds.ExpiresAt > time.Now().Unix()
	if token == "" || (!preserveExpiry && expires <= 0) || expires > 365*86400 {
		return creds, errors.New("续期响应缺少有效 token 生命周期")
	}
	if returned := stringFromMap(info, "open_id"); returned != "" && returned != oid {
		return creds, errors.New("续期响应 open_id 不匹配")
	}
	if returned := stringFromMap(info, "login_type"); returned != "" && returned != typ {
		return creds, errors.New("续期响应 login_type 不匹配")
	}
	rt := stringFromMap(info, "refresh_token")
	now := time.Now().Unix()
	if sdk {
		creds.WXApp.AccessToken = token
		creds.WXApp.ExpiresIn = expires
		creds.WXApp.ExpiresAt = now + expires
		if rt != "" {
			creds.WXApp.RefreshToken = rt
		}
	} else {
		creds.AccessToken = token
		if !preserveExpiry {
			creds.ExpiresIn = expires
			creds.ExpiresAt = now + expires
		}
		if rt != "" {
			creds.RefreshToken = rt
		}
	}
	creds.RefreshedAt = now
	creds.Cookie = creds.CookieHeader()
	return creds, nil
}

// RefreshLoginBufferWithCheckpoint checks or refreshes tokens as needed,
// checkpoints each rotation through save, then fetches a fresh login_buffer.
func (c *LoginBufferClient) RefreshLoginBufferWithCheckpoint(ctx context.Context, creds Credentials, save func(Credentials) error) (LoginBufferResult, error) {
	result := LoginBufferResult{Credentials: creds}
	checkpoint := func(updated Credentials) error {
		result.Credentials = updated
		result.Refreshed = true
		if save != nil {
			return save(updated)
		}
		return nil
	}
	if creds.OpenID != "" {
		check := creds.AccessToken != "" && !creds.Expired(time.Hour)
		updated, err := c.updateCredentials(ctx, creds, check, false)
		if err != nil && !check && creds.WXApp.OpenID == "" && creds.HasPCSDKScope() {
			// Standalone PCSDK QR login stores snsapi_runtime_pcsdk credentials on
			// top-level Credentials; fall back to the signed pc_yyb_auth refresh
			// endpoint if pc_yyb rejects the refresh token.
			if fallback, fbErr := c.updateCredentialsWithAuth(ctx, creds, false, false, true); fbErr == nil {
				updated, err = fallback, nil
			}
		}
		if err != nil {
			return result, err
		}
		if err = checkpoint(updated); err != nil {
			return result, fmt.Errorf("保存凭据失败: %w", err)
		}
		creds = updated
	}
	if creds.WXApp.LoginType == "WX" && creds.WXApp.OpenID != "" &&
		(creds.WXApp.AccessToken == "" || creds.WXApp.ExpiresAt <= time.Now().Add(time.Hour).Unix()) {
		updated, err := c.updateCredentials(ctx, creds, false, true)
		if err != nil {
			return result, err
		}
		if err = checkpoint(updated); err != nil {
			return result, fmt.Errorf("保存凭据失败: %w", err)
		}
		creds = updated
	}
	lb, err := c.FetchLoginBuffer(ctx, creds)
	result.LoginBuffer = lb
	return result, err
}

// FetchUserInfo queries nickname/profile from the YYB user info endpoint.
func (c *LoginBufferClient) FetchUserInfo(ctx context.Context, creds Credentials) (map[string]any, error) {
	typ := "2"
	if creds.LoginType == "QC" {
		typ = "1"
	}
	var data map[string]any
	err := c.requestJSON(ctx, http.MethodGet, c.endpoint+userInfoPath, nil, map[string]string{
		"Ual-Access-Access-Token": creds.AccessToken,
		"Ual-Access-Login-Type":   typ,
		"Ual-Access-Openid":       creds.OpenID,
		"Cookie":                  creds.CookieHeader(),
		"Origin":                  "https://pc.yyb.qq.com",
		"Referer":                 "https://pc.yyb.qq.com/",
	}, &data)
	if err != nil {
		return nil, err
	}
	if err = responseCode(data, "ret", "user_info"); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *LoginBufferClient) post(ctx context.Context, stage, endpoint, business, key string, obj any, creds Credentials) (map[string]any, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, errors.New("编码登录请求失败")
	}
	ts, nonce := timestampMS(), nonce4()
	var data map[string]any
	err = c.requestJSON(ctx, http.MethodPost, endpoint, body, map[string]string{
		"Content-Type":          "application/json",
		"Ual-Access-Businessid": business,
		"Ual-Access-Timestamp":  ts,
		"Ual-Access-Nonce":      nonce,
		"Ual-Access-Signature":  signMD5(string(body), nonce, ts, key),
		"Cookie":                creds.CookieHeader(),
		"Origin":                "https://pc.yyb.qq.com",
		"Referer":               "https://pc.yyb.qq.com/",
	}, &data)
	if err != nil {
		return nil, err
	}
	if err = responseCode(data, "code", stage); err != nil {
		return nil, err
	}
	return data, nil
}

func responseCode(data map[string]any, field, stage string) error {
	v, ok := data[field].(float64)
	if !ok || v != float64(int(v)) {
		return errors.New(stage + " 响应缺少数字状态码")
	}
	if v != 0 {
		msg := stringFromMap(data, "msg")
		if msg == "" {
			msg = stringFromMap(data, "message")
		}
		if msg == "" {
			msg = stringFromMap(data, "errmsg")
		}
		return &ProtocolError{Stage: stage, Code: int(v), Message: msg}
	}
	return nil
}

func (c *LoginBufferClient) requestJSON(ctx context.Context, method, targetURL string, body []byte, headers map[string]string, out any) error {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, rdr)
	if err != nil {
		return errors.New("登录请求地址无效")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("登录请求连接失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &ProtocolError{Stage: "login", HTTPStatus: resp.StatusCode}
	}
	const maxResponse = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return errors.New("读取登录响应失败")
	}
	if len(data) > maxResponse {
		return errors.New("登录响应超限")
	}
	if err = json.Unmarshal(data, out); err != nil {
		return errors.New("解析登录响应 JSON 失败")
	}
	return nil
}

func timestampMS() string { return strconv.FormatInt(time.Now().UnixMilli(), 10) }

func nonce4() string { return strconv.Itoa(rand.Intn(10000)) }

func signMD5(body, nonce, ts, key string) string {
	sum := md5.Sum([]byte(body + ts + key + nonce))
	return hex.EncodeToString(sum[:])
}

func stringSlicePath(m map[string]any, path ...string) []string {
	var cur any = m
	for _, p := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[p]
	}
	arr, ok := cur.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func int64FromMap(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	default:
		return 0
	}
}

func defaultString(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
