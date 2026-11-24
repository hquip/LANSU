package wxauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultOAuthURL     = "https://open.weixin.qq.com/connect/qrconnect"
	DefaultCallbackURL  = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth"
	DefaultQRBase       = "https://open.weixin.qq.com/connect/qrcode/"
	DefaultLongPollBase = "https://long.open.weixin.qq.com/connect/l/qrconnect"
)

var (
	uuidRE = regexp.MustCompile(`/connect/qrcode/([^"'>\s]+)`)
	errRE  = regexp.MustCompile(`wx_errcode\s*=\s*(\d+)`)
	codeRE = regexp.MustCompile(`wx_code\s*=\s*'([^']*)'`)
)

// QRSession tracks one in-flight WeChat QR OAuth handshake.
type QRSession struct {
	ID            string
	WXUUID        string
	QRCodeURL     string
	CreatedAt     time.Time
	HTTPClient    *http.Client
	Jar           http.CookieJar
	ImageBytes    []byte
	AuthorizeCode string
	ClientGuid    string
	callbackDone  bool
	Credentials   *Credentials
	LoginBuffer   string
	Status        string
	Error         string
	mu            sync.Mutex
}

// PollResult reports one long-poll tick on a QRSession.
type PollResult struct {
	Status  string `json:"status"`
	ErrCode *int   `json:"errcode,omitempty"`
	Code    string `json:"-"`
	Message string `json:"message,omitempty"`
}

// QRClient executes the WeChat open-platform QR OAuth flow and exchanges the
// resulting cookies for a WMPF login_buffer.
type QRClient struct {
	timeout      time.Duration
	loginBuffers *LoginBufferClient
	oauthURL     string
	callbackURL  string
	qrBase       string
	longPollBase string
	transport    http.RoundTripper
	guidOnce     sync.Once
	guid         string
	guidErr      error
}

func NewQRClient(timeout time.Duration) *QRClient {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return &QRClient{
		timeout:      timeout,
		loginBuffers: NewLoginBufferClient(timeout),
		oauthURL:     DefaultOAuthURL,
		callbackURL:  DefaultCallbackURL,
		qrBase:       DefaultQRBase,
		longPollBase: DefaultLongPollBase,
	}
}

func (c *QRClient) LoginBuffers() *LoginBufferClient { return c.loginBuffers }

func (c *QRClient) clientGuid() (string, error) {
	c.guidOnce.Do(func() { c.guid, c.guidErr = randomHex(16) })
	if c.guidErr != nil {
		return "", fmt.Errorf("生成客户端标识失败: %w", c.guidErr)
	}
	return c.guid, nil
}

// CreateSession fetches the WeChat QR OAuth page, extracts the QR uuid, and
// downloads the QR image bytes.
func (c *QRClient) CreateSession(ctx context.Context) (*QRSession, error) {
	guid, err := c.clientGuid()
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if cbURL, err := url.Parse(c.callbackURL); err == nil {
		jar.SetCookies(cbURL, []*http.Cookie{{Name: "guid", Value: guid, Path: "/", Secure: cbURL.Scheme == "https"}})
	}
	hc := &http.Client{Timeout: c.timeout, Jar: jar, Transport: c.transport}
	u := c.oauthURL + "?" + url.Values{
		"appid":         {pcsdkOpenAppID},
		"redirect_uri":  {c.callbackURL + "?login_type=WX"},
		"response_type": {"code"},
		"scope":         {"snsapi_login,snsapi_runtime_pcsdk"},
		"state":         {guid},
		"fast_login":    {"1"},
		"self_redirect": {"true"},
	}.Encode() + "#wechat_redirect"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求微信扫码页面失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("微信扫码页面 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("读取微信扫码页面失败: %w", err)
	}
	m := uuidRE.FindStringSubmatch(string(body))
	if len(m) < 2 {
		return nil, fmt.Errorf("未能从微信 OAuth 页面解析二维码 uuid")
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	wxuuid := m[1]
	sess := &QRSession{
		ID:         id,
		ClientGuid: guid,
		WXUUID:     wxuuid,
		QRCodeURL:  c.qrBase + wxuuid,
		CreatedAt:  time.Now(),
		HTTPClient: hc,
		Jar:        jar,
		Status:     "pending",
	}
	img, err := c.FetchQRCodeImage(ctx, sess)
	if err != nil {
		return nil, err
	}
	sess.ImageBytes = img
	return sess, nil
}

// FetchQRCodeImage downloads the QR image for an active session.
func (c *QRClient) FetchQRCodeImage(ctx context.Context, sess *QRSession) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sess.QRCodeURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载二维码图片失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("二维码图片 HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2<<20))
}

// PollQRCode performs one long-poll request against WeChat QR connect.
func (c *QRClient) PollQRCode(ctx context.Context, sess *QRSession) (PollResult, error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.LoginBuffer != "" {
		return PollResult{Status: "confirmed"}, nil
	}
	if sess.AuthorizeCode != "" {
		code := 405
		return PollResult{Status: "authorized", ErrCode: &code, Code: sess.AuthorizeCode}, nil
	}
	u := c.longPollBase + "?" + url.Values{
		"uuid": {sess.WXUUID},
		"_":    {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	}.Encode()
	reqCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return PollResult{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return PollResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	text := string(body)
	errcode, code := parsePoll(text)
	switch {
	case errcode != nil && *errcode == 408:
		sess.Status = "pending"
		return PollResult{Status: "pending", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 404:
		sess.Status = "scanned"
		return PollResult{Status: "scanned", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 403:
		sess.Status = "cancelled"
		return PollResult{Status: "cancelled", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 402:
		sess.Status = "expired"
		return PollResult{Status: "expired", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 405 && code != "":
		sess.AuthorizeCode = code
		sess.Status = "authorized"
		return PollResult{Status: "authorized", ErrCode: errcode, Code: code}, nil
	default:
		sess.Status = "unknown"
		if len(text) > 200 {
			text = text[:200]
		}
		sess.Error = text
		return PollResult{Status: "unknown", ErrCode: errcode, Code: code, Message: text}, nil
	}
}

// GetLoginBuffer completes the OAuth callback and exchanges the PCSDK cookie
// jar for a WMPF login_buffer.
func (c *QRClient) GetLoginBuffer(ctx context.Context, sess *QRSession) (LoginBufferResult, error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.LoginBuffer != "" && sess.Credentials != nil {
		return LoginBufferResult{LoginBuffer: sess.LoginBuffer, Credentials: *sess.Credentials}, nil
	}
	if sess.AuthorizeCode == "" {
		return LoginBufferResult{}, fmt.Errorf("二维码尚未授权确认")
	}
	var creds Credentials
	var err error
	if sess.Credentials != nil {
		creds = *sess.Credentials
	} else {
		if sess.callbackDone {
			return LoginBufferResult{}, fmt.Errorf("OAuth 回调已消费但未拿到凭据，请重新生成二维码")
		}
		if sess.ClientGuid == "" {
			sess.ClientGuid, err = c.clientGuid()
			if err != nil {
				return LoginBufferResult{}, err
			}
		}
		cb := c.callbackURL + "?" + url.Values{
			"login_type": {"WX"},
			"code":       {sess.AuthorizeCode},
			"state":      {sess.ClientGuid},
		}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cb, nil)
		if err != nil {
			return LoginBufferResult{}, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Referer", "https://pc.yyb.qq.com/")
		resp, err := sess.HTTPClient.Do(req)
		if err != nil {
			return LoginBufferResult{}, fmt.Errorf("OAuth 回调连接失败: %w", err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			return LoginBufferResult{}, fmt.Errorf("OAuth 回调 HTTP %d", resp.StatusCode)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		sess.callbackDone = true
		creds, err = credentialsFromJar(sess.Jar, c.loginBuffers.endpoint+loginBufferPath)
		if err != nil {
			return LoginBufferResult{}, err
		}
		sess.Credentials = &creds
	}
	lb, err := c.loginBuffers.FetchLoginBuffer(ctx, creds)
	if err != nil {
		return LoginBufferResult{}, err
	}
	sess.Credentials = &creds
	sess.LoginBuffer = lb
	sess.Status = "confirmed"
	return LoginBufferResult{LoginBuffer: lb, Credentials: creds}, nil
}

// DataURIJPEG wraps raw image bytes into a data URI suitable for <img src>.
func DataURIJPEG(data []byte) string {
	mime := http.DetectContentType(data)
	if !strings.HasPrefix(mime, "image/") {
		mime = "image/jpeg"
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
}

func parsePoll(text string) (*int, string) {
	var out *int
	if m := errRE.FindStringSubmatch(text); len(m) == 2 {
		n, _ := strconv.Atoi(m[1])
		out = &n
	}
	code := ""
	if m := codeRE.FindStringSubmatch(text); len(m) == 2 {
		code = m[1]
	}
	return out, code
}

func credentialsFromJar(jar http.CookieJar, targetURL string) (Credentials, error) {
	target, _ := url.Parse(targetURL)
	parts := []string{}
	seen := map[string]bool{}
	for _, ck := range jar.Cookies(target) {
		key := strings.ToLower(ck.Name)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		parts = append(parts, key+"="+ck.Value)
	}
	creds := CredentialsFromMap(map[string]any{"cookie": strings.Join(parts, "; ")})
	if creds.OpenID == "" || creds.AccessToken == "" {
		if creds.WXApp.OpenID == "" || creds.WXApp.AccessToken == "" {
			return creds, fmt.Errorf("OAuth 回调未返回登录 Cookie")
		}
	}
	if !creds.HasPCSDKScope() {
		return creds, ErrScopeRequired
	}
	if creds.Guid == "" {
		guid, err := randomHex(16)
		if err != nil {
			return creds, fmt.Errorf("生成客户端标识失败: %w", err)
		}
		creds.Guid = guid
		jar.SetCookies(target, []*http.Cookie{{Name: "guid", Value: guid, Path: "/", Secure: target.Scheme == "https", MaxAge: 90 * 86400}})
	}
	now := time.Now().Unix()
	if creds.ExpiresAt == 0 && creds.AccessToken != "" {
		if creds.ExpiresIn <= 0 {
			creds.ExpiresIn = 7200
		}
		creds.ExpiresAt = now + creds.ExpiresIn
	}
	if creds.WXApp.ExpiresAt == 0 && creds.WXApp.AccessToken != "" {
		if creds.WXApp.ExpiresIn <= 0 {
			creds.WXApp.ExpiresIn = 7200
		}
		creds.WXApp.ExpiresAt = now + creds.WXApp.ExpiresIn
	}
	creds.Cookie = creds.CookieHeader()
	return creds, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
