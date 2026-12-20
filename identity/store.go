package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"lansu/db"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Cookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain,omitempty"`
	Path     string  `json:"path,omitempty"`
	Expires  float64 `json:"expires,omitempty"`
	HTTPOnly bool    `json:"httpOnly,omitempty"`
	Secure   bool    `json:"secure,omitempty"`
	SameSite string  `json:"sameSite,omitempty"`
}
type Credentials struct {
	Username       string            `json:"username,omitempty"`
	Password       string            `json:"password,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Cookies        []Cookie          `json:"cookies,omitempty"`
	LocalStorage   map[string]string `json:"local_storage,omitempty"`
	SessionStorage map[string]string `json:"session_storage,omitempty"`
}
type Probe struct {
	URL             string `json:"url"`
	SubjectPath     string `json:"subject_path"`
	ExpectedSubject string `json:"expected_subject"`
	RolePath        string `json:"role_path,omitempty"`
	ExpectedRole    string `json:"expected_role,omitempty"`
}
type Login struct {
	URL           string `json:"url,omitempty"`
	UsernameField string `json:"username_field,omitempty"`
	PasswordField string `json:"password_field,omitempty"`
	BodyType      string `json:"body_type,omitempty"`
	TokenPath     string `json:"token_path,omitempty"`
	TokenHeader   string `json:"token_header,omitempty"`
	TokenPrefix   string `json:"token_prefix,omitempty"`
}
type KeepaliveConfig struct {
	Enabled             bool      `json:"enabled"`
	IntervalMinutes     int       `json:"interval_minutes,omitempty"` // default 8, range 3..60
	URL                 string    `json:"url,omitempty"`              // optional refresh URL; defaults to Probe.URL or Origin
	SyncToLoot          bool      `json:"sync_to_loot,omitempty"`     // also sync refreshed Cookie header to task loot
	LastRefreshedAt     time.Time `json:"last_refreshed_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	RefreshCount        int       `json:"refresh_count,omitempty"`
	ProfileDirReady     bool      `json:"profile_dir_ready,omitempty"`
	MirrorFromTaskID    int64     `json:"mirror_from_task_id,omitempty"`
	MirrorFromProfileID string    `json:"mirror_from_profile_id,omitempty"`
}

func NormalizeKeepaliveConfig(cfg KeepaliveConfig) KeepaliveConfig {
	if cfg.IntervalMinutes <= 0 {
		cfg.IntervalMinutes = 8
	}
	if cfg.IntervalMinutes < 3 {
		cfg.IntervalMinutes = 3
	}
	if cfg.IntervalMinutes > 60 {
		cfg.IntervalMinutes = 60
	}
	cfg.URL = strings.TrimSpace(cfg.URL)
	return cfg
}

type Profile struct {
	ID             string          `json:"id"`
	TaskID         int64           `json:"task_id"`
	Label          string          `json:"label"`
	Origin         string          `json:"origin"`
	Login          Login           `json:"login"`
	Probe          Probe           `json:"probe"`
	State          string          `json:"state"`
	Subject        string          `json:"subject,omitempty"`
	Role           string          `json:"role,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	VerifiedAt     time.Time       `json:"verified_at,omitempty"`
	ValidUntil     time.Time       `json:"valid_until,omitempty"`
	Version        int64           `json:"version"`
	BrowserOrigins []string        `json:"browser_origins,omitempty"`
	HasPassword    bool            `json:"has_password"`
	CookieCount    int             `json:"cookie_count"`
	HeaderCount    int             `json:"header_count"`
	ScopeDomains   string          `json:"scope_domains,omitempty"`
	Keepalive      KeepaliveConfig `json:"keepalive,omitempty"`
}
type Import struct {
	Label          string      `json:"label"`
	Origin         string      `json:"origin"`
	Login          Login       `json:"login"`
	Probe          Probe       `json:"probe"`
	Credentials    Credentials `json:"credentials"`
	BrowserOrigins []string    `json:"browser_origins,omitempty"`
}
type Store struct {
	DB        *db.DB
	Directory string
	Client    *http.Client
}

func Origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Fragment != "" || strings.ContainsAny(raw, "\r\n\t\\") {
		return "", errors.New("目标地址无效")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}
func sameOrigin(raw, origin string) bool {
	value, err := Origin(raw)
	return err == nil && value == origin
}
func (s *Store) key() ([]byte, error) {
	directory := filepath.Join(s.Directory, "runtime", "identities")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, errors.New("身份密钥目录不可用")
	}
	path := filepath.Join(directory, "identity.key")
	if raw, err := os.ReadFile(path); err == nil {
		return unprotectKey(raw)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	protected, err := protectKey(key)
	if err != nil {
		return nil, errors.New("身份密钥保护不可用")
	}
	file, err := os.CreateTemp(directory, ".identity-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(protected); err != nil {
		file.Close()
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	if err = os.Link(file.Name(), path); err != nil {
		raw, e := os.ReadFile(path)
		if e != nil {
			return nil, errors.New("身份密钥不可用")
		}
		return unprotectKey(raw)
	}
	return key, nil
}
func (s *Store) seal(taskID int64, id string, credentials Credentials) ([]byte, error) {
	key, err := s.key()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(credentials)
	return gcm.Seal(nonce, nonce, raw, []byte(fmt.Sprintf("%d/%s", taskID, id))), nil
}
func (s *Store) open(row db.AuthProfileRecord) (Credentials, error) {
	var out Credentials
	key, err := s.key()
	if err != nil {
		return out, err
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if len(row.Sealed) < gcm.NonceSize() {
		return out, errors.New("身份存储不可用")
	}
	raw, err := gcm.Open(nil, row.Sealed[:gcm.NonceSize()], row.Sealed[gcm.NonceSize():], []byte(fmt.Sprintf("%d/%s", row.TaskID, row.ID)))
	if err != nil {
		return out, errors.New("身份存储无法解密")
	}
	if json.Unmarshal(raw, &out) != nil {
		return out, errors.New("身份存储无效")
	}
	return out, nil
}
func (s *Store) List(ctx context.Context, taskID int64) ([]Profile, error) {
	rows, err := s.DB.AuthProfiles(ctx, taskID)
	if err != nil {
		return nil, err
	}
	out := []Profile{}
	for _, row := range rows {
		var p Profile
		if json.Unmarshal(row.Metadata, &p) != nil {
			return nil, errors.New("身份配置无效")
		}
		p.Version = row.Version
		if p.State == "verified" && time.Now().After(p.ValidUntil) {
			p.State = "expired"
			p.Reason = "需要重新确认当前身份"
		}
		if u, uerr := url.Parse(p.Origin); uerr == nil && u != nil && isGoogleAuthHost(u.Hostname()) {
			p.ScopeDomains = "*.google.com, *.googleapis.com（Google 根票据通吃全部 Google 业务子域，可直接传给 auth_request / apitest）"
		}
		out = append(out, p)
	}
	return out, nil
}
func (s *Store) Load(ctx context.Context, taskID int64, id string) (Profile, Credentials, error) {
	var p Profile
	row, err := s.DB.AuthProfile(ctx, taskID, id)
	if err != nil {
		return p, Credentials{}, errors.New("身份引用不存在于当前任务")
	}
	if json.Unmarshal(row.Metadata, &p) != nil {
		return p, Credentials{}, errors.New("身份配置无效")
	}
	p.Version = row.Version
	c, err := s.open(row)
	return p, c, err
}
func (s *Store) save(ctx context.Context, p Profile, c Credentials) (Profile, error) {
	if err := validateCredentials(p.Origin, c); err != nil {
		return p, err
	}
	p.HasPassword = c.Password != ""
	p.CookieCount = len(c.Cookies)
	p.HeaderCount = len(c.Headers)
	sealed, err := s.seal(p.TaskID, p.ID, c)
	if err != nil {
		return p, err
	}
	raw, _ := json.Marshal(p)
	version, err := s.DB.SaveAuthProfile(ctx, db.AuthProfileRecord{ID: p.ID, TaskID: p.TaskID, Metadata: raw, Sealed: sealed, Version: p.Version})
	p.Version = version
	return p, err
}
func (s *Store) Import(ctx context.Context, taskID int64, input Import) (Profile, error) {
	var p Profile
	origin, err := Origin(input.Origin)
	if err != nil {
		return p, err
	}
	if len(input.Label) == 0 || len(input.Label) > 120 || len(input.Probe.ExpectedSubject) > 256 || input.Probe.ExpectedSubject == "" || input.Probe.SubjectPath == "" || !sameOrigin(input.Probe.URL, origin) {
		return p, errors.New("需提供身份名称、同源身份探针及预期用户标识")
	}
	if input.Login.URL != "" && !sameOrigin(input.Login.URL, origin) {
		return p, errors.New("登录接口必须属于身份目标源")
	}
	if len(input.BrowserOrigins) > 8 {
		return p, errors.New("浏览器附加源过多")
	}
	origins := []string{origin}
	for _, raw := range input.BrowserOrigins {
		value, e := Origin(raw)
		if e != nil {
			return p, e
		}
		origins = append(origins, value)
	}
	if err = validateCredentials(origin, input.Credentials); err != nil {
		return p, err
	}
	p = Profile{ID: "identity-" + uuid.NewString(), TaskID: taskID, Label: input.Label, Origin: origin, Probe: input.Probe, Login: input.Login, BrowserOrigins: origins, State: "unverified", Reason: "已导入，尚未确认服务端当前身份"}
	return s.save(ctx, p, input.Credentials)
}
func validateCredentials(origin string, c Credentials) error {
	raw, _ := json.Marshal(c)
	if len(raw) > 262144 || len(c.Cookies) > 100 || len(c.Headers) > 32 {
		return errors.New("登录态超过存储预算")
	}
	for key, value := range c.Headers {
		if !validHeader(key) || strings.ContainsAny(value, "\r\n") || strings.EqualFold(key, "host") || strings.EqualFold(key, "proxy-authorization") || strings.EqualFold(key, "cookie") || strings.EqualFold(key, "content-length") {
			return errors.New("认证请求头格式无效；Cookie 请使用 cookies 字段")
		}
	}
	for _, cookie := range c.Cookies {
		if !validHeader(cookie.Name) || strings.ContainsAny(cookie.Value, "\r\n;") {
			return errors.New("Cookie格式无效")
		}
		if cookie.Domain != "" {
			u, _ := url.Parse(origin)
			domain := strings.TrimPrefix(strings.ToLower(cookie.Domain), ".")
			host := strings.ToLower(u.Hostname())
			if host != domain && !strings.HasSuffix(host, "."+domain) {
				return errors.New("Cookie域不属于目标源")
			}
		}
	}
	return nil
}
func validHeader(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_"+string(rune(96))+"|~", r)) {
			return false
		}
	}
	return true
}
func (s *Store) Replace(ctx context.Context, taskID int64, id string, version int64, c Credentials) (Profile, error) {
	p, _, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, err
	}
	if p.Version != version {
		return p, errors.New("身份配置版本已变化")
	}
	if err = validateCredentials(p.Origin, c); err != nil {
		return p, err
	}
	p.State = "unverified"
	p.Subject = ""
	p.Role = ""
	p.ValidUntil = time.Time{}
	p.Reason = "登录态已更新，需重新验证"
	return s.save(ctx, p, c)
}

// UpdateKeepalive updates the persistent-browser keepalive configuration without
// altering stored credentials or breaking current verification state.
func (s *Store) UpdateKeepalive(ctx context.Context, taskID int64, id string, mutate func(*KeepaliveConfig)) (Profile, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, err
	}
	if mutate != nil {
		mutate(&p.Keepalive)
	}
	p.Keepalive = NormalizeKeepaliveConfig(p.Keepalive)
	return s.save(ctx, p, c)
}

// RefreshCookiesFromKeeper merges fresh cookies captured from the persistent
// real-Chrome profile back into the encrypted identity vault, preserving saved
// username/password/headers and updating keepalive metadata.
func (s *Store) RefreshCookiesFromKeeper(ctx context.Context, taskID int64, id string, cookies []Cookie, mutateKA func(*KeepaliveConfig)) (Profile, Credentials, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, c, err
	}
	if len(cookies) > 0 {
		c.Cookies = cookies
	}
	if err = validateCredentials(p.Origin, c); err != nil {
		return p, c, err
	}
	if mutateKA != nil {
		mutateKA(&p.Keepalive)
	}
	p.Keepalive = NormalizeKeepaliveConfig(p.Keepalive)
	saved, err := s.save(ctx, p, c)
	return saved, c, err
}

// MarkKeeperVerified records that a live persistent-browser refresh confirmed
// an authenticated session (e.g. Google Console loaded without ServiceLogin
// redirect or ESF 500) and refreshes ValidUntil for another verify window.
func (s *Store) MarkKeeperVerified(ctx context.Context, taskID int64, id, subject, reason string) (Profile, error) {
	p, c, err := s.Load(ctx, taskID, id)
	if err != nil {
		return p, err
	}
	p.State = "verified"
	if strings.TrimSpace(subject) != "" {
		p.Subject = strings.TrimSpace(subject)
	} else if p.Subject == "" {
		p.Subject = p.Probe.ExpectedSubject
	}
	p.VerifiedAt = time.Now().UTC()
	p.ValidUntil = computeValidUntil(p.VerifiedAt, c.Cookies)
	if strings.TrimSpace(reason) != "" {
		p.Reason = reason
	}
	return s.save(ctx, p, c)
}

func cookieMatchesOriginHost(cookieDomain, origin string) bool {
	if strings.TrimSpace(cookieDomain) == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u == nil {
		return false
	}
	dom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cookieDomain)), ".")
	host := strings.ToLower(u.Hostname())
	return host == dom || strings.HasSuffix(host, "."+dom)
}

// CloneProfile copies (or idempotently updates) a verified/logged-in identity
// from srcTaskID into dstTaskID, re-sealing credentials under dstTaskID's AAD
// and recording MirrorFromTaskID/MirrorFromProfileID so every future keepalive
// tick on the source profile automatically fans out fresh cookies to dstTaskID.
func (s *Store) CloneProfile(ctx context.Context, srcTaskID int64, srcProfileID string, dstTaskID int64, targetOriginOverride string, syncToLoot bool) (Profile, Credentials, error) {
	if srcTaskID <= 0 || dstTaskID <= 0 || srcTaskID == dstTaskID {
		return Profile{}, Credentials{}, errors.New("源任务与目标任务必须为不同的有效任务")
	}
	srcP, srcC, err := s.Load(ctx, srcTaskID, srcProfileID)
	if err != nil {
		return Profile{}, Credentials{}, err
	}

	dstOrigin := srcP.Origin
	dstProbe := srcP.Probe
	dstLogin := srcP.Login
	dstBrowserOrigins := append([]string(nil), srcP.BrowserOrigins...)
	dstCreds := srcC
	dstCreds.Cookies = nil

	if override := strings.TrimSpace(targetOriginOverride); override != "" {
		norm, oerr := Origin(override)
		if oerr != nil {
			return Profile{}, Credentials{}, oerr
		}
		dstOrigin = norm
		if !sameOrigin(dstProbe.URL, dstOrigin) {
			dstProbe.URL = dstOrigin + "/"
		}
		if dstLogin.URL != "" && !sameOrigin(dstLogin.URL, dstOrigin) {
			dstLogin.URL = ""
		}
		hasOrigin := false
		for _, bo := range dstBrowserOrigins {
			if bo == dstOrigin {
				hasOrigin = true
				break
			}
		}
		if !hasOrigin && len(dstBrowserOrigins) < 8 {
			dstBrowserOrigins = append([]string{dstOrigin}, dstBrowserOrigins...)
		}
	}

	for _, ck := range srcC.Cookies {
		if cookieMatchesOriginHost(ck.Domain, dstOrigin) {
			dstCreds.Cookies = append(dstCreds.Cookies, ck)
		}
	}
	if len(dstCreds.Cookies) == 0 && len(dstCreds.Headers) == 0 && dstCreds.Password == "" {
		return Profile{}, Credentials{}, fmt.Errorf("源身份 %s 中没有适用于目标源 %s 的 Cookie 或凭据", srcP.Label, dstOrigin)
	}

	// Idempotent update if dstTaskID already has a mirror pointing to the same source + origin.
	existingList, _ := s.List(ctx, dstTaskID)
	var existing *Profile
	for i := range existingList {
		cand := &existingList[i]
		if cand.Keepalive.MirrorFromTaskID == srcTaskID &&
			cand.Keepalive.MirrorFromProfileID == srcProfileID &&
			cand.Origin == dstOrigin {
			existing = cand
			break
		}
	}

	now := time.Now().UTC()
	var dstP Profile
	if existing != nil {
		loaded, _, lerr := s.Load(ctx, dstTaskID, existing.ID)
		if lerr == nil {
			dstP = loaded
		}
	}
	if dstP.ID == "" {
		dstP = Profile{
			ID:     "identity-" + uuid.NewString(),
			TaskID: dstTaskID,
		}
	}
	dstP.Label = srcP.Label
	dstP.Origin = dstOrigin
	dstP.Login = dstLogin
	dstP.Probe = dstProbe
	dstP.BrowserOrigins = dstBrowserOrigins
	dstP.Subject = srcP.Subject
	dstP.Role = srcP.Role
	if srcP.State == "verified" && dstOrigin == srcP.Origin {
		dstP.State = "verified"
		dstP.VerifiedAt = now
		dstP.ValidUntil = computeValidUntil(now, dstCreds.Cookies)
		dstP.Reason = fmt.Sprintf("已从任务 #%d 同步已核对身份（联动保活）", srcTaskID)
	} else {
		dstP.State = "unverified"
		dstP.VerifiedAt = time.Time{}
		dstP.ValidUntil = time.Time{}
		dstP.Reason = fmt.Sprintf("已从任务 #%d 同步凭据，待在目标源核对", srcTaskID)
	}
	ka := NormalizeKeepaliveConfig(srcP.Keepalive)
	ka.Enabled = false // Only source task runs Chrome; mirrors receive live fan-out updates.
	ka.ProfileDirReady = false
	ka.MirrorFromTaskID = srcTaskID
	ka.MirrorFromProfileID = srcProfileID
	ka.SyncToLoot = syncToLoot
	ka.LastRefreshedAt = now
	ka.LastError = ""
	ka.RefreshCount++
	dstP.Keepalive = ka

	saved, serr := s.save(ctx, dstP, dstCreds)
	return saved, dstCreds, serr
}

// ApplyMirrorRefresh updates a mirrored identity's encrypted cookies & validity
// window when its upstream source profile completes a keepalive refresh.
func (s *Store) ApplyMirrorRefresh(ctx context.Context, dstTaskID int64, dstProfileID string, freshCookies []Cookie, srcState, srcSubject string, srcValidUntil time.Time) (Profile, Credentials, error) {
	p, c, err := s.Load(ctx, dstTaskID, dstProfileID)
	if err != nil {
		return p, c, err
	}
	var matched []Cookie
	for _, ck := range freshCookies {
		if cookieMatchesOriginHost(ck.Domain, p.Origin) {
			matched = append(matched, ck)
		}
	}
	if len(matched) == 0 {
		return p, c, errors.New("联动刷新未匹配到目标源 Cookie")
	}
	c.Cookies = matched
	now := time.Now().UTC()
	if srcState == "verified" {
		p.State = "verified"
		if strings.TrimSpace(srcSubject) != "" {
			p.Subject = srcSubject
		}
		p.VerifiedAt = now
		if srcValidUntil.After(now) {
			p.ValidUntil = srcValidUntil
		} else {
			p.ValidUntil = computeValidUntil(now, c.Cookies)
		}
		p.Reason = fmt.Sprintf("跟随任务 #%d 自动联动保活已刷新", p.Keepalive.MirrorFromTaskID)
	}
	p.Keepalive.LastRefreshedAt = now
	p.Keepalive.LastError = ""
	p.Keepalive.RefreshCount++
	saved, err := s.save(ctx, p, c)
	return saved, c, err
}
