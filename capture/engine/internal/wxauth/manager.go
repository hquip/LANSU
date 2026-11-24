package wxauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Status summarizes the standalone PCSDK login state without exposing secrets.
type Status struct {
	LoggedIn       bool   `json:"logged_in"`
	Nickname       string `json:"nickname,omitempty"`
	OpenID         string `json:"openid,omitempty"`
	Scope          string `json:"scope,omitempty"`
	HasPCSDKScope  bool   `json:"has_pcsdk_scope"`
	HasLoginBuffer bool   `json:"has_login_buffer"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	Expired        bool   `json:"expired"`
	RefreshedAt    int64  `json:"refreshed_at,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`
	PersistPath    string `json:"persist_path,omitempty"`
}

// QRStartResult is returned when a new QR login session is created.
type QRStartResult struct {
	SessionID    string `json:"session_id"`
	WXUUID       string `json:"wx_uuid"`
	QRCodeURL    string `json:"qr_url"`
	ImageDataURI string `json:"image_data_uri"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
}

// QRPollResponse wraps a poll tick plus post-confirmation login status.
type QRPollResponse struct {
	SessionID string `json:"session_id"`
	Status    string `json:"status"`
	ErrCode   *int   `json:"errcode,omitempty"`
	Message   string `json:"message,omitempty"`
	LoggedIn  bool   `json:"logged_in,omitempty"`
	Nickname  string `json:"nickname,omitempty"`
	OpenID    string `json:"openid,omitempty"`
}

type persistedState struct {
	Credentials Credentials `json:"credentials"`
	LoginBuffer string      `json:"login_buffer,omitempty"`
	UpdatedAt   string      `json:"updated_at,omitempty"`
}

// Manager coordinates standalone WeChat QR login, token refresh, disk
// persistence, and LaunchConfig field-27 minting.
type Manager struct {
	mu          sync.Mutex
	qr          *QRClient
	sessions    map[string]*QRSession
	persistPath string
	creds           *Credentials
	loginBuffer     string
	loginBufferAt   time.Time
	updatedAt       string
}

// NewManager creates an auth manager and loads persisted credentials if present.
func NewManager(persistPath string) *Manager {
	m := &Manager{
		qr:       NewQRClient(defaultHTTPTimeout),
		sessions: map[string]*QRSession{},
	}
	if strings.TrimSpace(persistPath) != "" {
		m.SetPersistPath(persistPath)
	}
	return m
}

// SetPersistPath configures the JSON file used to store login credentials and
// loads any existing state from disk if none is loaded in memory yet.
func (m *Manager) SetPersistPath(path string) {
	if m == nil {
		return
	}
	path = strings.TrimSpace(path)
	m.mu.Lock()
	m.persistPath = path
	hasCreds := m.creds != nil
	m.mu.Unlock()
	if path != "" && !hasCreds {
		_ = m.loadFromDisk(path)
	}
}

func (m *Manager) loadFromDisk(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Credentials.OpenID == "" && st.Credentials.WXApp.OpenID == "" {
		return nil
	}
	m.mu.Lock()
	c := st.Credentials
	m.creds = &c
	m.loginBuffer = st.LoginBuffer
	m.updatedAt = st.UpdatedAt
	m.mu.Unlock()
	return nil
}

func (m *Manager) saveLocked() error {
	if m.persistPath == "" {
		return nil
	}
	if m.creds == nil {
		if err := os.Remove(m.persistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.persistPath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(persistedState{
		Credentials: *m.creds,
		LoginBuffer: m.loginBuffer,
		UpdatedAt:   m.updatedAt,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.persistPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.persistPath)
}

func (m *Manager) pruneSessionsLocked(now time.Time) {
	for id, sess := range m.sessions {
		if now.Sub(sess.CreatedAt) > 10*time.Minute {
			delete(m.sessions, id)
		}
	}
}

// StartQR initiates a new WeChat QR OAuth session and returns its QR image as a data URI.
func (m *Manager) StartQR(ctx context.Context) (QRStartResult, error) {
	if m == nil || m.qr == nil {
		return QRStartResult{}, errors.New("认证管理器未初始化")
	}
	sess, err := m.qr.CreateSession(ctx)
	if err != nil {
		return QRStartResult{}, err
	}
	m.mu.Lock()
	m.pruneSessionsLocked(time.Now())
	m.sessions[sess.ID] = sess
	m.mu.Unlock()
	return QRStartResult{
		SessionID:    sess.ID,
		WXUUID:       sess.WXUUID,
		QRCodeURL:    sess.QRCodeURL,
		ImageDataURI: DataURIJPEG(sess.ImageBytes),
		Status:       sess.Status,
		CreatedAt:    sess.CreatedAt.Format(time.RFC3339),
	}, nil
}

// QRImage returns the raw QR image bytes for an active session.
func (m *Manager) QRImage(sessionID string) ([]byte, error) {
	if m == nil {
		return nil, errors.New("认证管理器未初始化")
	}
	m.mu.Lock()
	sess := m.sessions[strings.TrimSpace(sessionID)]
	m.mu.Unlock()
	if sess == nil || len(sess.ImageBytes) == 0 {
		return nil, errors.New("二维码会话不存在或已过期")
	}
	out := make([]byte, len(sess.ImageBytes))
	copy(out, sess.ImageBytes)
	return out, nil
}

// PollQR polls the QR session; once authorized, it automatically completes the
// OAuth callback, fetches login_buffer, queries nickname (best-effort), and
// persists the credentials.
func (m *Manager) PollQR(ctx context.Context, sessionID string) (QRPollResponse, error) {
	if m == nil || m.qr == nil {
		return QRPollResponse{}, errors.New("认证管理器未初始化")
	}
	sessionID = strings.TrimSpace(sessionID)
	m.mu.Lock()
	sess := m.sessions[sessionID]
	m.mu.Unlock()
	if sess == nil {
		return QRPollResponse{}, fmt.Errorf("二维码会话不存在或已过期: %s", sessionID)
	}
	pr, err := m.qr.PollQRCode(ctx, sess)
	if err != nil {
		return QRPollResponse{}, err
	}
	resp := QRPollResponse{
		SessionID: sessionID,
		Status:    pr.Status,
		ErrCode:   pr.ErrCode,
		Message:   pr.Message,
	}
	if pr.Status != "authorized" && pr.Status != "confirmed" {
		return resp, nil
	}
	res, err := m.qr.GetLoginBuffer(ctx, sess)
	if err != nil {
		return QRPollResponse{
			SessionID: sessionID,
			Status:    "error",
			ErrCode:   pr.ErrCode,
			Message:   err.Error(),
		}, err
	}
	creds := res.Credentials
	if creds.Nickname == "" {
		if info, err := m.qr.LoginBuffers().FetchUserInfo(ctx, creds); err == nil {
			if nick := extractNickname(info); nick != "" {
				creds.Nickname = nick
			}
		}
	}
	m.mu.Lock()
	c := creds
	m.creds = &c
	m.loginBuffer = res.LoginBuffer
	m.loginBufferAt = time.Now()
	m.updatedAt = time.Now().Format(time.RFC3339)
	_ = m.saveLocked()
	m.mu.Unlock()
	resp.Status = "confirmed"
	resp.LoggedIn = true
	resp.Nickname = creds.Nickname
	resp.OpenID = creds.OpenID
	if resp.OpenID == "" {
		resp.OpenID = creds.WXApp.OpenID
	}
	return resp, nil
}

func extractNickname(info map[string]any) string {
	for _, key := range []string{"nickname", "nick_name", "name"} {
		if v := stringFromMap(info, key); v != "" {
			return v
		}
	}
	if sub, ok := info["user_info"].(map[string]any); ok {
		for _, key := range []string{"nickname", "nick_name", "name"} {
			if v := stringFromMap(sub, key); v != "" {
				return v
			}
		}
	}
	if sub, ok := info["data"].(map[string]any); ok {
		for _, key := range []string{"nickname", "nick_name", "name"} {
			if v := stringFromMap(sub, key); v != "" {
				return v
			}
		}
	}
	return ""
}

// Status returns a secret-free snapshot of the current login state.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{PersistPath: m.persistPath}
	if m.creds == nil {
		return st
	}
	c := *m.creds
	oid := c.OpenID
	if oid == "" {
		oid = c.WXApp.OpenID
	}
	st.LoggedIn = oid != "" && c.HasPCSDKScope()
	st.Nickname = c.Nickname
	st.OpenID = oid
	st.Scope = c.EffectiveScope()
	st.HasPCSDKScope = c.HasPCSDKScope()
	st.HasLoginBuffer = m.loginBuffer != ""
	st.ExpiresAt = c.ExpiresAt
	st.Expired = c.Expired(5 * time.Minute)
	st.RefreshedAt = c.RefreshedAt
	st.UpdatedAt = m.updatedAt
	return st
}

// EnsureLoginBuffer returns a fresh base64 login_buffer. Because Tencent iLink
// treats login_buffer as a short-lived / single-use ticket (~4 minutes), a
// cached ticket older than 45 seconds (or when forceRefresh is true) is always
// re-minted from the OAuth credentials, refreshing the underlying OAuth tokens
// only when close to expiry or rejected.
func (m *Manager) EnsureLoginBuffer(ctx context.Context, forceRefresh bool) (string, Credentials, error) {
	if m == nil || m.qr == nil {
		return "", Credentials{}, errors.New("认证管理器未初始化")
	}
	m.mu.Lock()
	if m.creds == nil {
		m.mu.Unlock()
		return "", Credentials{}, errors.New("尚未扫码登录，请先调用扫码登录接口获取微信授权")
	}
	creds := *m.creds
	cached := m.loginBuffer
	cachedAt := m.loginBufferAt
	m.mu.Unlock()

	if !forceRefresh && cached != "" && !cachedAt.IsZero() && time.Since(cachedAt) < 45*time.Second && !creds.Expired(10*time.Minute) {
		return cached, creds, nil
	}
	// Fast path: OAuth access token is still fresh -> mint a brand new
	// login_buffer directly without rotating OAuth tokens.
	if !creds.Expired(15 * time.Minute) {
		if lb, err := m.qr.LoginBuffers().FetchLoginBuffer(ctx, creds); err == nil && lb != "" {
			m.mu.Lock()
			m.loginBuffer = lb
			m.loginBufferAt = time.Now()
			m.updatedAt = time.Now().Format(time.RFC3339)
			_ = m.saveLocked()
			m.mu.Unlock()
			return lb, creds, nil
		}
	}
	res, err := m.qr.LoginBuffers().RefreshLoginBufferWithCheckpoint(ctx, creds, func(updated Credentials) error {
		m.mu.Lock()
		c := updated
		m.creds = &c
		m.updatedAt = time.Now().Format(time.RFC3339)
		err := m.saveLocked()
		m.mu.Unlock()
		return err
	})
	if err != nil {
		if !creds.Expired(0) {
			if lb, fetchErr := m.qr.LoginBuffers().FetchLoginBuffer(ctx, creds); fetchErr == nil && lb != "" {
				m.mu.Lock()
				m.loginBuffer = lb
				m.loginBufferAt = time.Now()
				m.updatedAt = time.Now().Format(time.RFC3339)
				_ = m.saveLocked()
				m.mu.Unlock()
				return lb, creds, nil
			}
		}
		return "", creds, err
	}
	m.mu.Lock()
	c := res.Credentials
	m.creds = &c
	m.loginBuffer = res.LoginBuffer
	m.loginBufferAt = time.Now()
	m.updatedAt = time.Now().Format(time.RFC3339)
	_ = m.saveLocked()
	m.mu.Unlock()
	return res.LoginBuffer, res.Credentials, nil
}

// MintLaunchConfig mints a field-27 LaunchConfig protobuf for the requested mini-program.
func (m *Manager) MintLaunchConfig(ctx context.Context, appID, entryPath string) (EnvelopeResult, error) {
	if m == nil || m.qr == nil {
		return EnvelopeResult{}, errors.New("认证管理器未初始化")
	}
	_, creds, err := m.EnsureLoginBuffer(ctx, false)
	if err != nil {
		return EnvelopeResult{}, err
	}
	return m.qr.LoginBuffers().MintEnvelope(ctx, creds, appID, entryPath)
}

// Logout clears in-memory and persisted credentials.
func (m *Manager) Logout() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.creds = nil
	m.loginBuffer = ""
	m.updatedAt = ""
	m.sessions = map[string]*QRSession{}
	return m.saveLocked()
}
