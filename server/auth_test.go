package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"lansu/db"
)

func TestAuthChangePasswordRejectsWrongCurrentPasswordWithoutExpiringSession(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	previous, existed, err := pg.GetSetting(authPassKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		var restoreErr error
		if existed {
			restoreErr = pg.SetSetting(authPassKey, previous)
		} else {
			_, restoreErr = pg.Exec("DELETE FROM settings WHERE key=$1", authPassKey)
		}
		if restoreErr != nil {
			t.Error(restoreErr)
		}
	}()
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture-current-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("fixture-signing-key-for-password-tests")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"wrong-current-password","new_password":"fixture-next-password"}`))
		r.Header.Set("Authorization", "Bearer "+session)
		w := httptest.NewRecorder()
		s.authChangePassword(w, r)
		return w
	}
	if w := request(token); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "当前密码错误") {
		t.Fatalf("wrong current password must remain a form error: status=%d body=%s", w.Code, w.Body.String())
	}
	if current, _, err := pg.GetSetting(authPassKey); err != nil || current != string(hash) {
		t.Fatal("rejected password change modified the stored password")
	}
	if !verifyJWT(token, s.jwtKey) {
		t.Fatal("rejected password change invalidated the session")
	}
	if w := request("invalid-session"); w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session must still return 401: status=%d", w.Code)
	}
}

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestAuthChangePasswordRevokesPriorSessionsAndRotatesCallerToken(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("isolated PostgreSQL DSN required (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	prevPass, hadPass, err := pg.GetSetting(authPassKey)
	if err != nil {
		t.Fatal(err)
	}
	prevEpoch, hadEpoch, err := pg.GetSetting(authTokenEpochKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if hadPass {
			_ = pg.SetSetting(authPassKey, prevPass)
		} else {
			_, _ = pg.Exec("DELETE FROM settings WHERE key=$1", authPassKey)
		}
		if hadEpoch {
			_ = pg.SetSetting(authTokenEpochKey, prevEpoch)
		} else {
			_, _ = pg.Exec("DELETE FROM settings WHERE key=$1", authTokenEpochKey)
		}
	}()

	initialHash, err := bcrypt.GenerateFromPassword([]byte("initial-password-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(authPassKey, string(initialHash)); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec("DELETE FROM settings WHERE key=$1", authTokenEpochKey)

	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("fixture-signing-key-for-session-revocation")}
	peer := &Server{m: s.m, jwtKey: s.jwtKey}
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"LANSU","password":"initial-password-123"}`))
	loginRec := httptest.NewRecorder()
	s.authLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var loginPayload struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginPayload); err != nil || loginPayload.Token == "" {
		t.Fatalf("login payload err=%v body=%s", err, loginRec.Body.String())
	}
	oldToken := loginPayload.Token

	callProtected := func(tok string) int {
		r := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		protected.ServeHTTP(w, r)
		return w.Code
	}
	if code := callProtected(oldToken); code != http.StatusOK {
		t.Fatalf("old token before password change status=%d, want 200", code)
	}
	if !peer.verifySessionJWT(t.Context(), oldToken) {
		t.Fatal("second server should accept the current session before password change")
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]*httptest.ResponseRecorder, 2)
	for i, instance := range []*Server{s, peer} {
		wg.Go(func() {
			<-start
			req := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"initial-password-123","new_password":"rotated-password-456"}`))
			req.Header.Set("Authorization", "Bearer "+oldToken)
			results[i] = httptest.NewRecorder()
			instance.authChangePassword(results[i], req)
		})
	}
	close(start)
	wg.Wait()
	var changeRec *httptest.ResponseRecorder
	for _, rec := range results {
		switch rec.Code {
		case http.StatusOK:
			if changeRec != nil {
				t.Fatal("two password changes both committed against the same credentials")
			}
			changeRec = rec
		case http.StatusUnauthorized, http.StatusConflict:
		default:
			t.Fatalf("change-password status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	if changeRec == nil {
		t.Fatal("neither password change committed")
	}
	var changePayload struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(changeRec.Body.Bytes(), &changePayload); err != nil || !changePayload.OK || changePayload.Token == "" {
		t.Fatalf("change-password response=%+v err=%v body=%s", changePayload, err, changeRec.Body.String())
	}

	if code := callProtected(oldToken); code != http.StatusUnauthorized {
		t.Fatalf("old token after password change status=%d, want 401", code)
	}
	if peer.verifySessionJWT(t.Context(), oldToken) {
		t.Fatal("second server accepted an invalidated session")
	}
	capReq := httptest.NewRequest(http.MethodPost, "/api/capture/session", nil)
	capReq.Header.Set("Authorization", "Bearer "+oldToken)
	capRec := httptest.NewRecorder()
	s.captureSession(capRec, capReq)
	if capRec.Code != http.StatusUnauthorized {
		t.Fatalf("old token on captureSession status=%d, want 401", capRec.Code)
	}

	if code := callProtected(changePayload.Token); code != http.StatusOK {
		t.Fatalf("rotated token status=%d, want 200", code)
	}
}
