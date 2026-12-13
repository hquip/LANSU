package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"lansu/db"
)

const (
	jwtKeyFilename    = "jwt.key"
	authPassKey       = "auth.password_hash"
	authTokenEpochKey = "auth.token_epoch"
	jwtTTL            = 7 * 24 * time.Hour
	keyChars          = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key dir: %w", err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已从 %s 迁移到 %s（移出可浏览工作区）", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return buf, nil
}

type sessionClaims struct {
	jwt.RegisteredClaims
	Epoch int64 `json:"ver,omitempty"`
}

// signJWT issues a 7-day HS256 token for user LANSU at epoch 0.
func signJWT(key []byte) (string, error) {
	return signJWTWithEpoch(key, 0)
}

func signJWTWithEpoch(key []byte, epoch int64) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "LANSU",
			ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Epoch: epoch,
	}).SignedString(key)
}

func parseSessionJWT(tokenStr string, key []byte) (*sessionClaims, bool) {
	if tokenStr == "" || len(key) == 0 {
		return nil, false
	}
	claims := &sessionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return nil, false
	}
	return claims, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	_, ok := parseSessionJWT(tokenStr, key)
	return ok
}

func parseAuthEpoch(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	return strconv.ParseInt(raw, 10, 64)
}

func readAuthCredentials(ctx context.Context, pg *db.DB) (hash string, epoch int64, err error) {
	// A single statement observes one committed version of both settings.
	var rawEpoch string
	err = pg.QueryRowContext(ctx, `
SELECT COALESCE((SELECT value FROM settings WHERE key = $1), ''),
       COALESCE((SELECT value FROM settings WHERE key = $2), '')`,
		authPassKey, authTokenEpochKey).Scan(&hash, &rawEpoch)
	if err != nil {
		return "", 0, err
	}
	epoch, err = parseAuthEpoch(rawEpoch)
	return hash, epoch, err
}

const (
	authEpochCacheTTL      = 3 * time.Second
	loginRateWindow        = 5 * time.Minute
	loginRateMaxFailures   = 10
	loginRateMaxTrackedIPs = 4096
)

func (m *Manager) getCachedAuthEpoch(ctx context.Context) (int64, error) {
	if m == nil {
		return 0, nil
	}
	now := time.Now()
	m.authEpochMu.RLock()
	if !m.authEpochCachedAt.IsZero() && now.Sub(m.authEpochCachedAt) < authEpochCacheTTL {
		val := m.authEpochVal
		m.authEpochMu.RUnlock()
		return val, nil
	}
	m.authEpochMu.RUnlock()
	if m.pg == nil {
		return 0, nil
	}

	var raw string
	err := m.pg.QueryRowContext(ctx,
		`SELECT COALESCE((SELECT value FROM settings WHERE key = $1), '')`, authTokenEpochKey).Scan(&raw)
	if err != nil {
		return 0, err
	}
	epoch, err := parseAuthEpoch(raw)
	if err != nil {
		return 0, err
	}
	m.authEpochMu.Lock()
	m.authEpochVal = epoch
	m.authEpochCachedAt = time.Now()
	m.authEpochMu.Unlock()
	return epoch, nil
}

func (m *Manager) setCachedAuthEpoch(epoch int64) {
	if m == nil {
		return
	}
	m.authEpochMu.Lock()
	m.authEpochVal = epoch
	m.authEpochCachedAt = time.Now()
	m.authEpochMu.Unlock()
}

func clientIPForRateLimit(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	remoteHost, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		remoteHost = strings.TrimSpace(r.RemoteAddr)
	}
	remoteIP := net.ParseIP(strings.Trim(remoteHost, "[]"))
	// Only trust reverse-proxy headers when the direct peer is loopback or private
	// (e.g., local Caddy/Nginx fronting LANSU). External direct peers cannot spoof XFF.
	if remoteIP != nil && (remoteIP.IsLoopback() || remoteIP.IsPrivate()) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if first := strings.TrimSpace(parts[0]); first != "" {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	if remoteHost == "" {
		return "unknown"
	}
	return remoteHost
}

func (s *Server) loginLimiterAllow(ip string, now time.Time) (retryAfter time.Duration, blocked bool) {
	if s == nil {
		return 0, false
	}
	s.loginRateMu.Lock()
	defer s.loginRateMu.Unlock()
	if len(s.loginFailures) == 0 {
		return 0, false
	}
	cutoff := now.Add(-loginRateWindow)
	entries := s.loginFailures[ip]
	if len(entries) == 0 {
		return 0, false
	}
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(s.loginFailures, ip)
		return 0, false
	}
	s.loginFailures[ip] = kept
	if len(kept) >= loginRateMaxFailures {
		wait := kept[0].Add(loginRateWindow).Sub(now)
		if wait < time.Second {
			wait = time.Second
		}
		return wait, true
	}
	return 0, false
}

func (s *Server) loginLimiterRecordFailure(ip string, now time.Time) {
	if s == nil {
		return
	}
	s.loginRateMu.Lock()
	defer s.loginRateMu.Unlock()
	if s.loginFailures == nil {
		s.loginFailures = make(map[string][]time.Time)
	}
	cutoff := now.Add(-loginRateWindow)
	if len(s.loginFailures) >= loginRateMaxTrackedIPs {
		for k, list := range s.loginFailures {
			pruned := list[:0]
			for _, ts := range list {
				if ts.After(cutoff) {
					pruned = append(pruned, ts)
				}
			}
			if len(pruned) == 0 {
				delete(s.loginFailures, k)
			} else {
				s.loginFailures[k] = pruned
			}
		}
		if len(s.loginFailures) >= loginRateMaxTrackedIPs {
			// Never clear actively rate-limited IPs on map pressure (prevents XFF-flood reset).
			// First evict non-blocked entries; only if every slot is blocked do we drop the oldest entry.
			for k, list := range s.loginFailures {
				if len(list) < loginRateMaxFailures {
					delete(s.loginFailures, k)
					if len(s.loginFailures) < loginRateMaxTrackedIPs {
						break
					}
				}
			}
			if len(s.loginFailures) >= loginRateMaxTrackedIPs {
				var oldestKey string
				var oldestTime time.Time
				for k, list := range s.loginFailures {
					last := list[len(list)-1]
					if oldestKey == "" || last.Before(oldestTime) {
						oldestKey = k
						oldestTime = last
					}
				}
				if oldestKey != "" {
					delete(s.loginFailures, oldestKey)
				}
			}
		}
	}
	entries := s.loginFailures[ip]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	s.loginFailures[ip] = append(kept, now)
}

func (s *Server) loginLimiterReset(ip string) {
	if s == nil {
		return
	}
	s.loginRateMu.Lock()
	delete(s.loginFailures, ip)
	s.loginRateMu.Unlock()
}

func (s *Server) verifySessionJWT(ctx context.Context, tokenStr string) bool {
	if s == nil {
		return false
	}
	claims, ok := parseSessionJWT(tokenStr, s.jwtKey)
	if !ok {
		return false
	}
	if s.m == nil || s.m.pg == nil {
		return claims.Epoch == 0
	}
	epoch, err := s.m.getCachedAuthEpoch(ctx)
	return err == nil && claims.Epoch == epoch
}

// extractToken reads the JWT from Authorization: Bearer header,
// lansu_token cookie, or ?token= query param (for SSE connections).
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("lansu_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return r.URL.Query().Get("token")
}

// requireAuth wraps h with JWT validation.
// Only explicit public auth endpoints, /api/health and the Basic Auth gate check are exempt.
// Note: /api/auth/requests* MUST remain protected by JWT validation.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch p {
		case "/api/auth/status", "/api/auth/init", "/api/auth/login", "/api/auth/change-password",
			"/api/health", "/api/basic-auth/check":
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		if !s.verifySessionJWT(r.Context(), tok) {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	storedHash, epoch, err := readAuthCredentials(r.Context(), pg)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if storedHash != string(hash) {
		writeErr(w, http.StatusConflict, "密码已变更，请重新登录")
		return
	}
	s.m.setCachedAuthEpoch(epoch)
	tok, err := signJWTWithEpoch(s.jwtKey, epoch)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password. Rotates auth.token_epoch so all
// previously issued sessions are revoked immediately, and returns a replacement token.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPForRateLimit(r)
	now := time.Now()
	if retryAfter, blocked := s.loginLimiterAllow(clientIP, now); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "尝试次数过多，请稍后再试")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, valid := parseSessionJWT(extractToken(r), s.jwtKey)
	if !valid {
		writeErr(w, 401, "未授权")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, epoch, err := readAuthCredentials(r.Context(), pg)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if claims.Epoch != epoch {
		writeErr(w, 401, "未授权")
		return
	}
	if hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		s.loginLimiterRecordFailure(clientIP, now)
		writeErr(w, http.StatusBadRequest, "当前密码错误")
		return
	}
	s.loginLimiterReset(clientIP)
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// If the validated hash was replaced concurrently, neither setting is changed.
	var newEpoch int64
	err = pg.QueryRowContext(r.Context(), `
WITH password_change AS (
  UPDATE settings SET value = $3, updated_at = now()
  WHERE key = $1 AND value = $2
  RETURNING 1
)
INSERT INTO settings(key, value, updated_at)
SELECT $4, '1', now() FROM password_change
ON CONFLICT (key) DO UPDATE
  SET value = (COALESCE(NULLIF(btrim(settings.value), '')::bigint, 0) + 1)::text,
      updated_at = now()
RETURNING value::bigint`, authPassKey, hash, string(newHash), authTokenEpochKey).Scan(&newEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusConflict, "密码已变更，请重新登录")
		return
	}
	if err != nil {
		log.Printf("[auth] password change: %v", err)
		writeErr(w, 500, "保存密码失败")
		return
	}
	s.m.setCachedAuthEpoch(newEpoch)
	tok, err := signJWTWithEpoch(s.jwtKey, newEpoch)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPForRateLimit(r)
	now := time.Now()
	if retryAfter, blocked := s.loginLimiterAllow(clientIP, now); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "登录失败次数过多，请稍后再试")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Username != "LANSU" {
		s.loginLimiterRecordFailure(clientIP, now)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, epoch, err := readAuthCredentials(r.Context(), pg)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.loginLimiterRecordFailure(clientIP, now)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	s.loginLimiterReset(clientIP)
	s.m.setCachedAuthEpoch(epoch)
	tok, err := signJWTWithEpoch(s.jwtKey, epoch)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}
