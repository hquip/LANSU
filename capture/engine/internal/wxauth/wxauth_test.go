package wxauth

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQRLoginAndMintFlow(t *testing.T) {
	var srv *httptest.Server
	pollCount := 0
	var gotMintSig string
	mux := http.NewServeMux()
	mux.HandleFunc("/connect/qrconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("appid") != pcsdkOpenAppID {
			t.Errorf("unexpected appid: %s", r.URL.Query().Get("appid"))
		}
		_, _ = w.Write([]byte(`<html><img src="/connect/qrcode/testuuid12345"></html>`))
	})
	mux.HandleFunc("/connect/qrcode/testuuid12345", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write([]byte("\xff\xd8\xff\xe0fakejpeg"))
	})
	mux.HandleFunc("/connect/l/qrconnect", func(w http.ResponseWriter, r *http.Request) {
		pollCount++
		if pollCount == 1 {
			_, _ = w.Write([]byte(`window.wx_errcode=404;window.wx_code='';`))
			return
		}
		_, _ = w.Write([]byte(`window.wx_errcode=405;window.wx_code='authcode_xyz';`))
	})
	mux.HandleFunc("/pc_yyb/pcyyb_oauth", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("code") != "authcode_xyz" {
			t.Errorf("unexpected oauth code: %s", r.URL.Query().Get("code"))
		}
		for k, v := range map[string]string{
			"openid":       "oid_main",
			"accesstoken":  "tok_main",
			"refreshtoken": "rt_main",
			"logintype":    "WX",
			"scope":        "snsapi_login,snsapi_runtime_pcsdk",
			"expires_in":   "7200",
		} {
			http.SetCookie(w, &http.Cookie{Name: k, Value: v, Path: "/"})
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(loginBufferPath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("Ual-Access-Timestamp")
		nonce := r.Header.Get("Ual-Access-Nonce")
		wantSig := signMD5(string(body), nonce, ts, loginAccessKey)
		if got := r.Header.Get("Ual-Access-Signature"); got != wantSig {
			t.Errorf("bad login_buffer signature: got %s want %s", got, wantSig)
		}
		lb := base64.StdEncoding.EncodeToString([]byte("mock-ilink-login-buffer-payload"))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"ext_info": map[string]any{
				"list_s": map[string]any{
					"login_buffer": map[string]any{"value": []string{lb}},
				},
			},
		})
	})
	mux.HandleFunc(userInfoPath, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ret":      0,
			"nickname": "测试用户",
		})
	})
	mux.HandleFunc(encryptLaunchPath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("Ual-Access-Timestamp")
		nonce := r.Header.Get("Ual-Access-Nonce")
		sum := md5.Sum([]byte(string(body) + ts + encryptSignSalt + encryptSignKey + nonce))
		gotMintSig = r.Header.Get("Ual-Access-Signature")
		if gotMintSig != hex.EncodeToString(sum[:]) {
			t.Errorf("bad encrypt signature: got %s want %x", gotMintSig, sum)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"encrypt_param": map[string]any{
				"iv":        "iv_val",
				"data":      "cipher_data",
				"timestamp": "1700000000",
				"authtag":   "tag_val",
			},
		})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	persist := filepath.Join(t.TempDir(), "wxauth.json")
	mgr := NewManager(persist)
	mgr.qr.oauthURL = srv.URL + "/connect/qrconnect"
	mgr.qr.callbackURL = srv.URL + "/pc_yyb/pcyyb_oauth"
	mgr.qr.qrBase = srv.URL + "/connect/qrcode/"
	mgr.qr.longPollBase = srv.URL + "/connect/l/qrconnect"
	mgr.qr.loginBuffers = NewLoginBufferClientWithHTTPClient(srv.Client(), srv.URL)

	ctx := context.Background()
	started, err := mgr.StartQR(ctx)
	if err != nil {
		t.Fatalf("StartQR: %v", err)
	}
	if started.WXUUID != "testuuid12345" || !strings.HasPrefix(started.ImageDataURI, "data:image/jpeg;base64,") {
		t.Fatalf("unexpected start result: %+v", started)
	}
	img, err := mgr.QRImage(started.SessionID)
	if err != nil || len(img) < 4 {
		t.Fatalf("QRImage: %v (%d bytes)", err, len(img))
	}

	p1, err := mgr.PollQR(ctx, started.SessionID)
	if err != nil || p1.Status != "scanned" {
		t.Fatalf("poll 1: err=%v resp=%+v", err, p1)
	}
	p2, err := mgr.PollQR(ctx, started.SessionID)
	if err != nil || p2.Status != "confirmed" || !p2.LoggedIn || p2.Nickname != "测试用户" {
		t.Fatalf("poll 2: err=%v resp=%+v", err, p2)
	}

	st := mgr.Status()
	if !st.LoggedIn || !st.HasPCSDKScope || !st.HasLoginBuffer || st.Nickname != "测试用户" || st.OpenID != "oid_main" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Verify persistence across reload.
	mgr2 := NewManager(persist)
	mgr2.qr.loginBuffers = NewLoginBufferClientWithHTTPClient(srv.Client(), srv.URL)
	st2 := mgr2.Status()
	if !st2.LoggedIn || !st2.HasLoginBuffer || st2.Nickname != "测试用户" {
		t.Fatalf("reloaded status mismatch: %+v", st2)
	}

	lb, creds, err := mgr2.EnsureLoginBuffer(ctx, false)
	if err != nil || lb == "" || creds.OpenID != "oid_main" {
		t.Fatalf("EnsureLoginBuffer: err=%v lb=%q creds=%+v", err, lb, creds)
	}

	env, err := mgr2.MintLaunchConfig(ctx, "wx141bfb9b73c970a9", "pages/index/index")
	if err != nil {
		t.Fatalf("MintLaunchConfig: %v", err)
	}
	if env.CfgBytes == 0 || env.F27Bytes == 0 || env.ConfigB64 == "" || gotMintSig == "" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	rawCfg, err := base64.StdEncoding.DecodeString(env.ConfigB64)
	if err != nil || !strings.Contains(string(rawCfg), "wx141bfb9b73c970a9") || !strings.Contains(string(rawCfg), "require_hwnd_notify") || !strings.Contains(string(rawCfg), "cipher_data") {
		t.Fatalf("unexpected decoded launch config: %q err=%v", rawCfg, err)
	}

	if err := mgr2.Logout(); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if mgr2.Status().LoggedIn {
		t.Fatal("still logged in after logout")
	}
}

func TestBuildLaunchConfigValidation(t *testing.T) {
	if _, _, err := BuildLaunchConfig("bad", map[string]any{}); err == nil {
		t.Fatal("accepted invalid appid")
	}
	if _, _, err := BuildLaunchConfig("wx141bfb9b73c970a9", map[string]any{"iv": "a"}); err == nil {
		t.Fatal("accepted incomplete envelope")
	}
	creds := Credentials{ExpiresAt: time.Now().Add(-time.Minute).Unix()}
	if !creds.Expired(0) {
		t.Fatal("expected expired credentials")
	}
}

func TestRefreshFallbackAndReauthorizationErrors(t *testing.T) {
	// Case 1: /pc_yyb/pcyyb_refresh_token rejects with -109, fallback to /pc_yyb_auth/pcyyb_refresh_token_auth succeeds.
	var hitMain, hitAuth bool
	mux := http.NewServeMux()
	mux.HandleFunc(refreshTokenPath, func(w http.ResponseWriter, r *http.Request) {
		hitMain = true
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -109, "msg": "refresh token invalid"})
	})
	mux.HandleFunc(sdkRefreshPath, func(w http.ResponseWriter, r *http.Request) {
		hitAuth = true
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("Ual-Access-Timestamp")
		nonce := r.Header.Get("Ual-Access-Nonce")
		if got, want := r.Header.Get("Ual-Access-Signature"), signMD5(string(body), nonce, ts, loginAccessKey); got != want {
			t.Errorf("bad fallback signature: got %s want %s", got, want)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"user_info": map[string]any{
				"open_id":       "oid_main",
				"login_type":    "WX",
				"access_token":  "tok_new",
				"refresh_token": "rt_new",
				"expires_in":    7200,
			},
		})
	})
	mux.HandleFunc(loginBufferPath, func(w http.ResponseWriter, r *http.Request) {
		lb := base64.StdEncoding.EncodeToString([]byte("fresh-lb"))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"ext_info": map[string]any{
				"list_s": map[string]any{
					"login_buffer": map[string]any{"value": []string{lb}},
				},
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := NewLoginBufferClientWithHTTPClient(srv.Client(), srv.URL)
	expired := Credentials{
		OpenID:       "oid_main",
		AccessToken:  "tok_old",
		RefreshToken: "rt_old",
		LoginType:    "WX",
		Scope:        "snsapi_login,snsapi_runtime_pcsdk",
		Guid:         "guid1234",
		ExpiresAt:    time.Now().Add(-2 * time.Hour).Unix(),
	}
	res, err := client.RefreshLoginBufferWithCheckpoint(context.Background(), expired, nil)
	if err != nil || !hitMain || !hitAuth || res.Credentials.AccessToken != "tok_new" || res.LoginBuffer == "" {
		t.Fatalf("fallback refresh failed: err=%v hitMain=%v hitAuth=%v res=%+v", err, hitMain, hitAuth, res)
	}

	// Case 2: Both endpoints reject with -109 -> ProtocolError preserves msg and triggers RequiresReauthorization.
	mux2 := http.NewServeMux()
	reject := func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -109, "msg": "session expired"})
	}
	mux2.HandleFunc(refreshTokenPath, reject)
	mux2.HandleFunc(sdkRefreshPath, reject)
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()

	client2 := NewLoginBufferClientWithHTTPClient(srv2.Client(), srv2.URL)
	_, err = client2.RefreshLoginBufferWithCheckpoint(context.Background(), expired, nil)
	if err == nil || !RequiresReauthorization(err) || !strings.Contains(err.Error(), "session expired") || !strings.Contains(err.Error(), "-109") {
		t.Fatalf("expected reauth error with msg, got: %v", err)
	}
}
