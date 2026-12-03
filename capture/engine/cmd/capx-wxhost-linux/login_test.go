//go:build linux

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lansu/captureengine/internal/wxauth"
)

func TestDefaultAuthFileRejectsEmptyHome(t *testing.T) {
	t.Setenv("HOME", "")
	if got, err := defaultAuthFile(); err == nil {
		t.Fatalf("expected error when HOME is empty, got %q", got)
	}
}

func TestQRLoginRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{":18920", "0.0.0.0:18920", "[::]:18920", "192.0.2.10:18920"} {
		if err := runQRLoginServer(context.Background(), nil, "", addr); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("address %s: %v", addr, err)
		}
	}
}

func TestQRHandlerRequiresToken(t *testing.T) {
	state := &qrServerState{
		sessionID:    "sid-1",
		imageDataURI: "data:image/png;base64,AA==",
		status:       "waiting",
		message:      "waiting",
	}
	const token = "secret-token-value"
	h := newQRHandler(state, token)

	for _, path := range []string{"/", "/api/state"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s without token: status = %d, want 403", path, rec.Code)
		}

		recWrong := httptest.NewRecorder()
		reqWrong := httptest.NewRequest(http.MethodGet, path+"?token=wrong", nil)
		h.ServeHTTP(recWrong, reqWrong)
		if recWrong.Code != http.StatusForbidden {
			t.Fatalf("GET %s with wrong token: status = %d, want 403", path, recWrong.Code)
		}
	}

	recHTML := httptest.NewRecorder()
	reqHTML := httptest.NewRequest(http.MethodGet, "/?token="+token, nil)
	h.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK {
		t.Fatalf("GET / with query token: status = %d, want 200", recHTML.Code)
	}

	recAPI := httptest.NewRecorder()
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	reqAPI.Header.Set("X-Capx-QR-Token", token)
	h.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusOK {
		t.Fatalf("GET /api/state with header token: status = %d, want 200", recAPI.Code)
	}
}

func TestEnsureLoginBufferWithReauthFallsBackOnRevoked(t *testing.T) {
	ensureCalls := 0
	authCalls := 0
	lb, err := ensureLoginBufferWithReauth(
		true,
		func() (string, error) {
			ensureCalls++
			if ensureCalls == 1 {
				return "", &wxauth.ProtocolError{Stage: "refresh_main", Code: -109, Message: "session expired"}
			}
			return "fresh-login-buffer", nil
		},
		func() error {
			authCalls++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lb != "fresh-login-buffer" || ensureCalls != 2 || authCalls != 1 {
		t.Fatalf("got lb=%q ensureCalls=%d authCalls=%d, want fresh-login-buffer/2/1", lb, ensureCalls, authCalls)
	}
}

func TestEnsureLoginBufferWithReauthStopsOnNonAuthError(t *testing.T) {
	authCalls := 0
	_, err := ensureLoginBufferWithReauth(
		true,
		func() (string, error) {
			return "", errors.New("network timeout")
		},
		func() error {
			authCalls++
			return nil
		},
	)
	if err == nil || authCalls != 0 {
		t.Fatalf("expected non-reauth error without QR fallback, got err=%v authCalls=%d", err, authCalls)
	}
}

func TestValidateLaunchFlags(t *testing.T) {
	if err := validateLaunchFlags(true, "", "", "", "", ""); err == nil {
		t.Fatal("expected error when --appid is missing")
	}
	if err := validateLaunchFlags(false, "", "", "", "", ""); err == nil {
		t.Fatal("expected error when --appid is missing without --login")
	}
	for _, tc := range []struct {
		name                            string
		loginBuf, loginBufRaw, cfg, b64 string
	}{
		{"login-buf", "-", "", "", ""},
		{"login-buf-raw", "", "abc", "", ""},
		{"launch-cfg", "", "", "launch.bin", ""},
		{"launch-cfg-b64", "", "", "", "YWJj"},
	} {
		if err := validateLaunchFlags(true, "wx2c348cf579062e56", tc.loginBuf, tc.loginBufRaw, tc.cfg, tc.b64); err == nil {
			t.Fatalf("expected conflict error for --login with --%s", tc.name)
		}
	}
	if err := validateLaunchFlags(true, "wx2c348cf579062e56", "", "", "", ""); err != nil {
		t.Fatalf("unexpected error for valid --login flags: %v", err)
	}
}
