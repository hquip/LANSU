package server

import (
	"lansu/traffic"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCaptureRoutesUsePlatformLoginAndHideInternalToken(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	s, _ := basicAuthTestServer(t)
	s.m = &Manager{dir: t.TempDir(), traffic: tr}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct {
		path string
		call http.HandlerFunc
	}{{"/capture/", s.captureConsole}} {
		denied := httptest.NewRecorder()
		route.call(denied, httptest.NewRequest("GET", route.path, nil))
		if denied.Code != 401 {
			t.Fatalf("anonymous %s status %d", route.path, denied.Code)
		}
		request := httptest.NewRequest("GET", "http://platform.local"+route.path, nil)
		request.AddCookie(&http.Cookie{Name: "lansu_token", Value: token})
		allowed := httptest.NewRecorder()
		route.call(allowed, request)
		if allowed.Code != 200 || !strings.Contains(allowed.Body.String(), "lansu-capture-mount") {
			t.Fatalf("capture mount failed %s: status=%d", route.path, allowed.Code)
		}
		for _, cookie := range allowed.Result().Cookies() {
			if strings.HasPrefix(cookie.Name, "capx_token") {
				t.Fatal("internal capture credential leaked")
			}
		}
	}
}
