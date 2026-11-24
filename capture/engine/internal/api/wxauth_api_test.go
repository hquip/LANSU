package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lansu/captureengine/internal/wxapp"
	"lansu/captureengine/internal/wxauth"
)

type openerFixture struct {
	appFixture
	opened wxapp.OpenOptions
}

func (f *openerFixture) OpenApplet(ctx context.Context, opts wxapp.OpenOptions) (map[string]any, error) {
	f.opened = opts
	return map[string]any{
		"ok":        true,
		"window_id": "broker0",
		"app_id":    opts.AppID,
	}, nil
}

func TestWxDeskOpenEndpoint(t *testing.T) {
	fx := &openerFixture{appFixture: appFixture{available: true}}
	s := &Server{wxdesk: fx}

	w := httptest.NewRecorder()
	s.wxdeskOpen(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/open", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing app_id: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	s.wxdeskOpen(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/open", strings.NewReader(`{"app_id":"wx141bfb9b73c970a9","entry_path":"pages/home/index","use_envelope":true}`)))
	if w.Code != http.StatusOK || fx.opened.AppID != "wx141bfb9b73c970a9" || !fx.opened.UseEnvelope {
		t.Fatalf("open applet: %d %s opened=%+v", w.Code, w.Body.String(), fx.opened)
	}
}

func TestWxHostAuthEndpoints(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.wxhostAuthStatus(w, httptest.NewRequest(http.MethodGet, "/api/wxhost/auth/status", nil))
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("unwired auth status: %d", w.Code)
	}

	s.SetWxAuth(wxauth.NewManager(""))
	w = httptest.NewRecorder()
	s.wxhostAuthStatus(w, httptest.NewRequest(http.MethodGet, "/api/wxhost/auth/status", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"logged_in":false`) {
		t.Fatalf("auth status: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	s.wxhostAuthPoll(w, httptest.NewRequest(http.MethodPost, "/api/wxhost/auth/poll", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("poll without session_id: %d", w.Code)
	}

	w = httptest.NewRecorder()
	s.wxhostAuthLogout(w, httptest.NewRequest(http.MethodPost, "/api/wxhost/auth/logout", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"logged_out":true`) {
		t.Fatalf("logout: %d %s", w.Code, w.Body.String())
	}
}
