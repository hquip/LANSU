//go:build embedui

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestWebUIHandlerResolvesNext16DotSegmentRSCAndRejectsMissingAssets(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":                                                                 {Data: []byte("<!doctype html><html>root</html>")},
		"dashboard/index.html":                                                       {Data: []byte("<!doctype html><html>dashboard</html>")},
		"function/tasks/detail/__next.!KG1haW4p/function/tasks/detail/__PAGE__.txt": {Data: []byte("0:[\"rsc-page\"]\n")},
		"chat/__next.!KG1haW4p/chat.txt":                                             {Data: []byte("0:[\"rsc-chat\"]\n")},
	}
	h := newWebUIHandler(fsys)

	// 1) Dot-joined Next.js 16 RSC segment URL resolves to nested directory .txt
	req := httptest.NewRequest(http.MethodGet, "/function/tasks/detail/__next.!KG1haW4p.function.tasks.detail.__PAGE__.txt?id=1&_rsc=abc", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dot segment status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "rsc-page") {
		t.Fatalf("dot segment body = %q, want rsc-page", rec.Body.String())
	}

	// 2) Single nested segment also resolves
	req2 := httptest.NewRequest(http.MethodGet, "/chat/__next.!KG1haW4p.chat.txt?_rsc=xyz", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "rsc-chat") {
		t.Fatalf("chat dot segment status=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// 3) Missing .txt / .js asset must return 404, never 200 index.html
	for _, missing := range []string{
		"/function/tasks/__next.!KG1haW4p.missing.txt",
		"/_next/static/chunks/does-not-exist.js",
		"/dashboard/chrome-extension:/foo/bar.js",
	} {
		r := httptest.NewRequest(http.MethodGet, missing, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("missing static %q status = %d, want 404 (body=%q)", missing, w.Code, w.Body.String())
		}
	}

	// 4) Unknown SPA route still falls back to index.html
	rSpa := httptest.NewRequest(http.MethodGet, "/some/client/route", nil)
	wSpa := httptest.NewRecorder()
	h.ServeHTTP(wSpa, rSpa)
	if wSpa.Code != http.StatusOK || !strings.Contains(wSpa.Body.String(), "root") {
		t.Fatalf("SPA fallback status=%d body=%q", wSpa.Code, wSpa.Body.String())
	}
}
