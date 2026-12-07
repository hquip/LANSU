//go:build embedui

package server

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// webuiDist holds the statically-exported frontend (built with
// `cd web && npm run build:static`, then copied into server/webui/dist). Compiled
// into the binary only when building with `-tags embedui`. The `all:` prefix is
// required so Next's `_next/` asset dir (leading underscore) is included.
//
//go:embed all:webui/dist
var webuiDist embed.FS

// webuiHandler serves the embedded SPA. Public (no JWT) — auth is enforced
// client-side and on /api. Serves the exported per-route index.html files and
// falls back to index.html so client-side routing still resolves unknown paths.
func (s *Server) webuiHandler() http.Handler {
	root, err := fs.Sub(webuiDist, "webui/dist")
	if err != nil {
		panic(err)
	}
	return newWebUIHandler(root)
}

func newWebUIHandler(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		// 1) exact file (assets: _next/*, favicon.ico, ...)
		// 2) route dir → <p>/index.html (trailingSlash export)
		// 3) <p>.html
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if serveFileIfExists(w, r, root, cand) {
				return
			}
		}
		// 4) Next.js 16 static export writes multi-segment RSC payloads into nested
		// directories (__next.<root>/<seg1>/<seg2>.txt) while the browser router
		// requests dot-joined names (__next.<root>.<seg1>.<seg2>.txt).
		if nested, ok := resolveNextSegmentRSCPath(p); ok {
			if serveFileIfExists(w, r, root, nested) {
				return
			}
		}
		// 5) Missing static assets / RSC payloads must return 404 instead of
		// falling back to 200 OK index.html (which corrupts Next.js RSC parsing).
		if isStaticAssetPath(p) {
			http.NotFound(w, r)
			return
		}
		// 6) SPA 兜底 → index.html（交给客户端路由）
		http.ServeFileFS(w, r, root, "index.html")
	})
}

func resolveNextSegmentRSCPath(p string) (string, bool) {
	base := path.Base(p)
	if !strings.HasPrefix(base, "__next.") || !strings.HasSuffix(base, ".txt") {
		return "", false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(base, "__next."), ".txt")
	parts := strings.Split(inner, ".")
	if len(parts) < 2 {
		return "", false
	}
	nested := "__next." + parts[0] + "/" + strings.Join(parts[1:], "/") + ".txt"
	dir := path.Dir(p)
	if dir == "." || dir == "/" {
		return nested, true
	}
	return dir + "/" + nested, true
}

func isStaticAssetPath(p string) bool {
	if strings.HasPrefix(p, "_next/") {
		return true
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".txt", ".js", ".mjs", ".css", ".map", ".json",
		".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
		".woff", ".woff2", ".ttf", ".otf", ".wasm":
		return true
	default:
		return false
	}
}

// serveFileIfExists serves name from fsys when it exists as a regular file.
func serveFileIfExists(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	st, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil || st.IsDir() {
		return false
	}
	http.ServeFileFS(w, r, fsys, name)
	return true
}
