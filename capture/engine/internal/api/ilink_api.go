//go:build windows

package api

// ilink endpoints: durable login state that survives without the client.
//
// The client stores a non-expiring cloud session per account. A standalone host
// can read it directly, which is what makes "log in without WeChat" possible at
// the credential layer. Driving a fresh QR login through the library is a
// separate, still-blocked problem, and the probe endpoint reports that honestly.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"lansu/captureengine/internal/ilink"
	"lansu/captureengine/internal/wxhost"
)

// ilinkRootReport is one ilink state root and the accounts under it.
type ilinkRootReport struct {
	Root     string               `json:"root"`
	Exists   bool                 `json:"exists"`
	Accounts []ilink.CloudAccount `json:"accounts"`
}

// ilinkStatus reports the accounts that carry usable login state, plus which
// roots were examined.
func (s *Server) ilinkStatus(w http.ResponseWriter, r *http.Request) {
	root := strings.TrimSpace(r.URL.Query().Get("root"))
	roots := ilink.DefaultILinkRoots()
	if root != "" {
		roots = []string{root}
	}
	reports := make([]ilinkRootReport, 0, len(roots))
	var flat []ilink.CloudAccount
	for _, rt := range roots {
		accounts := ilink.Accounts(rt)
		reports = append(reports, ilinkRootReport{Root: rt, Exists: dirExists(rt), Accounts: accounts})
		flat = append(flat, accounts...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"roots":     reports,
		"accounts":  flat,
		"count":     len(flat),
		"note":      "cloud session 标记为永不过期；复用该凭据不需要启动微信客户端",
		"limits":    "本接口只读凭据，不建立会话；新的扫码登录仍需另解（NewDeviceSession 会在库内阻塞）",
	})
}

// ilinkProbe loads ilink_wrapper.dll inside the daemon and reports what it found.
// A non-zero context plus a readable vtable is the evidence that the library
// works outside WeChat; the note states which step is still unverified.
func (s *Server) ilinkProbe(w http.ResponseWriter, r *http.Request) {
	runtimeDir := strings.TrimSpace(r.URL.Query().Get("runtime_dir"))
	if runtimeDir == "" {
		runtimeDir = s.bestRuntimeDir()
	}
	writeJSON(w, http.StatusOK, ilink.RunProbe(runtimeDir))
}

// bestRuntimeDir returns the runtime directory of the best discovered layout.
func (s *Server) bestRuntimeDir() string {
	rts := wxhost.Discover()
	if len(rts) == 0 {
		return ""
	}
	return rts[0].RuntimeDir
}

// ilinkWrapper locates ilink_wrapper.dll so callers can confirm the path before
// loading anything into a process.
func (s *Server) ilinkWrapper(w http.ResponseWriter, r *http.Request) {
	runtimeDir := strings.TrimSpace(r.URL.Query().Get("runtime_dir"))
	if runtimeDir == "" {
		runtimeDir = s.bestRuntimeDir()
	}
	path, err := ilink.FindWrapper(runtimeDir)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"wrapper":     path,
		"runtime_dir": filepath.Dir(path),
	})
}

// ilinkStartConfigReq is the Init payload request.
type ilinkStartConfigReq struct {
	AppDir        string `json:"app_dir"`
	ProductID     uint64 `json:"product_id"`
	ClientVersion uint64 `json:"client_version"`
}

// ilinkStartConfig renders the Init payload. Encoding it here keeps the byte
// layout in one place: callers that want to feed Init themselves get the exact
// bytes, and the hex form can be diffed against a capture from a live client.
func (s *Server) ilinkStartConfig(w http.ResponseWriter, r *http.Request) {
	var req ilinkStartConfigReq
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)
	} else {
		req.AppDir = r.URL.Query().Get("app_dir")
	}
	if req.AppDir == "" {
		if roots := ilink.DefaultILinkRoots(); len(roots) > 0 {
			req.AppDir = roots[0]
		}
	}
	if req.ClientVersion == 0 {
		// The runtime rejects a config without a client version in practice, so
		// fall back to the installed client's value.
		req.ClientVersion = wxhost.ClientVersion()
	}
	cfg := ilink.StartConfig{AppDir: req.AppDir, ProductID: req.ProductID, ClientVersion: req.ClientVersion}
	payload := cfg.Encode()
	writeJSON(w, http.StatusOK, map[string]any{
		"app_dir": req.AppDir,
		"length":         len(payload),
		"client_version": req.ClientVersion,
		"hex":     hexString(payload),
		"fields": map[string]any{
			"1": "app_dir (string)",
			"2": "product_id / zero varint",
			"6": "client_version (varint)",
		},
	})
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

// ilinkReuseReq selects which stored account to drive through the library.
type ilinkReuseReq struct {
	AccountPath string `json:"account_path"`
	Root        string `json:"root"`
	RuntimeDir  string `json:"runtime_dir"`
}

// ilinkReuse is the endpoint that actually exercises the login-reuse path:
// it loads ilink2.dll in the daemon, feeds the stored cloud session into
// CloudSessionNoPB, asks for a custom auth key and reports where the chain stops.
// Every step it reports is a call that was verified against the real library, so
// the response doubles as the evidence trail.
func (s *Server) ilinkReuse(w http.ResponseWriter, r *http.Request) {
	var req ilinkReuseReq
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)
	} else {
		req.AccountPath = r.URL.Query().Get("account_path")
		req.Root = r.URL.Query().Get("root")
		req.RuntimeDir = r.URL.Query().Get("runtime_dir")
	}

	runtimeDir := strings.TrimSpace(req.RuntimeDir)
	if runtimeDir == "" {
		runtimeDir = s.bestRuntimeDir()
	}
	if runtimeDir == "" {
		if d, err := ilink.DefaultRuntimeDir(); err == nil {
			runtimeDir = d
		}
	}
	if runtimeDir == "" {
		writeErr(w, http.StatusNotFound, "未找到含 ilink2.dll 的 WMPF 运行时")
		return
	}

	accountPath := strings.TrimSpace(req.AccountPath)
	if accountPath == "" {
		roots := ilink.DefaultILinkRoots()
		if root := strings.TrimSpace(req.Root); root != "" {
			roots = []string{root}
		}
		acct, ok := ilink.BestAccount(roots)
		if !ok {
			writeErr(w, http.StatusNotFound, "没有可复用的 cloud session（所有账号槽为空或已失效）")
			return
		}
		accountPath = acct.Path
	}

	reuse, err := ilink.ReuseSession(runtimeDir, accountPath)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"account_path": accountPath,
			"runtime_dir":  runtimeDir,
			"error":        err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runtime_dir":  runtimeDir,
		"account_path": accountPath,
		"result":       reuse,
		"limits":       "凭据与自定义鉴权密钥可在无客户端进程内取得；建立在线会话仍需 mars 的 app instance（由 Weixin.exe 注册）",
	})
}

// ilinkAuthInfo decodes an AuthManagerNoPB::UserInfo payload supplied by a
// caller, so a capture taken elsewhere can be read without re-running the chain.
func (s *Server) ilinkAuthInfo(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("hex"))
	if raw == "" {
		raw = "0801"
	}
	blob, err := hexDecode(raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "hex 参数无法解码")
		return
	}
	info := ilink.DecodeAuthInfo(blob)
	writeJSON(w, http.StatusOK, map[string]any{
		"input_hex":  raw,
		"bytes":      len(blob),
		"logged_in":  info.LoggedIn,
		"auth_flag":  info.AuthFlag,
		"fields":     info.Fields,
		"text":       info.Text,
		"raw_base64": info.Raw,
	})
}

func hexDecode(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd length")
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		hi, err := hexNibble(s[i*2])
		if err != nil {
			return nil, err
		}
		lo, err := hexNibble(s[i*2+1])
		if err != nil {
			return nil, err
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNibble(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("bad nibble %q", c)
}

// dirExists is a filesystem helper shared by the wx endpoints.
func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}
