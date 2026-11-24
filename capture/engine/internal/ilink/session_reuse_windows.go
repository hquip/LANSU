//go:build windows

package ilink

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// This file carries the login-reuse path: everything that can be driven from a
// process that has never started WeChat.exe.
//
// What the library actually gives us, verified call by call against ilink2.dll:
//
//	IlinkContextNoPB::Init(IlinkStartConfig)      accepted, Config() reads back
//	                                              the same 63..70 bytes
//	IlinkContextNoPB::GetCloudSession()           object appears, no event loop
//	                                              required
//	CloudSessionNoPB::Config(session blob)        accepted
//	CloudSessionNoPB::LockToUseCustomAuth()       returns 36 bytes:
//	                                              0a 22 0a 20 <32-byte key>
//	                                              i.e. a protobuf with one
//	                                              nested message holding a
//	                                              32-byte custom-auth key
//	IlinkContextNoPB::NewDeviceSession()          returns once Init has run
//	DeviceSessionNoPB::GetAuthManager()           returns
//	AuthManagerNoPB::Init(IlinkAuthConfig)        accepted, but only fields 1..7
//	                                              exist in that message
//	AuthManagerNoPB::UserInfo()                   2 bytes: 08 01
//
// So the reusable credential (kTdiKeyCloudSession, expiry 2^64-1) can be loaded
// and turned into a custom-auth key without any client process. What does not
// happen is a live session: AuthManager still reports an unauthenticated state,
// because the up-stream handshake is owned by mars and started by
// NewNetworkManager — and that call dereferences the per-app instance registry
// (`[ctx+8] -> [+0x28]`) which is populated by Weixin.exe through
// CreateAppInstance, so a bare context faults at null.

// AuthInfo is the decoded form of AuthManagerNoPB::UserInfo. The library returns
// a protobuf, not text, so the raw bytes are kept alongside the interesting
// fields.
type AuthInfo struct {
	Raw        string
	LoggedIn   bool
	AuthFlag   int64
	AuthFlagOK bool
	Fields     map[int]int64
	Text       string
}

// DecodeAuthInfo walks the top-level varint fields of a UserInfo payload. The
// only field observed on a signed-out install is 1 = 1, which reads like a
// state flag, so it is surfaced as AuthFlag and LoggedIn is left false unless a
// later field carries a session-looking payload.
func DecodeAuthInfo(raw []byte) AuthInfo {
	info := AuthInfo{Raw: base64.StdEncoding.EncodeToString(raw), Fields: map[int]int64{}}
	i := 0
	for i < len(raw) {
		tag, n := decodeUvarint(raw[i:])
		if n == 0 {
			break
		}
		i += n
		field := int(tag >> 3)
		wire := int(tag & 7)
		switch wire {
		case 0:
			v, m := decodeUvarint(raw[i:])
			if m == 0 {
				return info
			}
			i += m
			info.Fields[field] = int64(v)
			if field == 1 && !info.AuthFlagOK {
				info.AuthFlag, info.AuthFlagOK = int64(v), true
			}
		case 2:
			l, m := decodeUvarint(raw[i:])
			if m == 0 || i+m+int(l) > len(raw) {
				return info
			}
			payload := raw[i+m : i+m+int(l)]
			i += m + int(l)
			if isPrintableRun(payload) {
				info.Text = string(payload)
			}
		case 5:
			if i+4 > len(raw) {
				return info
			}
			i += 4
		case 1:
			if i+8 > len(raw) {
				return info
			}
			i += 8
		default:
			return info
		}
	}
	return info
}

func decodeUvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b); i++ {
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i] < 0x80 {
			return v, i + 1
		}
		if i > 9 {
			return 0, 0
		}
	}
	return 0, 0
}

func isPrintableRun(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// SessionReuse is the outcome of the offline reuse attempt.
type SessionReuse struct {
	WrapperPath  string
	SessionPath  string
	SessionBytes int
	DeviceBytes  int
	NeverExpire  bool
	Context      string
	ConfigBytes  int
	CloudSession string
	CloudConfig  bool
	CustomKeyLen int
	CustomKey    string
	DeviceSess   string
	AuthManager  string
	AuthInit     bool
	AuthInfo     *AuthInfo
	NetworkErr   string
	Steps        []string
	Note         string
}

// ReuseSession loads ilink2.dll in this process, configures the context from the
// on-disk account record, feeds the cloud session into CloudSessionNoPB and asks
// for a custom auth key. runtimeDir is the WMPF runtime holding ilink2.dll;
// accountPath is a cloud_account.txt.
func ReuseSession(runtimeDir, accountPath string) (SessionReuse, error) {
	out := SessionReuse{SessionPath: accountPath}
	acct, err := ParseCloudAccount(accountPath)
	if err != nil {
		return out, err
	}
	if !acct.Valid {
		return out, fmt.Errorf("account record %s carries no usable session", accountPath)
	}
	blob, err := base64.StdEncoding.DecodeString(acct.Session)
	if err != nil {
		return out, fmt.Errorf("decode cloud session: %w", err)
	}
	devBlob, _ := base64.StdEncoding.DecodeString(acct.DeviceID)
	out.SessionBytes, out.DeviceBytes, out.NeverExpire = len(blob), len(devBlob), acct.NeverExpire

	l, err := OpenIlink2(filepath.Join(runtimeDir, "ilink2.dll"))
	if err != nil {
		return out, err
	}
	defer l.Close()
	out.WrapperPath = l.Path

	ctx, err := l.Ctx()
	if err != nil {
		return out, fmt.Errorf("context: %w", err)
	}
	out.Context = fmt.Sprintf("0x%x", ctx)
	out.Steps = append(out.Steps, "context")

	cfg := StartConfig{
		AppDir:        filepath.Dir(filepath.Dir(accountPath)),
		ProductID:     1002,
		ClientVersion: 4065598732,
	}
	if err := l.CallInit(ctx, cfg.Encode()); err != nil {
		out.Note = fmt.Sprintf("Init: %v", err)
	} else {
		out.Steps = append(out.Steps, "init")
	}
	if back, err := l.ConfigString(ctx); err == nil {
		out.ConfigBytes = len(back)
	}

	cloud, err := l.Cloud(ctx)
	if err != nil {
		out.Note = joinNote(out.Note, fmt.Sprintf("cloud session: %v", err))
		return out, nil
	}
	out.CloudSession = fmt.Sprintf("0x%x", cloud)
	out.Steps = append(out.Steps, "cloud-session")

	if err := l.CloudConfigure(cloud, blob); err != nil {
		out.Note = joinNote(out.Note, fmt.Sprintf("CloudSession::Config: %v", err))
	} else {
		out.CloudConfig = true
		out.Steps = append(out.Steps, "cloud-config")
	}

	// LockToUseCustomAuth returns std::string. On success it holds
	// 0a 22 0a 20 <32 bytes>: a nested message with the custom auth key.
	if key, err := l.LockCloudAuth(cloud); err != nil {
		out.Note = joinNote(out.Note, fmt.Sprintf("LockToUseCustomAuth: %v", err))
	} else {
		out.CustomKeyLen = len(key)
		out.CustomKey = base64.StdEncoding.EncodeToString([]byte(key))
		out.Steps = append(out.Steps, "custom-auth-key")
	}

	// Device session and auth manager do come up once the context is configured.
	// The call used to hang on installations where Init had never run; it is
	// still wrapped in a watchdog because it walks into mars.
	type devRes struct {
		obj uintptr
		err error
	}
	devCh := make(chan devRes, 1)
	go func() {
		obj, err := l.DeviceSession(ctx)
		devCh <- devRes{obj, err}
	}()
	var dev uintptr
	select {
	case got := <-devCh:
		if got.err != nil {
			out.Note = joinNote(out.Note, fmt.Sprintf("DeviceSession: %v", got.err))
			return out, nil
		}
		dev = got.obj
	case <-time.After(20 * time.Second):
		out.Note = joinNote(out.Note, "DeviceSession blocked for 20s")
		return out, nil
	}
	out.DeviceSess = fmt.Sprintf("0x%x", dev)
	out.Steps = append(out.Steps, "device-session")

	auth, err := l.AuthManager(dev)
	if err != nil {
		out.Note = joinNote(out.Note, fmt.Sprintf("GetAuthManager: %v", err))
		return out, nil
	}
	out.AuthManager = fmt.Sprintf("0x%x", auth)
	out.Steps = append(out.Steps, "auth-manager")

	// AuthManagerNoPB::Init takes IlinkAuthConfig, not the cloud session blob:
	// feeding the session bytes there only makes libprotobuf skip unknown
	// fields. It is still called so the manager is in a defined state before the
	// getters run; UserInfo faults at +0x80 without it.
	if err := l.AuthInit(auth, cfg.Encode()); err != nil {
		out.Note = joinNote(out.Note, fmt.Sprintf("AuthManager::Init: %v", err))
	} else {
		out.AuthInit = true
		out.Steps = append(out.Steps, "auth-init")
	}

	if info, err := l.AuthUserInfo(auth); err != nil {
		out.Note = joinNote(out.Note, fmt.Sprintf("UserInfo: %v", err))
	} else {
		decoded := DecodeAuthInfo([]byte(info))
		out.AuthInfo = &decoded
		out.Steps = append(out.Steps, "user-info")
	}

	// NewNetworkManager and UpdateSession are deliberately not called here.
	//
	// Both fault inside the library when the context was not created by
	// Weixin.exe: NewNetworkManager dereferences the per-app instance registry
	// ([ctx+8] -> [+0x28]) that CreateAppInstance fills in, and UpdateSession
	// jumps through an implementation stub that is only installed by the client's
	// own boot sequence. Python survived those faults because ctypes installs a
	// vectored handler; Go has no equivalent, so a native access violation here
	// would take the whole daemon down. The limitation is reported, not probed.
	out.NetworkErr = "NewNetworkManager needs an app instance created by Weixin.exe (CreateAppInstance); a bare context faults at null, so it is not called in-process"
	out.Note = joinNote(out.Note, "在线会话仍需 mars 的 app instance；本接口只走到 AuthManager 层")
	return out, nil
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// BestAccount picks the account record that still carries a usable session,
// preferring a non-expiring one. Empty string means nothing to reuse.
func BestAccount(roots []string) (CloudAccount, bool) {
	var fallback CloudAccount
	var haveFallback bool
	for _, root := range roots {
		for _, a := range Accounts(root) {
			if !a.Valid {
				continue
			}
			if a.NeverExpire {
				return a, true
			}
			if !haveFallback {
				fallback, haveFallback = a, true
			}
		}
	}
	return fallback, haveFallback
}

// DefaultRuntimeDir returns the runtime directory that holds ilink2.dll, using
// the same discovery order as the WMPF host package without importing it.
func DefaultRuntimeDir() (string, error) {
	if v := os.Getenv("CAPX_ILINK_RUNTIME"); v != "" {
		if fileExists(filepath.Join(v, "ilink2.dll")) {
			return v, nil
		}
		return "", fmt.Errorf("CAPX_ILINK_RUNTIME=%s does not contain ilink2.dll", v)
	}
	candidates := []string{
		`D:\wmpf_portable\runtime`,
		`C:\wmpf_portable\runtime`,
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		base := filepath.Join(appData, "Tencent", "xwechat", "xplugin", "plugins", "RadiumWMPF")
		if entries, err := os.ReadDir(base); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					candidates = append(candidates, filepath.Join(base, e.Name(), "extracted", "runtime"))
				}
			}
		}
	}
	for _, c := range candidates {
		if fileExists(filepath.Join(c, "ilink2.dll")) {
			return c, nil
		}
	}
	return "", errors.New("no WMPF runtime with ilink2.dll found; set CAPX_ILINK_RUNTIME")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// ModulePath is a small helper used by tests and the API layer to report which
// binary a session was driven through.
func ModulePath(runtimeDir string) string {
	return strings.TrimRight(runtimeDir, `\/`) + `\ilink2.dll`
}

var _ = windows.Handle(0)
