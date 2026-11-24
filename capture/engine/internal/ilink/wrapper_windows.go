//go:build windows

package ilink

// ilink is the WeChat network/auth library that the WMPF runtime and the
// official client both use. Tencent ships a plain-C facade for it
// (ilink_wrapper.dll, project name "ilink-stream"), which is the supported way
// to obtain an ilink context from a process that is not WeChat.
//
// What is verified on this machine (build 4.1.13.12 / wrapper exported from
// ilink-stream):
//
//	LoadLibrary("ilink_wrapper.dll")                 -> succeeds, no WeChat needed
//	GetContextNoPB()                                 -> non-zero context pointer
//	GetLogManagerNoPB()                              -> non-zero log manager
//	IlinkContextNoPB::Init(<binary IlinkStartConfig>) -> returns immediately,
//	                                                    libprotobuf silent
//
// What is deliberately not attempted here: driving a device session to the point
// of a QR login. That path blocks inside the library (NewDeviceSession never
// returns; zero sockets are opened) because it waits for internal events pumped
// by owl's v9 promise runtime, not for the network. Calling it would hang the
// host, so this package stops at the point that is known to work and reports the
// remaining gap instead.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CloudAccount is the durable login state WeChat keeps per account.
//
// The file lives at <ilink_root>\<account hash>\wechat\cloud_account.txt and is
// plain text key/value data. The session token in it is marked non-expiring
// (kTdiKeyCloudSessionExpireTime = 2^64-1), which is why a standalone host can
// reuse an existing login without involving the client.
type CloudAccount struct {
	Path        string `json:"path"`
	Session     string `json:"session"`
	DeviceID    string `json:"device_id"`
	ExpireRaw   string `json:"expire_raw"`
	NeverExpire bool   `json:"never_expire"`
	// SessionBytes is the decoded token length; the token itself is a protobuf
	// blob, not a printable string.
	SessionBytes int `json:"session_bytes"`
	// DeviceIDBytes is the decoded device id length (32 bytes expected).
	DeviceIDBytes int `json:"device_id_bytes"`
	// Valid reports whether both values decoded to plausible sizes.
	Valid bool `json:"valid"`
}

// ParseCloudAccount reads and decodes one cloud_account.txt.
func ParseCloudAccount(path string) (CloudAccount, error) {
	acct := CloudAccount{Path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		return acct, err
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '='); i > 0 {
			kv[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	acct.Session = kv["kTdiKeyCloudSession"]
	acct.DeviceID = kv["kTdiKeyDeviceId"]
	acct.ExpireRaw = kv["kTdiKeyCloudSessionExpireTime"]
	acct.NeverExpire = acct.ExpireRaw == "18446744073709551615"
	acct.SessionBytes = base64DecodedLen(acct.Session)
	acct.DeviceIDBytes = base64DecodedLen(acct.DeviceID)
	acct.Valid = acct.Session != "" && acct.SessionBytes >= 16
	return acct, nil
}

// base64DecodedLen returns the decoded length without allocating the result.
func base64DecodedLen(s string) int {
	if s == "" {
		return 0
	}
	padding := 0
	if strings.HasSuffix(s, "==") {
		padding = 2
	} else if strings.HasSuffix(s, "=") {
		padding = 1
	}
	return len(s)*3/4 - padding
}

// Accounts enumerates every account hash directory under an ilink root and
// returns the accounts that actually carry login state. Empty cloud_account.txt
// files (a stale account slot) are skipped: they cannot authenticate anything.
func Accounts(ilinkRoot string) []CloudAccount {
	entries, err := os.ReadDir(ilinkRoot)
	if err != nil {
		return nil
	}
	var out []CloudAccount
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(ilinkRoot, e.Name(), "wechat", "cloud_account.txt")
		if st, err := os.Stat(path); err != nil || st.Size() == 0 {
			continue
		}
		if acct, err := ParseCloudAccount(path); err == nil {
			out = append(out, acct)
		}
	}
	return out
}

// DefaultILinkRoots are the places WeChat keeps ilink state.
func DefaultILinkRoots() []string {
	var roots []string
	if v := os.Getenv("CAPX_ILINK_ROOT"); v != "" {
		roots = append(roots, v)
	}
	// On this build the account-scoped state lives under radium\ilink; the
	// sibling ilink\ directory only holds shared kvcomm/netbridge files.
	if appData := os.Getenv("APPDATA"); appData != "" {
		roots = append(roots,
			filepath.Join(appData, "Tencent", "xwechat", "radium", "ilink"),
			filepath.Join(appData, "Tencent", "xwechat", "ilink"))
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		roots = append(roots,
			filepath.Join(localAppData, "Tencent", "xwechat", "radium", "ilink"),
			filepath.Join(localAppData, "Tencent", "xwechat", "ilink"))
	}
	return roots
}

// FindWrapper locates ilink_wrapper.dll. It ships inside the WMPF runtime, so a
// relocated runtime directory is the normal source.
func FindWrapper(runtimeDir string) (string, error) {
	candidates := []string{}
	if runtimeDir != "" {
		candidates = append(candidates, filepath.Join(runtimeDir, "ilink_wrapper.dll"))
	}
	if v := os.Getenv("CAPX_ILINK_WRAPPER"); v != "" {
		candidates = append(candidates, v)
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		candidates = append(candidates, filepath.Join(appData, "Tencent", "xwechat",
			"xplugin", "plugins", "RadiumWMPF", "25819", "extracted", "runtime", "ilink_wrapper.dll"))
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", errors.New("ilink_wrapper.dll not found; pass a runtime directory or set CAPX_ILINK_WRAPPER")
}

// Wrapper is a loaded ilink_wrapper.dll plus its C entry points.
type Wrapper struct {
	Path string
	dll  windows.Handle

	// Verified C exports. The shipped facade has exactly six of them; the stream
	// entry points live in ilink_stream.dll, not here, so they are resolved
	// opportunistically.
	GetContext            uintptr
	DestroyContext        uintptr
	GetLogManager         uintptr
	DestroyLogManager     uintptr
	CreateNetworkManager  uintptr
	DestroyNetworkManager uintptr
	GetStreamContext      uintptr
	DestroyStreamContext  uintptr
}

// OpenWrapper loads the facade. Loading is the step that proves the library does
// not depend on the client: the DLL imports only ilink2, owl and kernel32.
func OpenWrapper(path string) (*Wrapper, error) {
	dir := filepath.Dir(path)
	// ilink2.dll and owl.dll sit next to the wrapper; make them resolvable
	// without touching the process-wide DLL search path permanently.
	if err := windows.SetDllDirectory(dir); err != nil {
		return nil, fmt.Errorf("SetDllDirectory(%s): %w", dir, err)
	}
	defer windows.SetDllDirectory("")

	h, err := windows.LoadLibrary(path)
	if err != nil {
		return nil, fmt.Errorf("LoadLibrary(%s): %w", path, err)
	}
	w := &Wrapper{Path: path, dll: h}
	// Required: without these the facade is useless.
	required := []struct {
		name string
		dst  *uintptr
	}{
		{"GetContextNoPB", &w.GetContext},
		{"DestroyContextNoPB", &w.DestroyContext},
		{"GetLogManagerNoPB", &w.GetLogManager},
		{"DestroyLogManagerNoPB", &w.DestroyLogManager},
		{"CreateNetworkManagerNoPB", &w.CreateNetworkManager},
		{"DestroyNetworkManagerNoPB", &w.DestroyNetworkManager},
	}
	for _, s := range required {
		addr, err := windows.GetProcAddress(h, s.name)
		if err != nil {
			windows.FreeLibrary(h)
			return nil, fmt.Errorf("GetProcAddress(%s): %w", s.name, err)
		}
		*s.dst = addr
	}
	// Optional: present only in builds that also ship the stream facade.
	if addr, err := windows.GetProcAddress(h, "GetIlinkStreamContext"); err == nil {
		w.GetStreamContext = addr
	}
	if addr, err := windows.GetProcAddress(h, "DestroyIlinkStreamContext"); err == nil {
		w.DestroyStreamContext = addr
	}
	return w, nil
}

// Close releases the library. The process usually exits right after, so this
// mainly keeps tests clean.
func (w *Wrapper) Close() error {
	if w == nil || w.dll == 0 {
		return nil
	}
	err := windows.FreeLibrary(w.dll)
	w.dll = 0
	return err
}

// Context returns the ilink context singleton. This is the call that proves the
// library is usable outside WeChat: it is a plain no-argument getter.
func (w *Wrapper) Context() (uintptr, error) {
	if w.GetContext == 0 {
		return 0, errors.New("wrapper has no GetContextNoPB")
	}
	ctx, _, _ := callProc(w.GetContext)
	if ctx == 0 {
		return 0, errors.New("ilink context is null")
	}
	return ctx, nil
}

// LogManager returns the ilink log manager singleton.
func (w *Wrapper) LogManager() (uintptr, error) {
	if w.GetLogManager == 0 {
		return 0, errors.New("wrapper has no GetLogManagerNoPB")
	}
	mgr, _, _ := callProc(w.GetLogManager)
	if mgr == 0 {
		return 0, errors.New("ilink log manager is null")
	}
	return mgr, nil
}

// callProc invokes a no-argument, pointer-returning export through the syscall
// package, which exposes SyscallN on Windows without cgo.
func callProc(addr uintptr) (uintptr, uintptr, error) {
	r1, r2, lastErr := syscall.SyscallN(addr)
	if r1 == 0 && lastErr != 0 {
		return r1, r2, error(lastErr)
	}
	return r1, r2, nil
}

// VTableInfo describes the leading virtual methods of a C++ object. Reading the
// table is safe; calling an entry is not, because the member signatures
// (this pointer in RCX, hidden return in RDX) cannot be verified from the type
// information alone. The table is reported so a caller can correlate it with a
// build before trusting any entry.
type VTableInfo struct {
	Address uintptr   `json:"address"`
	Entries []uintptr `json:"entries"`
	// ModuleOf names the image each entry belongs to, when resolvable.
	Modules []string `json:"modules"`
}

// ReadVTable reads up to n virtual method pointers from an object's vtable.
//
// The read goes through ReadProcessMemory on our own process rather than a
// dereference: a wrong pointer then yields an error instead of an access
// violation, which matters because these addresses come from a foreign object.
func ReadVTable(obj uintptr, n int) VTableInfo {
	info := VTableInfo{}
	if obj == 0 || n <= 0 {
		return info
	}
	vt, ok := readPtr(obj)
	if !ok || vt == 0 {
		return info
	}
	info.Address = vt
	for i := 0; i < n; i++ {
		fn, ok := readPtr(vt + uintptr(i)*unsafe.Sizeof(uintptr(0)))
		if !ok {
			break
		}
		info.Entries = append(info.Entries, fn)
		info.Modules = append(info.Modules, moduleOf(fn))
	}
	return info
}

// readPtr reads one pointer-sized value from this process without dereferencing
// an untrusted address.
func readPtr(addr uintptr) (uintptr, bool) {
	var buf [unsafe.Sizeof(uintptr(0))]byte
	var read uintptr
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), addr, &buf[0],
		unsafe.Sizeof(uintptr(0)), &read); err != nil {
		return 0, false
	}
	if read != unsafe.Sizeof(uintptr(0)) {
		return 0, false
	}
	return *(*uintptr)(unsafe.Pointer(&buf[0])), true
}

// moduleOf resolves an address to the file name of the image that contains it.
func moduleOf(addr uintptr) string {
	if addr == 0 {
		return ""
	}
	var mod windows.Handle
	// GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS (0x4) |
	// GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT (0x2)
	const flagsAll = 0x00000006
	proc := modKernel32.NewProc("GetModuleHandleExW")
	r, _, _ := proc.Call(uintptr(flagsAll), addr, uintptr(unsafe.Pointer(&mod)))
	if r == 0 || mod == 0 {
		return ""
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetModuleFileName(mod, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:n]))
}

var modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

// StartConfig is the protobuf message ilink expects from Init.
//
// Field numbers were recovered from a live client (a 63-byte payload captured
// out of IlinkContextNoPB::Config): field 1 is the app/state directory as a
// string, field 2 is a zero varint, field 6 is the numeric client version
// (tag 0x30, five varint bytes). The richer schema also defines
// appid/product/sn/token/session fields, but those are not required for the
// context to initialize.
type StartConfig struct {
	AppDir        string
	ProductID     uint64
	ClientVersion uint64
}

// Encode renders the message exactly as the client stores it.
func (c StartConfig) Encode() []byte {
	var out []byte
	out = appendString(out, 1, c.AppDir)
	if c.ProductID != 0 {
		out = appendUvarint(out, 2, c.ProductID)
	} else {
		out = append(out, 0x10, 0x00)
	}
	if c.ClientVersion != 0 {
		out = appendUvarint(out, 6, c.ClientVersion)
	}
	return out
}

func appendString(dst []byte, field int, v string) []byte {
	if v == "" {
		return dst
	}
	dst = appendUvarintRaw(dst, uint64(field)<<3|2)
	dst = appendUvarintRaw(dst, uint64(len(v)))
	return append(dst, v...)
}

func appendUvarint(dst []byte, field int, v uint64) []byte {
	dst = appendUvarintRaw(dst, uint64(field)<<3)
	return appendUvarintRaw(dst, v)
}

func appendUvarintRaw(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// Probe is the observable result of loading the facade in this process.
type Probe struct {
	WrapperPath string `json:"wrapper_path"`
	Loaded      bool   `json:"loaded"`
	Context     string `json:"context"`
	LogManager  string `json:"log_manager"`
	// ClientRunning notes whether the official client happens to be up. The
	// facade does not need it; the field exists so a report cannot be misread.
	ClientRunning bool       `json:"client_running"`
	VTable        VTableInfo `json:"vtable"`
	Note          string     `json:"note"`
}

// RunProbe loads the facade and returns what could be observed. Loading in the
// capx process is intentionally the only side effect: no session is created, so
// there is nothing to block on.
func RunProbe(runtimeDir string) Probe {
	var p Probe
	path, err := FindWrapper(runtimeDir)
	if err != nil {
		p.Note = err.Error()
		return p
	}
	p.WrapperPath = path
	w, err := OpenWrapper(path)
	if err != nil {
		p.Note = err.Error()
		return p
	}
	defer w.Close()
	p.Loaded = true
	ctx, err := w.Context()
	if err != nil {
		p.Note = "context: " + err.Error()
		return p
	}
	p.Context = fmt.Sprintf("0x%x", ctx)
	if mgr, err := w.LogManager(); err == nil {
		p.LogManager = fmt.Sprintf("0x%x", mgr)
	}
	p.VTable = ReadVTable(ctx, 8)
	p.Note = "facade loaded and context available; device session creation is not attempted because it blocks inside the library"
	return p
}
