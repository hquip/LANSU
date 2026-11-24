//go:build windows

package ilink

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This file binds ilink2.dll directly. The ilink_wrapper.dll facade deliberately
// stops at the context pointer (six C exports, nothing else), so everything past
// it has to come from the decorated C++ names the linker exported.
//
// Calling convention, as read off the disassembly (Microsoft x64):
//
//	static member          RCX = hidden return slot        (IlinkContextNoPB::Instance)
//	member, class return   RCX = this, RDX = return slot   (Config, UserInfo, GetCloudSession)
//	member, scalar return  RCX = this, RDX = arg0          (Logout -> int)
//	member, void           RCX = this, RDX = arg0          (Init, Config(string const&))
//
// The member-with-class-return case is the one that bites: the hidden return
// slot goes in RDX, not RCX, so the callee still sees `this` in RCX. Every
// getter stub in ilink2.dll starts with `mov rdi,rdx` / `mov rbx,rcx` and then
// dereferences [rcx+0x18] as the control block of its own member shared_ptr,
// which only works if RCX is `this`. Swapping the two makes the callee treat a
// stack buffer as `this` and read arbitrary offsets out of it.
//
// shared_ptr<T>  {object pointer, control block}
// std::string    {16-byte SSO union, size, capacity}
//
// Bindings use decorated names rather than vtable indices because ilink reorders
// its virtual tables between builds while the exported symbols stay stable.
//
// Several methods matter here in a non-obvious way: LockToUseCustomAuth and the
// UserInfo family return std::string (not a bool), and Logout returns int.
// AuthManagerNoPB additionally requires Init(config) before any getter: calling
// UserInfo on a fresh manager dereferences a null member and faults at +0x80.

// Ilink2 is ilink2.dll loaded directly.
type Ilink2 struct {
	Path string
	dll  windows.Handle

	// Resolved entry points. Fields carry an Fn suffix so they never collide
	// with the Go method names wrapping them.
	InstanceFn   uintptr
	InitFn       uintptr
	ConfigFn     uintptr
	CloudFn      uintptr
	SingletonFn  uintptr
	DeviceFn     uintptr
	NewNetFn     uintptr
	NetChangedFn uintptr
	SetProxyFn   uintptr

	CloudConfigFn uintptr
	CloudLockFn   uintptr // returns std::string
	CloudLogoutFn uintptr // returns int

	AuthFn           uintptr // DeviceSessionNoPB::GetAuthManager()
	AuthUserFn       uintptr // AuthManagerNoPB::UserInfo()
	AuthSessionFn    uintptr // AuthManagerNoPB::GetSession()
	AuthRawDataFn    uintptr // AuthManagerNoPB::GetAuthRawData()
	AuthInitFn       uintptr // AuthManagerNoPB::Init(std::string const&)
	AuthTokenFn      uintptr // AuthManagerNoPB::UpdateIlinkToken(std::string const&)
	AuthUpdateSessFn uintptr // AuthManagerNoPB::UpdateSession(std::string const&)
	AuthLogoutFn     uintptr // AuthManagerNoPB::Logout() -> int

	SingletonConfigFn uintptr
	SingletonUserFn   uintptr

	SmcUinFn      uintptr
	SmcBaseInfoFn uintptr
	SmcFlushFn    uintptr
	CancelAllFn   uintptr
}

// ilinkExport pairs a decorated name with the field that stores its address.
var ilinkExports = []struct {
	name string
	slot func(*Ilink2) *uintptr
}{
	{"?Instance@IlinkContextNoPB@zidl_export@ilink@@SA?AV?$shared_ptr@VIlinkContextNoPB@zidl_export@ilink@@@std@@XZ", func(l *Ilink2) *uintptr { return &l.InstanceFn }},
	{"?Init@IlinkContextNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.InitFn }},
	{"?Config@IlinkContextNoPB@zidl_export@ilink@@QEAA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ", func(l *Ilink2) *uintptr { return &l.ConfigFn }},
	{"?GetCloudSession@IlinkContextNoPB@zidl_export@ilink@@QEAA?AV?$shared_ptr@VCloudSessionNoPB@zidl_export@ilink@@@std@@XZ", func(l *Ilink2) *uintptr { return &l.CloudFn }},
	{"?GetSingletonSession@IlinkContextNoPB@zidl_export@ilink@@QEAA?AV?$shared_ptr@VSingletonSessionNoPB@zidl_export@ilink@@@std@@XZ", func(l *Ilink2) *uintptr { return &l.SingletonFn }},
	{"?NewDeviceSession@IlinkContextNoPB@zidl_export@ilink@@QEAA?AV?$shared_ptr@VDeviceSessionNoPB@zidl_export@ilink@@@std@@XZ", func(l *Ilink2) *uintptr { return &l.DeviceFn }},
	{"?NewNetworkManager@IlinkContextNoPB@zidl_export@ilink@@QEAA?AV?$shared_ptr@VNetworkManagerNoPB@zidl_export@ilink@@@std@@AEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@5@_K@Z", func(l *Ilink2) *uintptr { return &l.NewNetFn }},
	{"?NetworkChanged@IlinkContextNoPB@zidl_export@ilink@@QEAAXXZ", func(l *Ilink2) *uintptr { return &l.NetChangedFn }},
	{"?SetProxy@IlinkContextNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.SetProxyFn }},
	{"?Config@CloudSessionNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.CloudConfigFn }},
	{"?LockToUseCustomAuth@CloudSessionNoPB@zidl_export@ilink@@QEAA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ", func(l *Ilink2) *uintptr { return &l.CloudLockFn }},
	{"?Logout@CloudSessionNoPB@zidl_export@ilink@@QEAAHXZ", func(l *Ilink2) *uintptr { return &l.CloudLogoutFn }},
	{"?GetAuthManager@DeviceSessionNoPB@zidl_export@ilink@@QEAA?AV?$shared_ptr@VAuthManagerNoPB@zidl_export@ilink@@@std@@XZ", func(l *Ilink2) *uintptr { return &l.AuthFn }},
	{"?UserInfo@AuthManagerNoPB@zidl_export@ilink@@QEAA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ", func(l *Ilink2) *uintptr { return &l.AuthUserFn }},
	{"?GetSession@AuthManagerNoPB@zidl_export@ilink@@QEAA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ", func(l *Ilink2) *uintptr { return &l.AuthSessionFn }},
	{"?GetAuthRawData@AuthManagerNoPB@zidl_export@ilink@@QEAA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ", func(l *Ilink2) *uintptr { return &l.AuthRawDataFn }},
	{"?Init@AuthManagerNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.AuthInitFn }},
	{"?UpdateIlinkToken@AuthManagerNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.AuthTokenFn }},
	{"?UpdateSession@AuthManagerNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.AuthUpdateSessFn }},
	{"?Logout@AuthManagerNoPB@zidl_export@ilink@@QEAAHXZ", func(l *Ilink2) *uintptr { return &l.AuthLogoutFn }},
	{"?Config@SingletonSessionNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@_N0@Z", func(l *Ilink2) *uintptr { return &l.SingletonConfigFn }},
	{"?UserInfo@SingletonSessionNoPB@zidl_export@ilink@@QEAA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ", func(l *Ilink2) *uintptr { return &l.SingletonUserFn }},
	{"?SetSmcUin@NetworkManagerNoPB@zidl_export@ilink@@QEAAXI@Z", func(l *Ilink2) *uintptr { return &l.SmcUinFn }},
	{"?SetSmcBaseInfo@NetworkManagerNoPB@zidl_export@ilink@@QEAAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z", func(l *Ilink2) *uintptr { return &l.SmcBaseInfoFn }},
	{"?SmcFlush@NetworkManagerNoPB@zidl_export@ilink@@QEAAXXZ", func(l *Ilink2) *uintptr { return &l.SmcFlushFn }},
	{"?CancelAllTask@NetworkManagerNoPB@zidl_export@ilink@@QEAAXXZ", func(l *Ilink2) *uintptr { return &l.CancelAllFn }},
}

// OpenIlink2 loads ilink2.dll and resolves the decorated entry points.
func OpenIlink2(path string) (*Ilink2, error) {
	dir := dirOf(path)
	if err := windows.SetDllDirectory(dir); err != nil {
		return nil, fmt.Errorf("SetDllDirectory(%s): %w", dir, err)
	}
	defer windows.SetDllDirectory("")
	h, err := windows.LoadLibrary(path)
	if err != nil {
		return nil, fmt.Errorf("LoadLibrary(%s): %w", path, err)
	}
	l := &Ilink2{Path: path, dll: h}
	for _, e := range ilinkExports {
		addr, err := windows.GetProcAddress(h, e.name)
		if err != nil {
			windows.FreeLibrary(h)
			return nil, fmt.Errorf("GetProcAddress(%s): %w", e.name, err)
		}
		*e.slot(l) = addr
	}
	return l, nil
}

// Missing reports how many entry points failed to resolve.
func (l *Ilink2) Missing() int {
	n := 0
	for _, e := range ilinkExports {
		if *e.slot(l) == 0 {
			n++
		}
	}
	return n
}

// Close releases the library.
func (l *Ilink2) Close() error {
	if l == nil || l.dll == 0 {
		return nil
	}
	err := windows.FreeLibrary(l.dll)
	l.dll = 0
	return err
}

// Ctx returns the IlinkContextNoPB singleton object pointer.
func (l *Ilink2) Ctx() (uintptr, error) {
	var out struct{ obj, ctrl uintptr }
	syscall.SyscallN(l.InstanceFn, uintptr(unsafe.Pointer(&out)))
	if out.obj == 0 {
		return 0, errors.New("IlinkContextNoPB::Instance returned a null pointer")
	}
	return out.obj, nil
}

// ConfigString reads the context's current IlinkStartConfig back out. An empty
// result means the context has not consumed a config yet.
//
// Argument order was read off the disassembly rather than guessed:
// GetCloudSession's stub starts with `mov rdi,rdx` / `mov r8,rcx` and then
// dereferences [rcx+0x18] as the control block of the member shared_ptr, which
// only makes sense if RCX is `this`. So for a *non-static* member returning a
// class, the ABI is RCX = this and RDX = hidden return slot (the return slot
// only moves into RCX for static members, as IlinkContextNoPB::Instance does).
func (l *Ilink2) ConfigString(ctx uintptr) ([]byte, error) {
	if ctx == 0 {
		return nil, errors.New("ilink context is null")
	}
	var str msvcString
	r1, _, _ := syscall.SyscallN(l.ConfigFn, ctx, uintptr(unsafe.Pointer(&str)))
	_ = r1
	return msvcStringBytes(&str), nil
}

// CallInit feeds an IlinkStartConfig blob into the context.
func (l *Ilink2) CallInit(ctx uintptr, config []byte) error {
	if ctx == 0 {
		return errors.New("ilink context is null")
	}
	buf := newMsvcBuf(config)
	syscall.SyscallN(l.InitFn, ctx, buf.ptr())
	buf.release()
	return nil
}

// CallSetProxy forwards a proxy spec ("host:port" / "http://..." /
// "socks5://..."). mars accepts it but applies it only to newly created tasks,
// so a caller must also cancel existing tasks and rebuild connections.
func (l *Ilink2) CallSetProxy(ctx uintptr, spec string) error {
	if ctx == 0 {
		return errors.New("ilink context is null")
	}
	buf := newMsvcBuf([]byte(spec))
	syscall.SyscallN(l.SetProxyFn, ctx, buf.ptr())
	buf.release()
	return nil
}

// CallNetworkChanged tells the context the host network changed; mars then
// rebuilds its long and short connections using the current proxy and server
// lists.
func (l *Ilink2) CallNetworkChanged(ctx uintptr) error {
	if ctx == 0 {
		return errors.New("ilink context is null")
	}
	syscall.SyscallN(l.NetChangedFn, ctx)
	return nil
}

// Cloud returns the CloudSessionNoPB object, which owns the cloud session blob
// (kTdiKeyCloudSession) and its "never expires" flag.
func (l *Ilink2) Cloud(ctx uintptr) (uintptr, error) {
	return l.sharedGetter(ctx, l.CloudFn, "CloudSession")
}

// Singleton returns the SingletonSessionNoPB object.
func (l *Ilink2) Singleton(ctx uintptr) (uintptr, error) {
	return l.sharedGetter(ctx, l.SingletonFn, "SingletonSession")
}

// DeviceSession creates the device session that hosts the auth manager. This is
// the call that blocks inside the library when the process has no event loop
// pumping owl's promise machinery, so callers must run it with a watchdog.
func (l *Ilink2) DeviceSession(ctx uintptr) (uintptr, error) {
	return l.sharedGetter(ctx, l.DeviceFn, "DeviceSession")
}

func (l *Ilink2) sharedGetter(ctx, fn uintptr, label string) (uintptr, error) {
	if ctx == 0 {
		return 0, errors.New("ilink context is null")
	}
	var out struct{ obj, ctrl uintptr }
	syscall.SyscallN(fn, ctx, uintptr(unsafe.Pointer(&out)))
	if out.obj == 0 {
		return 0, fmt.Errorf("%s not constructed yet (call Init first)", label)
	}
	return out.obj, nil
}

// CloudConfigure pushes a session blob into CloudSessionNoPB::Config.
func (l *Ilink2) CloudConfigure(sess uintptr, blob []byte) error {
	if sess == 0 {
		return errors.New("cloud session is null")
	}
	buf := newMsvcBuf(blob)
	syscall.SyscallN(l.CloudConfigFn, sess, buf.ptr())
	buf.release()
	return nil
}

// LockCloudAuth calls LockToUseCustomAuth. The method returns std::string (the
// mangled type is `?AV?$basic_string@...XZ`, not a bool), so the hidden return
// slot has to be supplied or the callee writes through a register that holds a
// method address. The returned text is forwarded to the caller; on success it
// holds 0a 22 0a 20 <32 bytes>, a nested message with the custom auth key.
//
// Errors are never taken from GetLastError: a C++ member function does not set
// it, so the value SyscallN reports belongs to whatever ran before on that
// thread. Only the returned string carries information here.
func (l *Ilink2) LockCloudAuth(sess uintptr) (string, error) {
	if sess == 0 {
		return "", errors.New("cloud session is null")
	}
	var str msvcString
	syscall.SyscallN(l.CloudLockFn, sess, uintptr(unsafe.Pointer(&str)))
	return string(msvcStringBytes(&str)), nil
}

// CloudLogout calls CloudSessionNoPB::Logout, which returns int.
func (l *Ilink2) CloudLogout(sess uintptr) (int, error) {
	if sess == 0 {
		return 0, errors.New("cloud session is null")
	}
	r1, _, _ := syscall.SyscallN(l.CloudLogoutFn, sess)
	return int(int32(r1)), nil
}

// AuthManager returns the AuthManagerNoPB that owns the QR/login flow. It lives
// behind a device session.
func (l *Ilink2) AuthManager(devSess uintptr) (uintptr, error) {
	return l.sharedGetter(devSess, l.AuthFn, "AuthManager")
}

// AuthUserInfo reads AuthManagerNoPB::UserInfo.
func (l *Ilink2) AuthUserInfo(auth uintptr) (string, error) {
	return l.stringGetter(auth, l.AuthUserFn)
}

// AuthSession reads AuthManagerNoPB::GetSession, the reusable login session.
func (l *Ilink2) AuthSession(auth uintptr) (string, error) {
	return l.stringGetter(auth, l.AuthSessionFn)
}

// AuthRawData reads AuthManagerNoPB::GetAuthRawData.
func (l *Ilink2) AuthRawData(auth uintptr) (string, error) {
	return l.stringGetter(auth, l.AuthRawDataFn)
}

// AuthInit feeds a config blob into AuthManagerNoPB::Init.
func (l *Ilink2) AuthInit(auth uintptr, blob []byte) error {
	return l.callStringArg(auth, l.AuthInitFn, blob)
}

// AuthUpdateToken calls AuthManagerNoPB::UpdateIlinkToken.
func (l *Ilink2) AuthUpdateToken(auth uintptr, token string) error {
	return l.callStringArg(auth, l.AuthTokenFn, []byte(token))
}

// AuthUpdateSession calls AuthManagerNoPB::UpdateSession: this is how a stored
// session is handed back to the library instead of scanning a QR code.
func (l *Ilink2) AuthUpdateSession(auth uintptr, session string) error {
	return l.callStringArg(auth, l.AuthUpdateSessFn, []byte(session))
}

// AuthLogout calls AuthManagerNoPB::Logout, which returns int.
func (l *Ilink2) AuthLogout(auth uintptr) (int, error) {
	if auth == 0 {
		return 0, errors.New("auth manager is null")
	}
	r1, _, _ := syscall.SyscallN(l.AuthLogoutFn, auth)
	return int(int32(r1)), nil
}

func (l *Ilink2) callStringArg(obj, fn uintptr, blob []byte) error {
	if obj == 0 {
		return errors.New("session object is null")
	}
	buf := newMsvcBuf(blob)
	syscall.SyscallN(fn, obj, buf.ptr())
	buf.release()
	return nil
}

// SingletonConfigure pushes a singleton-session blob in.
func (l *Ilink2) SingletonConfigure(sess uintptr, blob []byte, async bool, extra string) error {
	if sess == 0 {
		return errors.New("singleton session is null")
	}
	b := newMsvcBuf(blob)
	x := newMsvcBuf([]byte(extra))
	var flag uintptr
	if async {
		flag = 1
	}
	// Config(std::string const&, bool, std::string const&): RCX=this, RDX=blob,
	// R8=bool (low byte), R9=extra.
	syscall.SyscallN(l.SingletonConfigFn, sess, b.ptr(), flag, x.ptr())
	b.release()
	x.release()
	return nil
}

// SingletonUserInfo reads SingletonSessionNoPB::UserInfo.
func (l *Ilink2) SingletonUserInfo(sess uintptr) (string, error) {
	return l.stringGetter(sess, l.SingletonUserFn)
}

func (l *Ilink2) stringGetter(obj, fn uintptr) (string, error) {
	if obj == 0 {
		return "", errors.New("session object is null")
	}
	var str msvcString
	syscall.SyscallN(fn, obj, uintptr(unsafe.Pointer(&str)))
	return string(msvcStringBytes(&str)), nil
}

// NetworkManager builds a mars network manager for an app id.
func (l *Ilink2) NetworkManager(ctx uintptr, appID string, uin uint64) (uintptr, error) {
	if ctx == 0 {
		return 0, errors.New("ilink context is null")
	}
	app := newMsvcBuf([]byte(appID))
	var out struct{ obj, ctrl uintptr }
	syscall.SyscallN(l.NewNetFn, ctx, uintptr(unsafe.Pointer(&out)), app.ptr(), uintptr(uin))
	app.release()
	if out.obj == 0 {
		return 0, errors.New("NewNetworkManager returned a null pointer")
	}
	return out.obj, nil
}

// SmcUin sets the mars SMC user number.
func (l *Ilink2) SmcUin(nm uintptr, uin uint32) error {
	if nm == 0 {
		return errors.New("network manager is null")
	}
	syscall.SyscallN(l.SmcUinFn, nm, uintptr(uin))
	return nil
}

// SmcBaseInfo sets the SMC base info blob.
func (l *Ilink2) SmcBaseInfo(nm uintptr, blob []byte) error {
	return l.callStringArg(nm, l.SmcBaseInfoFn, blob)
}

// CancelAllTask drops every in-flight mars task; this is what makes a proxy or
// server-list change take effect on connections that already exist.
func (l *Ilink2) CancelAllTask(nm uintptr) error {
	if nm == 0 {
		return errors.New("network manager is null")
	}
	syscall.SyscallN(l.CancelAllFn, nm)
	return nil
}

// SmcFlush flushes the SMC connection cache.
func (l *Ilink2) SmcFlush(nm uintptr) error {
	if nm == 0 {
		return errors.New("network manager is null")
	}
	syscall.SyscallN(l.SmcFlushFn, nm)
	return nil
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '\\' || p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}
