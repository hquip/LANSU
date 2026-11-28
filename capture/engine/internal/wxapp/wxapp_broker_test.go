//go:build windows

package wxapp

import (
	"context"
	"testing"

	"lansu/captureengine/internal/wxauth"
	"lansu/captureengine/internal/wxhost"
)

type fakeBrokerHosts struct {
	fakeHosts
	brokers     map[string]wxhost.BrokerStatus
	startOpts   wxhost.BrokerOptions
	loginReqs   []wxhost.BrokerLoginReq
	launchedApp string
	launchedCfg string
	stoppedID   string
}

func (f *fakeBrokerHosts) BrokerStart(id string, opts wxhost.BrokerOptions) (wxhost.BrokerStatus, error) {
	if id == "" {
		id = "broker0"
	}
	if f.brokers == nil {
		f.brokers = map[string]wxhost.BrokerStatus{}
	}
	f.startOpts = opts
	st := wxhost.BrokerStatus{
		ID:         id,
		Running:    true,
		PID:        9000,
		BrowserPID: 9001,
		Children:   6,
		RuntimeDir: opts.RuntimeDir,
	}
	f.brokers[id] = st
	return st, nil
}
func (f *fakeBrokerHosts) BrokerList() []wxhost.BrokerStatus {
	out := make([]wxhost.BrokerStatus, 0, len(f.brokers))
	for _, b := range f.brokers {
		out = append(out, b)
	}
	return out
}
func (f *fakeBrokerHosts) BrokerGet(id string) (wxhost.BrokerStatus, bool) {
	b, ok := f.brokers[id]
	return b, ok
}
func (f *fakeBrokerHosts) BrokerLaunchApplet(id, appID, entryPath, configB64 string) (map[string]any, error) {
	f.launchedApp = appID
	f.launchedCfg = configB64
	return map[string]any{"ok": true, "app_id": appID}, nil
}
func (f *fakeBrokerHosts) BrokerLogin(id string, req wxhost.BrokerLoginReq) (map[string]any, error) {
	f.loginReqs = append(f.loginReqs, req)
	return map[string]any{"ok": true}, nil
}
func (f *fakeBrokerHosts) BrokerStop(id string) error {
	f.stoppedID = id
	delete(f.brokers, id)
	return nil
}
func (f *fakeBrokerHosts) BrokerStopAll() { f.brokers = map[string]wxhost.BrokerStatus{} }

type fakeDevTools struct {
	enabledPIDs []uint32
}

func (d *fakeDevTools) Enable(pid uint32) (map[string]any, error) {
	d.enabledPIDs = append(d.enabledPIDs, pid)
	return map[string]any{"ok": true, "pid": pid}, nil
}
func (d *fakeDevTools) Status() map[string]any {
	return map[string]any{"injected_pids": d.enabledPIDs}
}

type fakeAuth struct {
	loggedIn bool
	minted   bool
}

func (a *fakeAuth) Status() wxauth.Status {
	return wxauth.Status{LoggedIn: a.loggedIn, Nickname: "Alice", HasLoginBuffer: a.loggedIn}
}
func (a *fakeAuth) EnsureLoginBuffer(ctx context.Context, forceRefresh bool) (string, wxauth.Credentials, error) {
	return "bG9naW5idWY=", wxauth.Credentials{OpenID: "oid1"}, nil
}
func (a *fakeAuth) MintLaunchConfig(ctx context.Context, appID, entryPath string) (wxauth.EnvelopeResult, error) {
	a.minted = true
	return wxauth.EnvelopeResult{AppID: appID, ConfigB64: "ZW52Mjc="}, nil
}

func TestBrokerLaunchAndOpenAppletFlow(t *testing.T) {
	hosts := &fakeBrokerHosts{}
	cdp := &fakeCDP{}
	dt := &fakeDevTools{}
	auth := &fakeAuth{loggedIn: true}

	mgr := NewManager(hosts, cdp, runtimeFixture(), nil)
	mgr.SetDevTools(dt)
	mgr.SetAuth(auth)

	res, err := mgr.OpenApplet(context.Background(), OpenOptions{
		AppID:       "wx141bfb9b73c970a9",
		EntryPath:   "pages/index/index",
		UseEnvelope: true,
	})
	if err != nil {
		t.Fatalf("OpenApplet: %v", err)
	}
	if hosts.startOpts.ProductID != 2888 {
		t.Fatalf("expected product_id=2888 when logged in, got %d", hosts.startOpts.ProductID)
	}
	if len(hosts.loginReqs) != 1 || hosts.loginReqs[0].Mode != "third_app_login" || hosts.loginReqs[0].LoginBuffer != "bG9naW5idWY=" {
		t.Fatalf("unexpected login reqs: %+v", hosts.loginReqs)
	}
	if !auth.minted || hosts.launchedCfg != "ZW52Mjc=" || hosts.launchedApp != "wx141bfb9b73c970a9" {
		t.Fatalf("envelope or app launch mismatch: minted=%v cfg=%q app=%q", auth.minted, hosts.launchedCfg, hosts.launchedApp)
	}
	if len(dt.enabledPIDs) != 1 || dt.enabledPIDs[0] != 9001 {
		t.Fatalf("devtools not attached to browser_pid: %v", dt.enabledPIDs)
	}
	if !cdp.started {
		t.Fatal("CDP bridge not started")
	}
	if res["devtools_hooked"] != true || res["auth_applied"] != true || res["envelope_used"] != true {
		t.Fatalf("unexpected OpenApplet response: %+v", res)
	}

	env := mgr.Environment()
	if !env.Available || !env.LoggedIn || env.LoginUser != "Alice" || env.BrokerCount != 1 || !env.DevToolsReady {
		t.Fatalf("unexpected environment: %+v", env)
	}
	wins, err := mgr.Windows()
	if err != nil || len(wins) != 1 || wins[0].ID != "broker0" || wins[0].PID != 9001 {
		t.Fatalf("unexpected windows: %+v err=%v", wins, err)
	}
	if err := mgr.Stop("broker0"); err != nil || hosts.stoppedID != "broker0" {
		t.Fatalf("stop broker: err=%v stopped=%q", err, hosts.stoppedID)
	}
}

type failingReauth struct {
	fakeAuth
	calls int
}

func (a *failingReauth) EnsureLoginBuffer(ctx context.Context, forceRefresh bool) (string, wxauth.Credentials, error) {
	a.calls++
	return "", wxauth.Credentials{}, &wxauth.ProtocolError{Stage: "refresh_main", Code: -109, Message: "token expired"}
}

func TestOfficialWeChatRootGuardAndReauthShortCircuit(t *testing.T) {
	hosts := &fakeBrokerHosts{}
	cdp := &fakeCDP{}
	auth := &failingReauth{fakeAuth: fakeAuth{loggedIn: true}}

	mgr := NewManager(hosts, cdp, runtimeFixture(), nil)
	mgr.SetAuth(auth)

	radiumDir := `C:\Users\demo\AppData\Roaming\Tencent\xwechat\radium`
	pkgSubDir := `C:\Users\demo\AppData\Roaming\Tencent\xwechat\radium\users\abc\applet\packages`
	if !isOfficialWeChatDataDir(radiumDir) || !isOfficialWeChatDataDir(pkgSubDir) {
		t.Fatal("expected official WeChat radium / applet\\packages dirs to be detected")
	}
	if err := mgr.SetDataRoot(radiumDir); err == nil {
		t.Fatal("SetDataRoot must reject official WeChat radium cache dir")
	}
	if err := mgr.SetDataRoot(pkgSubDir); err == nil {
		t.Fatal("SetDataRoot must reject nested applet\\packages dir")
	}

	// OpenApplet passing official radium dir should fall back to isolated DataRoot + emit root_warning,
	// and -109 reauth error should short-circuit without redundant retries.
	res, err := mgr.OpenApplet(context.Background(), OpenOptions{
		AppID:   "wx35a9d032155c4766",
		RootDir: pkgSubDir,
	})
	if err != nil {
		t.Fatalf("OpenApplet: %v", err)
	}
	if isOfficialWeChatDataDir(hosts.startOpts.RootDir) {
		t.Fatalf("broker started with official WeChat dir: %s", hosts.startOpts.RootDir)
	}
	if rw, _ := res["root_warning"].(string); rw == "" {
		t.Fatalf("expected root_warning in response, got: %+v", res)
	}
	if aw, _ := res["auth_warning"].(string); aw == "" || auth.calls != 2 {
		// 1 call in launchBroker + 1 call in OpenApplet (no 2x inner retry loop on -109).
		t.Fatalf("expected actionable auth_warning and no inner retry on -109: calls=%d aw=%q", auth.calls, aw)
	}
}
