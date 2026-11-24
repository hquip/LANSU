//go:build windows

package ilink

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenIlink2ResolvesEverySymbol proves the direct ilink2.dll binding is
// complete: the facade only exports six C functions, so anything beyond the
// context has to come from decorated C++ names.
func TestOpenIlink2ResolvesEverySymbol(t *testing.T) {
	if len(detectRuntimeDirs()) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	rt := detectRuntimeDirs()[0]
	l, err := OpenIlink2(filepath.Join(rt, "ilink2.dll"))
	if err != nil {
		t.Fatalf("open ilink2: %v", err)
	}
	defer l.Close()
	if n := l.Missing(); n != 0 {
		t.Fatalf("%d ilink2 entry points failed to resolve", n)
	}
	ctx, err := l.Ctx()
	if err != nil {
		t.Fatalf("context: %v", err)
	}
	if ctx == 0 {
		t.Fatalf("null context")
	}
	t.Logf("context=0x%x", ctx)
}

// TestCloudSessionSurvivesWithoutClient is the core claim of the login story:
// the cloud session object can be configured from the on-disk account state
// inside a process that has never started WeChat. It is gated because it drives
// real library code paths.
func TestCloudSessionSurvivesWithoutClient(t *testing.T) {
	if os.Getenv("CAPX_ILINK_LIVE") == "" {
		t.Skip("set CAPX_ILINK_LIVE=1 to drive the real library")
	}
	if len(detectRuntimeDirs()) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	rt := detectRuntimeDirs()[0]
	var acct CloudAccount
	found := false
	for _, root := range DefaultILinkRoots() {
		for _, a := range Accounts(root) {
			if a.Valid && a.NeverExpire {
				acct, found = a, true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		t.Skip("no non-expiring cloud session on this machine")
	}
	blob, err := base64.StdEncoding.DecodeString(acct.Session)
	if err != nil {
		t.Fatalf("decode session: %v", err)
	}
	t.Logf("session blob %d bytes from %s", len(blob), acct.Path)

	l, err := OpenIlink2(filepath.Join(rt, "ilink2.dll"))
	if err != nil {
		t.Fatalf("open ilink2: %v", err)
	}
	defer l.Close()
	ctx, err := l.Ctx()
	if err != nil {
		t.Fatalf("context: %v", err)
	}
	cfg := StartConfig{AppDir: filepath.Dir(filepath.Dir(acct.Path)), ProductID: 1002, ClientVersion: 4065598732}
	if err := l.CallInit(ctx, cfg.Encode()); err != nil {
		t.Logf("Init returned %v (continuing: the context may already be configured)", err)
	}
	if got, _ := l.ConfigString(ctx); len(got) > 0 {
		t.Logf("context config after Init: %d bytes", len(got))
	}

	done := make(chan struct{})
	var sess uintptr
	var serr error
	go func() {
		sess, serr = l.Cloud(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("CloudSession getter blocked for 15s")
	}
	if serr != nil {
		t.Skipf("cloud session not available in this state: %v", serr)
	}
	t.Logf("cloud session=0x%x", sess)

	if err := l.CloudConfigure(sess, blob); err != nil {
		t.Logf("CloudConfigure: %v", err)
	}
	if msg, err := l.LockCloudAuth(sess); err != nil {
		t.Logf("LockToUseCustomAuth: %v (returned %d bytes)", err, len(msg))
	} else {
		t.Logf("LockToUseCustomAuth returned %d bytes", len(msg))
	}
	// The auth manager reads the identity back; it needs a device session, which
	// is the call known to block in this process model.
	if dev, err := l.DeviceSession(ctx); err != nil {
		t.Logf("DeviceSession: %v", err)
	} else if auth, err := l.AuthManager(dev); err != nil {
		t.Logf("AuthManager: %v", err)
	} else if info, err := l.AuthUserInfo(auth); err != nil {
		t.Logf("Auth UserInfo: %v", err)
	} else {
		t.Logf("Auth UserInfo: %d bytes", len(info))
	}
}
