//go:build windows

package ilink

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// TestStartConfigEncodeMatchesCapturedPayload pins the encoder against the exact
// 63-byte payload observed coming out of a live client's IlinkContextNoPB::Config.
// Getting this byte-for-byte right is what makes Init return quietly instead of
// logging "skip field fail".
func TestStartConfigEncodeMatchesCapturedPayload(t *testing.T) {
	const appDir = `C:\Users\baisha\AppData\Roaming\Tencent\xwechat\ilink`
	got := StartConfig{AppDir: appDir, ClientVersion: 4065598732}.Encode()
	want := []byte{
		0x0a, 0x35, // field 1, length 53
	}
	want = append(want, []byte(appDir)...)
	want = append(want, 0x10, 0x00) // field 2, varint 0
	want = append(want, 0x30, 0x8c, 0xba, 0xd0, 0x92, 0x0f) // field 3, varint 4065598732
	if len(got) != len(want) {
		t.Fatalf("length = %d, want %d\ngot  % x\nwant % x", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d = 0x%02x, want 0x%02x\ngot  % x\nwant % x", i, got[i], want[i], got, want)
		}
	}
	if len(got) != 63 {
		t.Fatalf("payload is %d bytes, the client's is 63", len(got))
	}
	if v := binary.AppendUvarint(nil, 4065598732); len(v) != 5 {
		t.Fatalf("client version should encode in 5 varint bytes, got %d", len(v))
	}
}

// TestParseCloudAccountReadsRealState decodes a copy of the real file layout and
// checks the non-expiring marker, which is the whole reason a standalone host can
// reuse a login.
func TestParseCloudAccountReadsRealState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cloud_account.txt")
	content := "kTdiKeyCloudSession=IIrn5sMBKhuSQwAXEO0OGAAiENwBAAAABQAAAQAAAAAAAAAwAQ==\n" +
		"kTdiKeyCloudSessionExpireTime=18446744073709551615\n" +
		"kTdiKeyDeviceId=n33zdfIudGF4TvVuxPQ4Y1dFRSZcOLVHyiTUTxwuabs=\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	acct, err := ParseCloudAccount(path)
	if err != nil {
		t.Fatalf("ParseCloudAccount: %v", err)
	}
	if !acct.NeverExpire {
		t.Errorf("expire marker not recognised: raw=%q", acct.ExpireRaw)
	}
	if !acct.Valid {
		t.Errorf("account should be valid: %+v", acct)
	}
	if acct.SessionBytes != 37 {
		t.Errorf("session decoded length = %d, want 37", acct.SessionBytes)
	}
	if acct.DeviceIDBytes != 32 {
		t.Errorf("device id decoded length = %d, want 32", acct.DeviceIDBytes)
	}
}

// TestAccountsSkipsEmptySlots documents that a stale account directory with an
// empty cloud_account.txt must not be reported as usable.
func TestAccountsSkipsEmptySlots(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "e1ff26b2a753ec0d95bc0ee44c79dc25", "wechat")
	stale := filepath.Join(root, "c930a4f086c32bbd0e61b9f014a0b1a4", "wechat")
	for _, d := range []string{live, stale} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(live, "cloud_account.txt"),
		[]byte("kTdiKeyCloudSession=IIrn5sMBKhuSQwAXEO0OGAAiENwBAAAABQAAAQAAAAAAAAAwAQ==\nkTdiKeyCloudSessionExpireTime=18446744073709551615\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "cloud_account.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	accts := Accounts(root)
	if len(accts) != 1 {
		t.Fatalf("got %d accounts, want 1 (the empty slot must be skipped)", len(accts))
	}
	if !accts[0].NeverExpire {
		t.Errorf("live account lost its non-expiring flag")
	}
}

// TestOpenWrapperLoadsWithoutClient is the core claim of this package: the facade
// loads and yields a context in a plain Go process, with no WeChat involvement.
func TestOpenWrapperLoadsWithoutClient(t *testing.T) {
	runtimeDir := os.Getenv("CAPX_ILINK_RUNTIME")
	if runtimeDir == "" {
		rts := detectRuntimeDirs()
		if len(rts) == 0 {
			t.Skip("no WMPF runtime available to source ilink_wrapper.dll from")
		}
		runtimeDir = rts[0]
	}
	path, err := FindWrapper(runtimeDir)
	if err != nil {
		t.Skip(err)
	}
	w, err := OpenWrapper(path)
	if err != nil {
		t.Fatalf("OpenWrapper(%s): %v", path, err)
	}
	defer w.Close()
	ctx, err := w.Context()
	if err != nil {
		t.Fatalf("Context: %v", err)
	}
	if ctx == 0 {
		t.Fatalf("context pointer is zero")
	}
	t.Logf("wrapper=%s ctx=0x%x", path, ctx)
	if mgr, err := w.LogManager(); err != nil {
		t.Errorf("LogManager: %v", err)
	} else {
		t.Logf("log manager=0x%x", mgr)
	}
	vt := ReadVTable(ctx, 8)
	if vt.Address == 0 || len(vt.Entries) == 0 {
		t.Fatalf("vtable unreadable: %+v", vt)
	}
	t.Logf("vtable=0x%x entries=%v modules=%v", vt.Address, vt.Entries, vt.Modules)
}

// TestProbeReportsGap makes sure the probe never claims a working login: the
// device-session step is unverified by design, and the note must say so.
func TestProbeReportsGap(t *testing.T) {
	runtimeDir := os.Getenv("CAPX_ILINK_RUNTIME")
	if runtimeDir == "" {
		rts := detectRuntimeDirs()
		if len(rts) == 0 {
			t.Skip("no WMPF runtime available")
		}
		runtimeDir = rts[0]
	}
	p := RunProbe(runtimeDir)
	if !p.Loaded {
		t.Skipf("wrapper not loadable here: %s", p.Note)
	}
	if p.Context == "" {
		t.Fatalf("probe loaded the facade but reported no context: %+v", p)
	}
	if p.Note == "" {
		t.Fatalf("probe must state what remains unverified")
	}
}

// detectRuntimeDirs is a tiny local discovery helper so the ilink package does
// not import wxhost just for a path.
func detectRuntimeDirs() []string {
	var out []string
	if v := os.Getenv("CAPX_WMPF_RUNTIME"); v != "" {
		out = append(out, v)
	}
	for _, base := range []string{`D:\wmpf_portable\runtime`, `C:\wmpf_portable\runtime`} {
		if st, err := os.Stat(filepath.Join(base, "ilink_wrapper.dll")); err == nil && st.Mode().IsRegular() {
			out = append(out, base)
		}
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		p := filepath.Join(appData, "Tencent", "xwechat", "xplugin", "plugins", "RadiumWMPF", "25819", "extracted", "runtime")
		if st, err := os.Stat(filepath.Join(p, "ilink_wrapper.dll")); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}
