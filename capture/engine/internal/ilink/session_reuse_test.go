//go:build windows

package ilink

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDecodeAuthInfoReadsTheSignedOutState pins the wire format the library
// actually returned from AuthManagerNoPB::UserInfo on a signed-out install:
// a protobuf carrying a single varint field 1 = 1.
func TestDecodeAuthInfoReadsTheSignedOutState(t *testing.T) {
	got := DecodeAuthInfo([]byte{0x08, 0x01})
	if !got.AuthFlagOK {
		t.Fatalf("field 1 not decoded: %+v", got)
	}
	if got.AuthFlag != 1 {
		t.Fatalf("field 1 = %d, want 1", got.AuthFlag)
	}
	if got.Fields[1] != 1 {
		t.Fatalf("fields = %v", got.Fields)
	}
}

// TestDecodeAuthInfoIgnoresTextFields checks that a payload carrying a string
// field is preserved as text rather than being mistaken for a flag.
func TestDecodeAuthInfoIgnoresTextFields(t *testing.T) {
	payload := append([]byte{0x08, 0x01}, 0x12, 0x05)
	payload = append(payload, []byte("hello")...)
	got := DecodeAuthInfo(payload)
	if got.Text != "hello" {
		t.Fatalf("text = %q, want hello", got.Text)
	}
	if got.AuthFlag != 1 {
		t.Fatalf("flag = %d", got.AuthFlag)
	}
}

// TestDecodeAuthInfoSurvivesTruncation makes sure a partial payload stops the
// walk instead of indexing past the end.
func TestDecodeAuthInfoSurvivesTruncation(t *testing.T) {
	for _, payload := range [][]byte{
		{0x08},
		{0x12, 0x40, 'a'},
		{0x08, 0x80},
		nil,
	} {
		_ = DecodeAuthInfo(payload)
	}
}

// TestBestAccountPrefersNonExpiring exercises the selection rule used by the API
// layer: a non-expiring record wins over an expiring one, and an empty record is
// never returned.
func TestBestAccountPrefersNonExpiring(t *testing.T) {
	dir := t.TempDir()
	expiring := filepath.Join(dir, "expiring")
	neverDir := filepath.Join(dir, "never")
	for _, d := range []string{expiring, neverDir} {
		if err := os.MkdirAll(filepath.Join(d, "wechat"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(expiring, "wechat", "cloud_account.txt"),
		"kTdiKeyCloudSession=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"+
			"kTdiKeyCloudSessionExpireTime=1770000000\n")
	write(filepath.Join(neverDir, "wechat", "cloud_account.txt"),
		"kTdiKeyCloudSession=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"+
			"kTdiKeyCloudSessionExpireTime=18446744073709551615\n")

	acct, ok := BestAccount([]string{dir})
	if !ok {
		t.Fatal("no account selected")
	}
	if !acct.NeverExpire {
		t.Fatalf("picked the expiring record: %+v", acct)
	}
	if filepath.Dir(filepath.Dir(acct.Path)) != neverDir {
		t.Fatalf("picked %s", acct.Path)
	}
}