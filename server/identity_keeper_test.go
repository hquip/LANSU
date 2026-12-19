package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilterKeeperCookiesPrioritizesGoogleAuthAndFiltersForeign(t *testing.T) {
	raw := []cdpCookie{
		{Name: "evil", Value: "123", Domain: ".evil.com", Path: "/"},
		{Name: "LSID", Value: "accounts-only", Domain: "accounts.google.com", Path: "/", HTTPOnly: true, Secure: true},
		{Name: "theme", Value: "dark", Domain: ".google.com", Path: "/"},
		{Name: "SID", Value: "root-sid", Domain: ".google.com", Path: "/", HTTPOnly: false, Secure: false},
		{Name: "__Secure-1PSID", Value: "p1-sid", Domain: ".google.com", Path: "/", HTTPOnly: true, Secure: true},
		{Name: "__Secure-1PSIDTS", Value: "fresh-ts", Domain: ".google.com", Path: "/", HTTPOnly: true, Secure: true},
		{Name: "SAPISID", Value: "sapisid-val", Domain: ".google.com", Path: "/", Secure: true},
		{Name: "OSID", Value: "console-osid", Domain: "console.cloud.google.com", Path: "/", HTTPOnly: true, Secure: true},
	}

	got, keyNames := filterKeeperCookies(raw, "https://console.cloud.google.com")
	if len(got) != 6 {
		t.Fatalf("expected 6 matched cookies for console.cloud.google.com, got %d: %+v", len(got), got)
	}
	for _, ck := range got {
		if ck.Name == "evil" || ck.Name == "LSID" {
			t.Fatalf("unexpected non-matching cookie leaked: %+v", ck)
		}
	}
	header := buildCookieHeaderString(got)
	for _, want := range []string{"__Secure-1PSID=p1-sid", "__Secure-1PSIDTS=fresh-ts", "SAPISID=sapisid-val", "OSID=console-osid"} {
		if !strings.Contains(header, want) {
			t.Fatalf("cookie header missing %q: %s", want, header)
		}
	}
	if len(keyNames) < 4 {
		t.Fatalf("expected >=4 key auth cookie names, got %v", keyNames)
	}
}

func TestIdentityKeeperProfileDirAndReadyCheck(t *testing.T) {
	dir := t.TempDir()
	s := &Server{dataDir: dir}
	if s.identityKeeperProfileReady(9, "identity-abc") {
		t.Fatal("fresh profile dir should not be ready")
	}
	pDir := s.identityKeeperProfileDir(9, "../identity-abc")
	if !strings.HasPrefix(pDir, dir) || strings.Contains(pDir, "..") {
		t.Fatalf("unsafe profile dir path: %s", pDir)
	}
	cookieFile := filepath.Join(pDir, "Default", "Network", "Cookies")
	if err := os.MkdirAll(filepath.Dir(cookieFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cookieFile, []byte("sqlite-cookie-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !s.identityKeeperProfileReady(9, "../identity-abc") {
		t.Fatal("expected profile dir ready after cookie DB created")
	}
}
