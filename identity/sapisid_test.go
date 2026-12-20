package identity

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleSAPISIDHashDerivation(t *testing.T) {
	now := time.Unix(1766000000, 0)
	cookies := []Cookie{
		{Name: "SAPISID", Value: "test-sapisid-val/abc"},
		{Name: "__Secure-1PAPISID", Value: "test-1p-val"},
		{Name: "__Secure-3PAPISID", Value: "test-3p-val"},
	}
	origin := "https://console.cloud.google.com"
	got := buildGoogleSAPISIDAuth(cookies, origin, now)
	wantSum := sha1.Sum([]byte(fmt.Sprintf("%d %s %s", now.Unix(), "test-sapisid-val/abc", origin)))
	wantPrefix := fmt.Sprintf("SAPISIDHASH %d_%s", now.Unix(), hex.EncodeToString(wantSum[:]))
	if !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("got %q, want prefix %q", got, wantPrefix)
	}
	if !strings.Contains(got, "SAPISID1PHASH ") || !strings.Contains(got, "SAPISID3PHASH ") {
		t.Fatalf("expected 1P and 3P hash parts, got %q", got)
	}
}

func TestApplyResponseCookiesPersistsRotationAndIgnoresForeign(t *testing.T) {
	p := Profile{Origin: "https://console.cloud.google.com"}
	c := Credentials{
		Cookies: []Cookie{
			{Name: "__Secure-1PSIDTS", Value: "old-ts-token", Domain: ".google.com", Path: "/"},
			{Name: "SID", Value: "keep-sid", Domain: ".google.com", Path: "/"},
		},
	}
	resp := &http.Response{
		Header: http.Header{
			"Set-Cookie": []string{
				"__Secure-1PSIDTS=new-ts-token; Domain=.google.com; Path=/; Secure; HttpOnly",
				"evil=1; Domain=.evil.com; Path=/",
				"SID=; Max-Age=-1; Path=/",
			},
		},
	}
	changed := applyResponseCookies(p, &c, resp)
	if !changed {
		t.Fatal("expected rotated cookie to mark credentials changed")
	}
	gotMap := map[string]string{}
	for _, ck := range c.Cookies {
		gotMap[ck.Name] = ck.Value
	}
	if gotMap["__Secure-1PSIDTS"] != "new-ts-token" {
		t.Fatalf("expected rotated __Secure-1PSIDTS, got %q", gotMap["__Secure-1PSIDTS"])
	}
	if gotMap["SID"] != "keep-sid" {
		t.Fatalf("explicit Max-Age=-1 should not blindly wipe SID, got %q", gotMap["SID"])
	}
	if _, hasEvil := gotMap["evil"]; hasEvil {
		t.Fatal("foreign domain cookie must be ignored")
	}
}

func TestComputeValidUntilIgnoresShortLivedGoogleRollingCookies(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cookies := []Cookie{
		{Name: "SID", Value: "long-sid", Expires: float64(now.Add(30 * 24 * time.Hour).Unix())},
		{Name: "__Secure-1PSIDTS", Value: "short-rolling", Expires: float64(now.Add(10 * time.Minute).Unix())},
		{Name: "SIDCC", Value: "short-sidcc", Expires: float64(now.Add(5 * time.Minute).Unix())},
		{Name: "OTZ", Value: "aux", Expires: float64(now.Add(2 * time.Minute).Unix())},
	}
	until := computeValidUntil(now, cookies)
	if until.Sub(now) < time.Hour {
		t.Fatalf("rolling Google cookies prematurely truncated ValidUntil: %v", until.Sub(now))
	}
}

func TestGoogleIdentityAllowsAllGoogleSubdomainsWithDomainScopedCookies(t *testing.T) {
	store := &Store{}
	p := Profile{
		ID:     "identity-google-a",
		Origin: "https://console.cloud.google.com",
	}
	c := Credentials{
		Cookies: []Cookie{
			{Name: "SID", Value: "root-sid", Domain: ".google.com", Path: "/"},
			{Name: "SAPISID", Value: "root-sapisid", Domain: ".google.com", Path: "/", Secure: true},
			{Name: "__Secure-1PSIDTS", Value: "fresh-ts", Domain: ".google.com", Path: "/", HTTPOnly: true, Secure: true},
			{Name: "OSID", Value: "console-only-osid", Domain: "console.cloud.google.com", Path: "/", HTTPOnly: true, Secure: true},
			{Name: "HOSTONLY", Value: "host-only-val", Domain: "", Path: "/"},
		},
	}

	// 1. Sibling web app (drive.google.com): allowed, receives .google.com cookies only,
	// does NOT leak console.cloud.google.com OSID or host-only cookies, and hashes drive.google.com.
	hdrDrive, err := store.headers(p, c, "https://drive.google.com/drive/u/0/my-drive")
	if err != nil {
		t.Fatalf("sibling Google domain should be allowed, got err: %v", err)
	}
	ckDrive := hdrDrive.Get("Cookie")
	if !strings.Contains(ckDrive, "SID=root-sid") || !strings.Contains(ckDrive, "__Secure-1PSIDTS=fresh-ts") {
		t.Fatalf("missing .google.com cookies on drive.google.com: %s", ckDrive)
	}
	if strings.Contains(ckDrive, "OSID=") || strings.Contains(ckDrive, "HOSTONLY=") {
		t.Fatalf("host-specific cookies leaked to sibling domain: %s", ckDrive)
	}
	if hdrDrive.Get("Origin") != "https://drive.google.com" || !strings.HasPrefix(hdrDrive.Get("Authorization"), "SAPISIDHASH ") {
		t.Fatalf("expected drive.google.com Origin + SAPISIDHASH, got Origin=%q Auth=%q", hdrDrive.Get("Origin"), hdrDrive.Get("Authorization"))
	}

	// 2. First-party Google API proxy (cloudconsole-pa.clients6.google.com): uses p.Origin as caller Origin.
	hdrAPI, err := store.headers(p, c, "https://cloudconsole-pa.clients6.google.com/v1/projects")
	if err != nil {
		t.Fatalf("clients6.google.com should be allowed, got err: %v", err)
	}
	if hdrAPI.Get("Origin") != "https://console.cloud.google.com" {
		t.Fatalf("expected clients6 Origin=%q, got %q", p.Origin, hdrAPI.Get("Origin"))
	}

	// 3. Exact same origin still receives OSID + HOSTONLY.
	hdrConsole, err := store.headers(p, c, "https://console.cloud.google.com/billing")
	if err != nil {
		t.Fatalf("same origin failed: %v", err)
	}
	if !strings.Contains(hdrConsole.Get("Cookie"), "OSID=console-only-osid") || !strings.Contains(hdrConsole.Get("Cookie"), "HOSTONLY=host-only-val") {
		t.Fatalf("same origin missing host cookies: %s", hdrConsole.Get("Cookie"))
	}

	// 4. Foreign non-Google domain MUST still be rejected!
	if _, err := store.headers(p, c, "https://evil.example.com/"); err == nil {
		t.Fatal("foreign non-Google domain must be rejected")
	}

	// 5. Non-Google identity MUST still reject sibling subdomains!
	nonGoogle := Profile{ID: "identity-app", Origin: "https://app.example.com"}
	if _, err := store.headers(nonGoogle, Credentials{Cookies: []Cookie{{Name: "s", Value: "1", Domain: ".example.com"}}}, "https://other.example.com/"); err == nil {
		t.Fatal("non-Google identity must stay strictly same-origin")
	}
}
