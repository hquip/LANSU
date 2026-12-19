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
