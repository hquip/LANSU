package mcp

import (
	"golang.org/x/sys/windows"
	"path/filepath"
	"strings"
	"testing"
)

func TestOAuthStateHasProtectedWindowsACL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "token.json")
	if e := SaveOAuthFile(p, map[string]string{"fixture": "private"}); e != nil {
		t.Fatal(e)
	}
	sd, e := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	acl := sd.String()
	if !strings.Contains(acl, "D:P") || strings.Contains(acl, ";;;WD)") || strings.Contains(acl, ";;;BU)") || strings.Count(acl, "(A;") != 2 {
		t.Fatalf("OAuth file inherited broad access: %s", acl)
	}
}
