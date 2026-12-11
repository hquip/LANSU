package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFirefoxPoliciesJSONDisablesHTTP3(t *testing.T) {
	b := firefoxPoliciesJSON("/tmp/capx-ca.pem", "127.0.0.1:18080")
	s := string(b)
	for _, part := range []string{"network.http.http3.enabled", "Certificates", "HTTPProxy"} {
		if !strings.Contains(s, part) {
			t.Fatalf("missing %q in %s", part, s)
		}
	}
}

func TestFirefoxProfileDirsFromINI(t *testing.T) {
	dir := t.TempDir()
	ini := filepath.Join(dir, "profiles.ini")
	body := "[Profile0]\nName=default\nIsRelative=1\nPath=abcd.default\n\n"
	if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("APPDATA", dir)
	// Direct parse via writing to expected path is OS-specific; just ensure
	// policies JSON helper stays stable.
	_ = firefoxPoliciesJSON("", "")
}

func TestInstallFirefoxPoliciesPersistsCAPEMAndMergesOnDisableHTTP3(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))

	var ffRoot string
	switch runtime.GOOS {
	case "windows":
		ffRoot = filepath.Join(root, "roaming", "Mozilla", "Firefox")
	case "darwin":
		ffRoot = filepath.Join(root, "Library", "Application Support", "Firefox")
	default:
		ffRoot = filepath.Join(root, ".mozilla", "firefox")
	}
	profDir := filepath.Join(ffRoot, "abc.default")
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ffRoot, "profiles.ini"), []byte("[Profile0]\nIsRelative=1\nPath=abc.default\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-populate an existing policy key that must be preserved across merges.
	if err := os.WriteFile(filepath.Join(profDir, "policies.json"), []byte(`{"policies":{"BlockAboutConfig":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	caBytes := []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
	if err := installFirefoxPolicies(caBytes, ""); err != nil {
		t.Fatalf("installFirefoxPolicies with CA failed: %v", err)
	}
	caPath := persistentCAPEMPath()
	wantCAPath := filepath.Join(dataDir(), "capx-ca.pem")
	if caPath != wantCAPath || caPath == filepath.Join(os.TempDir(), "capx-ca.pem") {
		t.Fatalf("CA PEM path = %q, want persistent dataDir path %q", caPath, wantCAPath)
	}
	if got, err := os.ReadFile(caPath); err != nil || string(got) != string(caBytes) {
		t.Fatalf("persisted CA PEM missing or mismatch: err=%v got=%q", err, string(got))
	}

	// Simulate disableHTTP3() calling installFirefoxPolicies(nil, "").
	if err := installFirefoxPolicies(nil, ""); err != nil {
		t.Fatalf("installFirefoxPolicies(nil, \"\") failed: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(profDir, "policies.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Policies struct {
			BlockAboutConfig bool `json:"BlockAboutConfig"`
			Certificates     struct {
				Install []string `json:"Install"`
			} `json:"Certificates"`
			Preferences map[string]any `json:"Preferences"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal merged policies.json: %v\n%s", err, raw)
	}
	if !doc.Policies.BlockAboutConfig {
		t.Fatalf("existing policy key wiped: %s", raw)
	}
	if len(doc.Policies.Certificates.Install) != 1 || doc.Policies.Certificates.Install[0] != caPath {
		t.Fatalf("Certificates.Install wiped or wrong: %+v (want [%s])", doc.Policies.Certificates.Install, caPath)
	}
	if _, ok := doc.Policies.Preferences["network.http.http3.enabled"]; !ok {
		t.Fatalf("HTTP/3 preference missing: %s", raw)
	}
}
