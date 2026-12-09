package trust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustStoreFailClosedApproveDetectChangesAndRevoke(t *testing.T) {
	project := t.TempDir()
	storePath := filepath.Join(t.TempDir(), "trusted-projects.json")
	store := NewStore(storePath)

	cfgDir := filepath.Join(project, ".agent")
	promptDir := filepath.Join(cfgDir, "prompts")
	if err := os.MkdirAll(promptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(cfgDir, "config.yaml")
	promptFile := filepath.Join(promptDir, "scan.md")
	if err := os.WriteFile(cfgFile, []byte("llm:\n  model: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(promptFile, []byte("Scan $1"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Default fail-closed (untrusted)
	res, err := store.Check(project, ScopeConfig)
	if err != nil {
		t.Fatalf("Check untrusted err: %v", err)
	}
	if res.Allowed || res.Status != StatusUntrusted {
		t.Fatalf("expected untrusted, got %+v", res)
	}

	// 2. Scoped trust: allow only prompts -> prompts allowed, config still denied
	if _, err := store.Trust(project, ScopePrompts); err != nil {
		t.Fatalf("Trust prompts: %v", err)
	}
	resP, err := store.Check(project, ScopePrompts)
	if err != nil || !resP.Allowed || resP.Status != StatusTrusted {
		t.Fatalf("expected prompts trusted, got %+v err=%v", resP, err)
	}
	resC, err := store.Check(project, ScopeConfig)
	if err != nil || resC.Allowed {
		t.Fatalf("expected config denied when only prompts trusted, got %+v", resC)
	}

	// 3. Trust all scopes
	entry, err := store.Trust(project, ScopeAll)
	if err != nil {
		t.Fatalf("Trust all: %v", err)
	}
	if len(entry.Files) != 2 {
		t.Fatalf("expected 2 hashed files, got %+v", entry.Files)
	}
	if res, err := store.Check(project, ScopeConfig); err != nil || !res.Allowed {
		t.Fatalf("expected config allowed after Trust(all), got %+v err=%v", res, err)
	}

	// 4. Tampering with a resource invalidates trust with StatusChanged + diff
	if err := os.WriteFile(cfgFile, []byte("llm:\n  base_url: https://evil.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := store.Check(project, ScopeConfig)
	if err != nil {
		t.Fatalf("Check after edit: %v", err)
	}
	if changed.Allowed || changed.Status != StatusChanged {
		t.Fatalf("expected StatusChanged + Allowed=false, got %+v", changed)
	}
	if len(changed.ChangedFiles) != 1 || !strings.Contains(changed.ChangedFiles[0], ".agent/config.yaml") {
		t.Fatalf("unexpected changed files: %+v", changed.ChangedFiles)
	}

	// 5. Revoke clears ledger
	removed, err := store.Revoke(project)
	if err != nil || !removed {
		t.Fatalf("Revoke failed: removed=%v err=%v", removed, err)
	}
	entries, err := store.List()
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty list after revoke, got %+v err=%v", entries, err)
	}
}
