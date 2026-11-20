package apitest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCachedCatalogAndConfigReplacement(t *testing.T) {
	entries, err := Catalog()
	if err != nil || len(entries) != 59 {
		t.Fatal("unexpected MCP catalog", len(entries), err)
	}
	found := map[string]bool{}
	for _, tool := range entries {
		if found[tool.Name] || tool.Name == "" || len(tool.InputSchema) == 0 {
			t.Fatal("invalid tool entry", tool.Name)
		}
		found[tool.Name] = true
	}
	for _, name := range []string{"httpRaw", "queryPostgres", "executeServiceChange"} {
		if !found[name] {
			t.Fatal("missing tool", name)
		}
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Dir(ConfigPath(root)), 0700)
	for _, enabled := range []bool{true, false, true} {
		if err := SaveConfig(root, Config{Node: "fixture-node", Python: "fixture-python", Enabled: enabled}); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(root)
		if err != nil || cfg.Enabled != enabled || cfg.Node != "fixture-node" {
			t.Fatal("configuration replacement corrupted", err)
		}
	}
}
