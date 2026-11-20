package recon

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"xbai/skill"
)

func TestEmbeddedSourcesExtractConcurrentlyWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	var group sync.WaitGroup
	failures := make(chan error, 12)
	roots := make(chan string, 12)
	for i := 0; i < 12; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			root, err := Extract(dir)
			if err != nil {
				failures <- err
			} else {
				roots <- root
			}
		}()
	}
	group.Wait()
	close(failures)
	close(roots)
	for err := range failures {
		t.Fatal(err)
	}
	root := ""
	for path := range roots {
		if root == "" {
			root = path
		}
		if path != root {
			t.Fatal("same embedded bundle generated different cache roots")
		}
	}
	for _, relative := range []string{"launch.py", "stdio_mcp.py", "assetx/assetx_mcp.py", "assetx/tools.json", "cehui/cehui.py"} {
		data, err := os.ReadFile(filepath.Join(root, relative))
		if err != nil || len(data) == 0 {
			t.Fatal("runtime source missing", relative, err)
		}
	}
	filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Name() == ".env" {
			t.Error("personal environment was embedded")
		}
		return err
	})
	target := filepath.Join(root, "assetx", "tools.json")
	os.WriteFile(target, []byte("tampered"), 0600)
	if _, err := Extract(dir); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(target)
	if !strings.Contains(string(data), "assetx_assets") {
		t.Fatal("source cache was not repaired")
	}
}
func TestReconSkillGatesTheSelectedSourceNames(t *testing.T) {
	registry, err := skill.Load(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	selected, ok := registry.Lookup("asset-intelligence")
	if !ok {
		t.Fatal("selected intelligence workflow missing")
	}
	names := skill.MCPNames(selected)
	if len(names) != 2 || names[0] != "assetx" || names[1] != "cehui" {
		t.Fatalf("source names are not wired into native skill gating: %v", names)
	}
}
func TestConfigPersistsReferencesNotCredentialValues(t *testing.T) {
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	env := filepath.Join(dir, "secret.env")
	os.WriteFile(python, []byte("fixture"), 0600)
	os.WriteFile(env, []byte("ASSETX_TOKEN=not-in-config"), 0600)
	cfg := Config{AssetX: ServiceConfig{Python: python, EnvFile: env, Enabled: true}}
	if err := SaveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(ConfigPath(dir))
	if strings.Contains(string(data), "not-in-config") {
		t.Fatal("credential value copied into configuration")
	}
	got, err := LoadConfig(dir)
	if err != nil || got.AssetX.EnvFile != env {
		t.Fatal("reference lost", err)
	}
	cfg.AssetX.EnvFile = "relative.env"
	if err = SaveConfig(dir, cfg); err == nil {
		t.Fatal("relative secret file accepted")
	}
}
