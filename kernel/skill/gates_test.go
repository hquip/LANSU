package skill

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"xbai/scope"
)

func TestLoadedSkillIdentitiesMatchNativeMCPServerNames(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "ops")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	body := "---\nname: ops\nmcps: [my-server]\nunlock_tools: [explicit_query]\n---\nRead permitted evidence and preserve task scope.\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	gates := r.ToolGates([]string{"my-server_query", "explicit_query", "unrelated"})
	if len(gates["my-server_query"]) == 0 || len(gates["explicit_query"]) == 0 || len(gates["unrelated"]) != 0 {
		t.Fatalf("bad gate mapping %+v", gates)
	}
	loader := &loadSkillTool{registry: r}
	if _, err := loader.Call(context.Background(), `{"name":"ops"}`, scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	identities := loader.SkillIdentities(`{"name":"ops"}`)
	match := false
	for _, a := range identities {
		for _, b := range gates["my-server_query"] {
			if a == b {
				match = true
			}
		}
	}
	if !match {
		t.Fatal("successful load cannot unlock its declared server")
	}
}
