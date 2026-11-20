package harness

import (
	"testing"

	policy "xbai/permission"
)

func TestRegistryPreservesOrderAndReplacement(t *testing.T) {
	registry := NewRegistry()
	registry.Register(&legacyTool{name: "one"})
	registry.Register(&legacyTool{name: "two"})
	registry.Register(&legacyTool{name: "one"})
	if got := registry.Names(); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("names = %#v", got)
	}
	if !registry.Unregister("one") || registry.Unregister("missing") {
		t.Fatal("unexpected unregister result")
	}
	if got := registry.Names(); len(got) != 1 || got[0] != "two" {
		t.Fatalf("names after remove = %#v", got)
	}
}

func TestLegacyToolEffectsClassifyPatchBackupActions(t *testing.T) {
	list := ToolEffects(&legacyTool{name: "workspace_patch_backup"}, `{"action":"list"}`)
	if len(list) != 1 || list[0] != policy.EffectRead {
		t.Fatalf("list effects = %#v", list)
	}
	restore := ToolEffects(&legacyTool{name: "workspace_patch_backup"}, `{"action":"restore"}`)
	if len(restore) != 1 || restore[0] != policy.EffectWrite {
		t.Fatalf("restore effects = %#v", restore)
	}
}
