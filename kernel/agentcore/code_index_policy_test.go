package agentcore

import (
	"testing"

	agentloop "xbai/harness"
	policy "xbai/permission"
)

func TestCodeIndexDynamicEffectsProtectBuildAction(t *testing.T) {
	tool := &CodeIndexTool{}
	if got := agentloop.ToolEffects(tool, `{"action":"build"}`); !got.Contains(policy.EffectWrite) {
		t.Fatalf("build effects = %#v", got)
	}
	if got := agentloop.ToolEffects(tool, `{"action":"search"}`); !got.Contains(policy.EffectRead) || got.Contains(policy.EffectWrite) {
		t.Fatalf("search effects = %#v", got)
	}
}
