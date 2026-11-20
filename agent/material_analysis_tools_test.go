package agent

import (
	"context"
	"encoding/json"
	"testing"

	"xbai/llm"
	actool "xbai/tool"
)

func TestMaterialAnalysisUsesTypedToolsAndPreservesLegacyAndOrdinaryFileWork(t *testing.T) {
	oldAugment, oldResolve := ToolAugment, ToolResolve
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	ToolResolve = nil
	for _, tc := range []struct {
		name, role                         string
		material, publish, read, write, ls bool
	}{
		{"typed JS", "js_analyst", true, true, false, false, false},
		{"typed component", "component_analyst", true, true, true, false, false},
		{"disabled publisher fallback", "js_analyst", true, false, true, true, true},
		{"ordinary file work", "js_analyst", false, true, true, true, true},
		{"asset materials retain file handoff", "asset_mapper", true, true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ToolAugment = func(context.Context, string) ([]actool.Tool, DeferredInfo, func()) {
				tools := []actool.Tool{}
				for _, name := range []string{"inspect_js_material", "publish_material_analysis"} {
					if name == "publish_material_analysis" && !tc.publish {
						continue
					}
					tools = append(tools, actool.Define(actool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
						t.Fatal("schema inspection must not execute tools")
						return actool.Text(""), nil
					}}))
				}
				return tools, DeferredInfo{}, nil
			}
			checked := false
			provider := executionPolicyProvider{call: func(request llm.CompletionRequest) llm.ChatMessage {
				names := map[string]bool{}
				for _, tool := range request.Tools {
					names[tool.Name] = true
				}
				for name, want := range map[string]bool{"Read": tc.read, "Write": tc.write, "LS": tc.ls, "publish_material_analysis": tc.publish && (!tc.material || tc.role == "js_analyst" || tc.role == "component_analyst")} {
					if names[name] != want {
						t.Errorf("%s visible=%t, want %t", name, names[name], want)
					}
				}
				if tc.material && tc.publish && names["Bash"] {
					t.Error("typed material job still advertised Shell")
				}
				checked = true
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Saved material scope inspected")})
			}}
			chat := NewChatAgent(provider, "fixture", t.TempDir(), nil, 0)
			chat.SetNonStreaming(func() bool { return true })
			ctx := t.Context()
			if tc.material {
				ctx = WithMaterialAnalysis(ctx)
			}
			if _, err := chat.Chat(ctx, tc.role, "material-tool-surface", "Inspect the available tool surface", 1, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			if !checked {
				t.Fatal("model request not inspected")
			}
		})
	}
}
