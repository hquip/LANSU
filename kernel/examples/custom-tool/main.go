// This example uses only public SDK packages and needs no model key or network.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"xbai/agentcore"
	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type echo struct{}

func (echo) Active() bool                { return false }
func (echo) Effects() permission.Effects { return permission.Effects{permission.EffectRead} }
func (echo) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "echo", Description: "Echo text locally", Parameters: map[string]any{
		"type": "object", "required": []string{"text"},
		"properties": map[string]any{"text": map[string]any{"type": "string"}},
	}}
}
func (echo) Call(_ context.Context, args string, _ scope.Scope) (string, error) {
	var in struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return "", err
	}
	return in.Text, nil
}

func main() {
	registry := tool.NewRegistry()
	registry.Register(echo{})
	turn := 0
	provider := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "example-1", Name: "echo", Arguments: `{"text":"x-bai SDK: tool executed"}`}}}, nil
		}
		return &llm.Turn{Content: messages[len(messages)-1].Content}, nil
	})
	result := agentcore.Engine{}.Run(context.Background(), agentcore.Request{
		LLM: config.LLMConfig{Enabled: true, Model: "offline-example"}, Provider: provider,
		Tools: registry, SystemPrompt: "Run the local echo tool.", Goal: "Demonstrate the public SDK.", MaxSteps: 3,
	})
	if result.Err != nil {
		log.Fatal(result.Err)
	}
	fmt.Println(result.Final)
}
