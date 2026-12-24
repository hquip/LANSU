package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"xbai/mcp"
	"xbai/permission"
	"xbai/tool"
)

type nativeMCPConnection struct {
	name   string
	client *mcp.Client
}

func openNativeMCP(ctx context.Context, name, command string, environment map[string]string, args []string) (mcpClient, error) {
	env := []string{}
	for key, value := range environment {
		env = append(env, key+"="+value)
	}
	sort.Strings(env)
	client := mcp.NewStdio(command, args, env, mcp.WithClientInfo("LANSU", "native"))
	if err := client.Connect(ctx); err != nil {
		client.Close()
		return nil, err
	}
	return &nativeMCPConnection{name, client}, nil
}
func (c *nativeMCPConnection) Close() error { return c.client.Close() }
func (c *nativeMCPConnection) Tools(ctx context.Context) ([]tool.Tool, error) {
	definitions, err := c.client.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	tools := make([]tool.Tool, 0, len(definitions))
	clean := func(value string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
				return r
			}
			return '_'
		}, value)
	}
	for _, definition := range definitions {
		entry := definition
		var schema map[string]any
		if json.Unmarshal(entry.InputSchema, &schema) != nil {
			schema = map[string]any{"type": "object"}
		}
		readonly, _ := entry.Annotations["readOnlyHint"].(bool)
		tools = append(tools, tool.Define(tool.Definition{Name: "mcp__" + clean(c.name) + "__" + clean(entry.Name), Description: entry.Description, Schema: schema, ReadOnly: func(json.RawMessage) bool { return readonly }, Concurrent: func(json.RawMessage) bool { return readonly }, Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
			return permission.Permit()
		}, Execute: func(ctx context.Context, input json.RawMessage, execution *tool.ExecutionContext) (tool.Result, error) {
			var params map[string]any
			if err := json.Unmarshal(input, &params); err != nil {
				return tool.Result{}, err
			}
			callCtx := ctx
			var cancelCall context.CancelFunc
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				callCtx, cancelCall = context.WithTimeout(ctx, 120*time.Second)
				defer cancelCall()
			}
			reply, err := c.client.CallToolWithProgress(callCtx, entry.Name, params, func(progress mcp.Progress) {
				if execution != nil && execution.Emit != nil {
					execution.Emit(tool.ProgressInfo{Message: progress.Message})
				}
			})
			if err != nil {
				return tool.Result{}, fmt.Errorf("MCP call failed: %w", err)
			}
			result := tool.Text(strings.Join(reply.Texts(), "\n"))
			result.IsError = reply.IsError
			return result, nil
		}}))
	}
	return tools, nil
}
