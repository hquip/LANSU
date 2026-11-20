package capture

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"lansu/captureengine/embed"
	"net/url"
	"path"
	"strings"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

// Catalog is source-defined and performs no capture initialization or OS work.
func Catalog() []embed.ToolDefinition { return embed.ToolCatalog() }
func Tools(resolve func() (*Service, error)) []tool.Tool {
	out := []tool.Tool{}
	for _, spec := range Catalog() {
		spec := spec
		out = append(out, tool.Define(tool.Definition{Name: spec.Name, Description: spec.Description, Schema: spec.Schema,
			ReadOnly: func(json.RawMessage) bool { return spec.Method == "GET" }, Concurrent: func(json.RawMessage) bool { return spec.Method == "GET" },
			Inspect: func(ctx context.Context, args json.RawMessage, pc permission.PolicyContext) permission.CheckResult {
				if spec.Name == "capx_api" {
					var input struct{ Path, Method string }
					if json.Unmarshal(args, &input) != nil {
						return permission.Reject("invalid capture API input")
					}
					u, err := url.ParseRequestURI(input.Path)
					if err != nil {
						return permission.Reject("invalid capture API path")
					}
					endpoint := path.Clean(u.Path)
					if endpoint == "/api/policy" && strings.ToUpper(input.Method) != "GET" || strings.HasPrefix(endpoint, "/api/runtime/") {
						return permission.Reject("此操作需在抓包工作台由操作者执行")
					}
				}
				if spec.Name == "capx_policy_set" || spec.Name == "capx_runtime_shutdown" {
					return permission.Reject("此操作需在抓包工作台由操作者执行")
				}
				if spec.Method == "GET" {
					return permission.Permit()
				}
				return permission.ConfirmAction("capture operation " + spec.Name)
			},
			Execute: func(ctx context.Context, args json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
				service, err := resolve()
				if err != nil {
					return tool.Result{}, err
				}
				value, err := service.engine.CallTool(ctx, spec.Name, args)
				if err != nil {
					return tool.Errorf(err.Error()), nil
				}
				return capturedToolResult(value)
			},
		}))
	}
	return out
}

func capturedToolResult(value any) (tool.Result, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return tool.Result{}, err
	}
	var envelope struct {
		Content []struct{ Type, Text, Data, MIMEType string }
		IsError bool
	}
	if err = json.Unmarshal(raw, &envelope); err != nil || len(envelope.Content) == 0 {
		return tool.Text(string(raw)), err
	}
	texts := []string{}
	images := []llm.VisionImage{}
	for _, part := range envelope.Content {
		if part.Type == "text" {
			texts = append(texts, part.Text)
		}
		if part.Type == "image" {
			data, err := base64.StdEncoding.DecodeString(part.Data)
			if err != nil {
				return tool.Result{}, err
			}
			info, err := llm.InspectVisionImage(data)
			if err != nil {
				return tool.Result{}, err
			}
			images = append(images, llm.VisionImage{MIME: info.MIME, Data: data})
		}
	}
	result := tool.Text(strings.Join(texts, "\n"))
	result.IsError = envelope.IsError
	if len(images) > 0 {
		result.Output = fmt.Sprintf("Captured %d screenshot(s).\n%s", len(images), result.Output)
		result.Messages = []llm.ChatMessage{{Role: llm.RoleUser, Content: "Capture tool screenshot(s) and coordinate metadata:\n" + strings.Join(texts, "\n"), Images: images}}
	}
	return result, nil
}
