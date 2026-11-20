package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

type ResourceInfo struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mimeType,omitempty"`
	Size        int64  `json:"size,omitempty"`
}
type ResourcesPage struct {
	Resources  []ResourceInfo `json:"resources"`
	NextCursor string         `json:"nextCursor,omitempty"`
}
type ReadResourceResult struct {
	Contents []Resource `json:"contents"`
}
type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}
type PromptsPage struct {
	Prompts    []Prompt `json:"prompts"`
	NextCursor string   `json:"nextCursor,omitempty"`
}
type PromptMessage struct {
	Role    string  `json:"role"`
	Content Content `json:"content"`
}
type GetPromptResult struct {
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

func (c *Client) catalogueCall(ctx context.Context, method string, params any, out any) error {
	tr, err := c.connectedTransport()
	if err != nil {
		return err
	}
	raw, err := tr.call(ctx, method, params)
	if err != nil {
		return fmt.Errorf("mcp %s: %w", method, err)
	}
	if len(raw) > 8<<20 || !utf8.Valid(raw) {
		return fmt.Errorf("mcp catalogue response is oversized or invalid UTF-8")
	}
	return json.Unmarshal(raw, out)
}
func (c *Client) ListResourcesPage(ctx context.Context, cursor string) (*ResourcesPage, error) {
	params := map[string]any{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	var page ResourcesPage
	err := c.catalogueCall(ctx, "resources/list", params, &page)
	return &page, err
}
func (c *Client) ReadResource(ctx context.Context, uri string) (*ReadResourceResult, error) {
	var result ReadResourceResult
	err := c.catalogueCall(ctx, "resources/read", map[string]any{"uri": uri}, &result)
	return &result, err
}
func (c *Client) ListPromptsPage(ctx context.Context, cursor string) (*PromptsPage, error) {
	params := map[string]any{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	var page PromptsPage
	err := c.catalogueCall(ctx, "prompts/list", params, &page)
	return &page, err
}
func (c *Client) GetPrompt(ctx context.Context, name string, args map[string]string) (*GetPromptResult, error) {
	if args == nil {
		args = map[string]string{}
	}
	var result GetPromptResult
	err := c.catalogueCall(ctx, "prompts/get", map[string]any{"name": name, "arguments": args}, &result)
	return &result, err
}
