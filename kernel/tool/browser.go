package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type RenderedPage struct {
	URL   string
	Title string
	HTML  string
	Links []string
}

type PageRenderer interface {
	Render(context.Context, string) (*RenderedPage, error)
}

type BrowserGetTool struct {
	Renderer PageRenderer
	MaxHTML  int
	MaxLinks int
}

func NewBrowserGetTool(renderer PageRenderer) *BrowserGetTool {
	return &BrowserGetTool{Renderer: renderer, MaxHTML: 16 << 10, MaxLinks: 50}
}

func (t *BrowserGetTool) Active() bool { return false }
func (t *BrowserGetTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead, policy.EffectNetwork}
}
func (t *BrowserGetTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name: "browser_get", Description: "Load an authorized URL in a browser and return a bounded rendered snapshot.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}, "required": []string{"url"}},
	}
}
func (t *BrowserGetTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	if t.Renderer == nil {
		return "", fmt.Errorf("browser renderer unavailable")
	}
	var input struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	normalized, ok := URLInScope(input.URL, scope)
	if !ok {
		return "", fmt.Errorf("url %q is out of scope or invalid; allowed_domains=%v", input.URL, scope.AllowedDomains)
	}
	page, err := t.Renderer.Render(ctx, normalized)
	if err != nil {
		return "", err
	}
	maxHTML, maxLinks := t.MaxHTML, t.MaxLinks
	if maxHTML <= 0 {
		maxHTML = 16 << 10
	}
	if maxLinks <= 0 {
		maxLinks = 50
	}
	links := page.Links
	if len(links) > maxLinks {
		links = links[:maxLinks]
	}
	html := page.HTML
	if len(html) > maxHTML {
		html = html[:maxHTML]
	}
	var out strings.Builder
	fmt.Fprintf(&out, "final_url: %s\ntitle: %s\nlinks (%d shown):\n", page.URL, page.Title, len(links))
	for _, link := range links {
		fmt.Fprintf(&out, "- %s\n", link)
	}
	out.WriteString("rendered_html (truncated):\n")
	out.WriteString(html)
	return out.String(), nil
}
