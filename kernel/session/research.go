package session

import (
	"context"
	"encoding/json"
	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type namedResearch struct {
	name  string
	inner tool.Tool
}

func (t namedResearch) Spec() llm.ToolSpec { spec := t.inner.Spec(); spec.Name = t.name; return spec }
func (t namedResearch) Active() bool       { return t.inner.Active() }
func (t namedResearch) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead, permission.EffectNetwork}
}
func (t namedResearch) IsConcurrencySafe(string) bool { return true }
func (t namedResearch) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	var input map[string]any
	if json.Unmarshal([]byte(args), &input) == nil {
		if value, ok := input["url"]; ok {
			input["url"] = value
		}
	}
	return t.inner.Call(ctx, args, sc)
}
func (s *Session) addResearchTools() {
	o := s.options
	if o.EnableWebFetch {
		s.tools.Register(namedResearch{"WebFetch", &tool.WebTool{Config: config.WebConfig{Enabled: true, Proxy: o.WebFetchProxy, CACert: o.WebFetchCACert, InsecureTLS: o.WebFetchInsecureTLS, AllowPrivate: o.PermissionMode == permission.ModeTrusted}}})
	}
	if o.EnableWebSearch {
		if o.WebSearchBackend == "" {
			o.WebSearchBackend = "ddgs"
		}
		s.tools.Register(namedResearch{"web_search", &tool.WebTool{Search: true, Config: config.WebConfig{Enabled: true, Proxy: o.WebSearchProxy, CACert: o.WebSearchCACert, InsecureTLS: o.WebSearchInsecureTLS, APIKey: searchKey(o), SearchProvider: o.WebSearchBackend}}})
	}
}

func searchKey(o Options) string {
	switch o.WebSearchBackend {
	case "tavily":
		return o.TavilySearchAPIKey
	case "serper", "google", "serper-google":
		return o.SerperSearchAPIKey
	default:
		return o.BraveSearchAPIKey
	}
}
