package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// LoadClaudeSettings reads only model connection fields. Claude Code tools,
// hooks, shell commands and permission settings are deliberately not imported.
func LoadClaudeSettings(path string) (LLMConfig, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return LLMConfig{}, e
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() > 1<<20 {
		return LLMConfig{}, fmt.Errorf("invalid Claude settings file")
	}
	f, e := os.Open(path)
	if e != nil {
		return LLMConfig{}, e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(st, after) {
		return LLMConfig{}, fmt.Errorf("Claude settings changed while opening")
	}
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return LLMConfig{}, fmt.Errorf("Claude settings too large")
	}
	var settings struct {
		Env   map[string]string `json:"env"`
		Model string            `json:"model"`
	}
	if e = json.Unmarshal(b, &settings); e != nil {
		return LLMConfig{}, fmt.Errorf("invalid Claude settings JSON")
	}
	env := settings.Env
	c := Default().LLM
	c.Enabled = true
	c.Provider = "anthropic"
	c.WireAPI = "anthropic_messages"
	c.BaseURL = env["ANTHROPIC_BASE_URL"]
	c.APIKey = env["ANTHROPIC_API_KEY"]
	c.AuthToken = env["ANTHROPIC_AUTH_TOKEN"]
	c.Routing = nil
	c.Model = env["ANTHROPIC_MODEL"]
	if c.Model == "" {
		c.Model = settings.Model
	}
	if c.Model == "" {
		c.Model = env["ANTHROPIC_DEFAULT_SONNET_MODEL"]
	}
	switch strings.ToLower(c.Model) {
	case "sonnet", "opus", "haiku":
		if v := env["ANTHROPIC_DEFAULT_"+strings.ToUpper(c.Model)+"_MODEL"]; v != "" {
			c.Model = v
		}
	}
	if c.Model == "" || c.Model == "sonnet" || c.Model == "opus" || c.Model == "haiku" {
		return c, fmt.Errorf("Claude settings require an explicit model identifier")
	}
	if c.APIKey == "" && c.AuthToken == "" {
		return c, fmt.Errorf("Claude settings have no API key or auth token; subscription login credentials are not imported")
	}
	ApplyProviderDefaults(&c)
	return c, nil
}
