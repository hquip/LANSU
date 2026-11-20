package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"lansu/agent"
	"lansu/db"
)

type packagedAgent struct {
	Name, Description string
	Config            struct {
		Executor         *string `json:"executor"`
		Delegatable      *bool   `json:"delegatable"`
		MaxTurns         *int    `json:"max_turns"`
		RunSeconds       *int    `json:"run_seconds"`
		WebSearch        *bool   `json:"web_search"`
		InteractiveShell *bool   `json:"interactive_shell"`
	} `json:"config"`
	PromptFile         string                      `json:"prompt_file"`
	PromptAppend       string                      `json:"prompt_append"`
	PromptReplacements []struct{ From, To string } `json:"prompt_replacements"`
	Visibility         *struct {
		MCP   []string `json:"mcp"`
		Skill []string `json:"skill"`
	} `json:"visibility"`
	Tools []string `json:"tools"`
}

// ApplyAgentPreset is explicit startup configuration for a packaged deployment.
// It applies role definitions only; benchmark concurrency and isolation remain
// owned by ConfigureTsecbenchStore. Repeated starts preserve later UI edits.
func (s *Server) ApplyAgentPreset(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read packaged Agent preset: %w", err)
	}
	if len(data) > 1<<20 {
		return fmt.Errorf("packaged Agent preset exceeds 1 MiB")
	}
	var preset struct {
		Name   string
		Agents map[string]packagedAgent
		Wrapup struct {
			AgentKeys []string `json:"agent_keys"`
			MaxTurns  int      `json:"max_turns"`
			Prompt    string
		}
	}
	if err = json.Unmarshal(data, &preset); err != nil || len(preset.Agents) == 0 {
		return fmt.Errorf("invalid packaged Agent preset")
	}
	keys := make([]string, 0, len(preset.Agents))
	for key := range preset.Agents {
		if !reAgentKey.MatchString(key) {
			return fmt.Errorf("invalid packaged Agent key")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	prompts := map[string]string{}
	hash := sha256.New()
	hash.Write(data)
	for _, key := range keys {
		spec := preset.Agents[key]
		if spec.PromptFile != "" {
			if !filepath.IsLocal(spec.PromptFile) {
				return fmt.Errorf("preset prompt must be local")
			}
			body, err := os.ReadFile(filepath.Join(filepath.Dir(path), spec.PromptFile))
			if err != nil {
				return fmt.Errorf("read preset prompt for %s: %w", key, err)
			}
			if len(body) > 256<<10 {
				return fmt.Errorf("preset prompt for %s exceeds 256 KiB", key)
			}
			prompts[key] = string(body)
			hash.Write(body)
		}
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	const marker = "agent.packaged_preset.v1"
	if value, _, err := s.m.pg.GetSetting(marker); err != nil {
		return err
	} else if value == digest {
		return nil
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		return err
	}
	mcpIDs := map[string]int64{}
	for _, m := range servers {
		mcpIDs[m.Name] = m.ID
	}
	tools, err := s.m.pg.ListTools()
	if err != nil {
		return err
	}
	toolKeys := map[string]bool{}
	for _, t := range tools {
		toolKeys[t.Key] = true
	}
	// Resolve every role and prompt before the first write. A malformed later
	// role must not leave earlier roles partly configured on a failed startup.
	agents := make(map[string]*db.Agent, len(keys))
	currentPrompts := make(map[string]string, len(keys))
	finalPrompts := make(map[string]string, len(keys))
	for _, key := range keys {
		spec := preset.Agents[key]
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			return err
		}
		agents[key] = a
		if a == nil && strings.TrimSpace(spec.Name) == "" {
			return fmt.Errorf("new packaged Agent %s requires a name", key)
		}
		cfg := spec.Config
		if (cfg.MaxTurns != nil && *cfg.MaxTurns < 0) || (cfg.RunSeconds != nil && *cfg.RunSeconds < 0) {
			return fmt.Errorf("negative Agent budget for %s", key)
		}
		if cfg.Delegatable != nil && *cfg.Delegatable && (key == "credential_processor" || (a != nil && a.Role != "assistant")) {
			return fmt.Errorf("fixed role %s cannot be delegated", key)
		}
		if cfg.Executor != nil {
			if *cfg.Executor != "native" && *cfg.Executor != "claude_sdk" {
				return fmt.Errorf("unknown Agent executor for %s", key)
			}
			if *cfg.Executor == "claude_sdk" {
				if a != nil && a.Builtin {
					return fmt.Errorf("fixed task role %s cannot use a chat executor", key)
				}
				if err := s.validateClaudeSDKRuntime(); err != nil {
					return err
				}
			}
		}
		for _, name := range spec.Tools {
			if !toolKeys[name] {
				return fmt.Errorf("preset tool %s is not installed", name)
			}
		}
		if spec.Visibility != nil {
			for _, name := range spec.Visibility.MCP {
				if mcpIDs[name] == 0 {
					return fmt.Errorf("preset MCP %s is not installed", name)
				}
			}
			for _, name := range spec.Visibility.Skill {
				if !validSkillName(name) {
					return fmt.Errorf("invalid preset skill")
				}
				if _, err := os.Stat(filepath.Join(s.skillDir, name, "SKILL.md")); err != nil {
					return fmt.Errorf("preset skill %s is not installed", name)
				}
			}
		}
		var current string
		var catalog []db.PromptVar
		if a != nil {
			current, err = s.m.pg.CurrentPrompt(a.ID)
			if err != nil {
				return err
			}
			catalog, err = s.m.pg.PromptVars(a.ID)
			if err != nil {
				return err
			}
		}
		currentPrompts[key] = current
		prompt := current
		if a == nil {
			prompt = agent.DefaultAssistantPrompt
		}
		if value, ok := prompts[key]; ok {
			prompt = value
		}
		if spec.PromptAppend != "" && !strings.Contains(prompt, spec.PromptAppend) {
			prompt += "\n\n" + spec.PromptAppend
		}
		for _, replacement := range spec.PromptReplacements {
			if replacement.From == "" {
				return fmt.Errorf("empty prompt replacement for %s", key)
			}
			prompt = strings.ReplaceAll(prompt, replacement.From, replacement.To)
		}
		if len(prompt) > 256<<10 {
			return fmt.Errorf("preset prompt for %s exceeds 256 KiB", key)
		}
		if message := validateTemplate(prompt, withGlobalVars(catalog)); message != "" {
			return fmt.Errorf("invalid preset prompt for %s: %s", key, message)
		}
		finalPrompts[key] = prompt
	}
	if preset.Wrapup.MaxTurns < 0 {
		return fmt.Errorf("negative Agent wrapup budget")
	}
	for _, key := range preset.Wrapup.AgentKeys {
		if !reAgentKey.MatchString(key) {
			return fmt.Errorf("invalid wrapup Agent key")
		}
		if _, owned := preset.Agents[key]; !owned {
			a, err := s.m.pg.GetAgentByKey(key)
			if err != nil {
				return err
			}
			if a == nil {
				return fmt.Errorf("unknown wrapup Agent %s", key)
			}
		}
	}
	for _, key := range keys {
		spec := preset.Agents[key]
		a := agents[key]
		if a == nil {
			a, err = s.m.pg.CreateAgent(key, strings.TrimSpace(spec.Name), spec.Description)
			if err != nil {
				return err
			}
		}
		cfg := spec.Config
		for _, item := range []struct {
			value *int
			set   func(string, int) error
		}{{cfg.MaxTurns, s.m.pg.SetAgentMaxTurns}, {cfg.RunSeconds, s.m.pg.SetAgentRunSeconds}} {
			if item.value != nil {
				if err = item.set(key, *item.value); err != nil {
					return err
				}
			}
		}
		for _, item := range []struct {
			value *bool
			set   func(string, bool) error
		}{{cfg.Delegatable, s.m.pg.SetAgentDelegatable}, {cfg.WebSearch, s.m.pg.SetAgentWebSearch}, {cfg.InteractiveShell, s.m.pg.SetAgentInteractiveShell}} {
			if item.value != nil {
				if err = item.set(key, *item.value); err != nil {
					return err
				}
			}
		}
		if cfg.Executor != nil {
			if err = s.m.pg.SetAgentExecutor(key, *cfg.Executor); err != nil {
				return err
			}
		}
		prompt := finalPrompts[key]
		if prompt != currentPrompts[key] {
			if _, err = s.m.pg.SavePrompt(a.ID, prompt, preset.Name, "packaged preset"); err != nil {
				return err
			}
		}
		if spec.Visibility != nil {
			ids := []int64{}
			for _, name := range spec.Visibility.MCP {
				ids = append(ids, mcpIDs[name])
			}
			if err = s.m.pg.SetAgentVisibilityKind(a.ID, "mcp", ids); err != nil {
				return err
			}
			if err = s.m.pg.SetAgentSkillVisibility(a.ID, spec.Visibility.Skill); err != nil {
				return err
			}
		}
	}
	for _, row := range tools {
		bindings := []string{}
		for _, key := range row.Agents {
			spec, owned := preset.Agents[key]
			if !owned || spec.Tools == nil {
				bindings = append(bindings, key)
			}
		}
		for _, key := range keys {
			if slices.Contains(preset.Agents[key].Tools, row.Key) {
				bindings = append(bindings, key)
			}
		}
		if slices.Equal(bindings, row.Agents) {
			continue
		}
		encoded, _ := json.Marshal(bindings)
		if err = s.m.pg.UpdateTool(row.Key, row.Description, row.Schema, encoded, row.Enabled); err != nil {
			return err
		}
	}
	for _, key := range preset.Wrapup.AgentKeys {
		if err = s.m.pg.SetAgentWrapupPrompt(key, preset.Wrapup.Prompt); err != nil {
			return err
		}
		if err = s.m.pg.SetAgentWrapupMaxTurns(key, preset.Wrapup.MaxTurns); err != nil {
			return err
		}
	}
	if err = s.m.pg.SetSetting(marker, digest); err != nil {
		return err
	}
	s.invalidateTaskAgents()
	return nil
}
