package cliapp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	xbai "xbai/agentcore"
	"xbai/config"
	"xbai/instructions"
	"xbai/mcpbridge"
	"xbai/memory"
	"xbai/prompttpl"
	"xbai/review"
	skills "xbai/skill"
	"xbai/trust"
)

func (a *App) loadState(f *flags, needInstructions bool) (*state, error) {
	cwd, err := a.workspace(f.cwd)
	if err != nil {
		return nil, err
	}
	if err := xbai.ValidatePrivateDirectory(cwd); err != nil {
		return nil, fmt.Errorf("validate workspace path: %w", err)
	}
	root := findProjectRoot(cwd)
	configPath := strings.TrimSpace(f.config)
	if configPath != "" && !filepath.IsAbs(configPath) && !strings.HasPrefix(configPath, "~") {
		configPath = filepath.Join(root, configPath)
	}
	cfg, err := config.Load(config.Options{ProjectDir: root, ConfigPath: configPath, TrustProjectConfig: f.trustProject})
	if err != nil {
		return nil, err
	}
	if f.claudeConfig != "" {
		path := f.claudeConfig
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		imported, err := config.LoadClaudeSettings(path)
		if err != nil {
			return nil, err
		}
		cfg.LLM = imported
	}
	if f.approval != "" {
		cfg.Runtime.Approval = strings.ToLower(strings.TrimSpace(f.approval))
	}
	if f.profile != "" {
		cfg.Runtime.ToolProfile = strings.ToLower(strings.TrimSpace(f.profile))
	}
	if f.provider != "" {
		oldProvider := cfg.LLM.Provider
		newProvider := strings.ToLower(strings.TrimSpace(f.provider))
		resetProviderDefaults(&cfg.LLM, oldProvider, newProvider, f.baseURL != "", f.wireAPI != "")
		if !strings.EqualFold(config.CanonicalProvider(oldProvider), config.CanonicalProvider(newProvider)) && strings.TrimSpace(f.apiKey) == "" {
			cfg.LLM.APIKey = ""
			cfg.LLM.AuthToken = ""
		}
		cfg.LLM.Provider = newProvider
	}
	if f.wireAPI != "" {
		cfg.LLM.WireAPI = strings.ToLower(strings.TrimSpace(f.wireAPI))
	}
	if f.reviewProvider != "" {
		cfg.Review.Provider = strings.ToLower(strings.TrimSpace(f.reviewProvider))
	}
	if f.reviewWireAPI != "" {
		cfg.Review.WireAPI = strings.ToLower(strings.TrimSpace(f.reviewWireAPI))
	}
	if f.reviewModel != "" {
		cfg.Review.Model = strings.TrimSpace(f.reviewModel)
	}
	if f.reviewBaseURL != "" {
		cfg.Review.BaseURL = strings.TrimSpace(f.reviewBaseURL)
	}
	if f.reviewAPIKey != "" {
		cfg.Review.APIKey = strings.TrimSpace(f.reviewAPIKey)
	}
	if f.reviewModel != "" {
		provider, model := config.ParseModelReference(f.reviewModel, cfg.Review.Provider)
		if strings.Contains(f.reviewModel, "/") && provider != config.CanonicalProvider(cfg.Review.Provider) {
			cfg.Review.Provider = provider
		}
		cfg.Review.Model = model
	}
	if cfg.Review.Enabled || strings.TrimSpace(cfg.Review.Provider) != "" || strings.TrimSpace(cfg.Review.BaseURL) != "" || strings.TrimSpace(cfg.Review.APIKey) != "" || strings.TrimSpace(cfg.Review.Model) != "" {
		config.ApplyProviderDefaults(&cfg.Review)
	}
	if f.model != "" {
		oldProvider := cfg.LLM.Provider
		provider, model := config.ParseModelReference(f.model, cfg.LLM.Provider)
		if modelReferenceSelectsProvider(f.model, provider, oldProvider) {
			resetProviderDefaults(&cfg.LLM, oldProvider, provider, f.baseURL != "", f.wireAPI != "")
			if strings.TrimSpace(f.apiKey) == "" {
				cfg.LLM.APIKey = ""
				cfg.LLM.AuthToken = ""
			}
			cfg.LLM.Provider = provider
		}
		cfg.LLM.Model = model
		cfg.LLM.Enabled = true
	}
	if f.baseURL != "" {
		cfg.LLM.BaseURL = f.baseURL
		cfg.LLM.Enabled = true
	}
	if f.apiKey != "" {
		cfg.LLM.APIKey = f.apiKey
		cfg.LLM.AuthToken = "" // explicit per-run API key must not reuse another account's bearer token
		cfg.LLM.Enabled = true
	}
	config.ApplyProviderDefaults(&cfg.LLM)
	if f.stream {
		cfg.LLM.Stream = true
	}
	if f.noStream {
		cfg.LLM.Stream = false
	}
	if f.requestTimeoutSeconds < 0 {
		return nil, errors.New("request-timeout-seconds must not be negative")
	}
	if f.requestTimeoutSeconds > 0 {
		cfg.LLM.TimeoutSeconds = f.requestTimeoutSeconds
	}
	applyProviderSpecificAPIKeys(cfg, f)
	if f.mcp {
		cfg.MCP.Enabled = true
	}
	if f.noMCP {
		cfg.MCP.Enabled = false
	}
	if f.selfReview {
		cfg.Runtime.SelfReview = true
	}
	if f.noSelfReview {
		cfg.Runtime.SelfReview = false
	}
	if f.subagents {
		cfg.Runtime.Subagents = true
	}
	if f.noSubagents {
		cfg.Runtime.Subagents = false
	}
	if f.subagentDepthSet {
		cfg.Runtime.SubagentMaxDepth = f.subagentDepth
	}
	if f.telemetry {
		cfg.Runtime.Telemetry = true
	}
	if f.noTelemetry {
		cfg.Runtime.Telemetry = false
	}
	if f.reviewIterations > 0 {
		cfg.Runtime.ReviewIterations = f.reviewIterations
	}
	if f.reviewSteps > 0 {
		cfg.Runtime.ReviewSteps = f.reviewSteps
	}
	if f.reviewVerify {
		cfg.Runtime.ReviewVerify = true
	}
	if f.noReviewVerify {
		cfg.Runtime.ReviewVerify = false
	}
	if f.strictSelfReview {
		cfg.Runtime.ReviewRequired = true
	}
	if len(f.reviewCommands) > 0 {
		cfg.Runtime.ReviewCommands = append([]string(nil), f.reviewCommands...)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	for _, command := range cfg.Runtime.ReviewCommands {
		if !review.IsSafeVerificationCommand(command) {
			return nil, fmt.Errorf("runtime.review_commands contains a non-allowlisted command: %q", command)
		}
	}
	dataDir := resolveFrom(root, cfg.Runtime.DataDir)
	sessionDir := filepath.Join(dataDir, "sessions")
	if err := xbai.EnsurePrivateDirectory(dataDir); err != nil {
		return nil, fmt.Errorf("create agent data directory: %w", err)
	}
	if err := xbai.EnsurePrivateDirectory(sessionDir); err != nil {
		return nil, fmt.Errorf("create agent session directory: %w", err)
	}
	st := &state{cfg: cfg, root: root, cwd: cwd, dataDir: dataDir, sessionDir: sessionDir}
	promptsTrusted := f.trustProject
	if !promptsTrusted {
		if trustPath, pathErr := trust.DefaultStorePath(""); pathErr == nil && trustPath != "" {
			if checkRes, checkErr := trust.NewStore(trustPath).Check(root, trust.ScopePrompts); checkErr == nil && checkRes.Allowed {
				promptsTrusted = true
			}
		}
	}
	st.projectTrusted = promptsTrusted
	tplReg := prompttpl.NewRegistry()
	if home, homeErr := os.UserHomeDir(); homeErr == nil && strings.TrimSpace(home) != "" {
		_ = tplReg.LoadDir(filepath.Join(home, ".agent", "prompts"), "user")
	}
	if promptsTrusted {
		_ = tplReg.LoadDir(filepath.Join(root, ".agent", "prompts"), "project")
		_ = tplReg.LoadDir(filepath.Join(root, ".xbai", "prompts"), "project")
	}
	st.prompts = tplReg
	if needInstructions {
		bundle, err := instructions.Load(instructions.Options{
			ProjectRoot:               root,
			CWD:                       cwd,
			IgnoreProjectInstructions: f.codeAuditMode && !st.projectTrusted,
		})
		if err != nil {
			return nil, err
		}
		st.ins = bundle
	}
	if !f.noSkills {
		roots := skillRoots(cfg, root)
		if len(roots) > 0 {
			reg, err := skills.Load(roots...)
			if err != nil {
				return nil, err
			}
			if cfg.Skills.MaxBodyBytes > 0 {
				if err := reg.SetMaxBodyBytes(cfg.Skills.MaxBodyBytes); err != nil {
					return nil, err
				}
			}
			st.skills = reg
		}
	}
	if strings.TrimSpace(cfg.Memory.Dir) != "" {
		st.memory = memory.New(resolveFrom(root, cfg.Memory.Dir))
	}
	if err := mcpbridge.ValidateServers(cfg.MCP.Servers); err != nil {
		return nil, fmt.Errorf("validate configured MCP servers: %w", err)
	}
	// Runtime-managed servers survive process restarts and override entries with
	// the same name. Keep compatibility with the old migration path as well.
	runtimePath := filepath.Join(dataDir, "mcp_servers.json")
	loadPath := runtimePath
	if _, statErr := os.Stat(loadPath); os.IsNotExist(statErr) {
		legacyPath := filepath.Join(dataDir, "xbai", "mcp_servers.json")
		if _, legacyErr := os.Stat(legacyPath); legacyErr == nil {
			loadPath = legacyPath
		}
	}
	runtimeServers, runtimeErr := mcpbridge.LoadRuntimeServers(loadPath)
	if runtimeErr != nil {
		return nil, fmt.Errorf("load MCP runtime servers: %w", runtimeErr)
	}
	mcpServers := mcpbridge.MergeServers(cfg.MCP.Servers, runtimeServers)
	if err := mcpbridge.ValidateServers(mcpServers); err != nil {
		return nil, fmt.Errorf("validate merged MCP servers: %w", err)
	}
	// Keep a manager even when MCP is disabled so `x-bai mcp list/add/...` can
	// inspect and edit runtime definitions without starting any server.
	st.mcp = mcpbridge.NewManager(mcpServers)
	st.mcp.SetStorePath(runtimePath)
	st.mcp.SetWorkingDir(st.root)
	return st, nil
}
