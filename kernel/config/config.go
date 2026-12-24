// Package config loads the configuration used by the command-line agent.
package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	policy "xbai/permission"
	"xbai/trust"
)

const RedactedSecret = "***"

// Config is intentionally small. Provider-specific behavior belongs in the
// model package and invocation-specific values belong in CLI flags.
type Config struct {
	Web     WebConfig     `yaml:"web" json:"web"`
	LLM     LLMConfig     `yaml:"llm" json:"llm"`
	Review  LLMConfig     `yaml:"review" json:"review"`
	Runtime RuntimeConfig `yaml:"runtime" json:"runtime"`
	Skills  SkillsConfig  `yaml:"skills" json:"skills"`
	Memory  MemoryConfig  `yaml:"memory" json:"memory"`
	MCP     MCPConfig     `yaml:"mcp" json:"mcp"`
}
type WebConfig struct {
	InsecureTLS    bool   `yaml:"insecure_tls" json:"insecure_tls"`
	APIKey         string `yaml:"api_key,omitempty" json:"-"`
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	SearchProvider string `yaml:"search_provider" json:"search_provider"`
	SearchEndpoint string `yaml:"search_endpoint" json:"search_endpoint"`
	APIKeyEnv      string `yaml:"api_key_env" json:"api_key_env"`
	Proxy          string `yaml:"proxy" json:"proxy"`
	CACert         string `yaml:"ca_cert" json:"ca_cert"`
	AllowPrivate   bool   `yaml:"allow_private" json:"allow_private"`
}

// LLMConfig retains the fields consumed by the existing llm package.
type LLMConfig struct {
	AnthropicVersion    string         `yaml:"anthropic_version" json:"anthropic_version"`
	ThinkingType        string         `yaml:"thinking_type" json:"thinking_type"`
	MaxTokensField      string         `yaml:"max_tokens_field" json:"max_tokens_field"`
	StopSequencesJSON   string         `yaml:"stop_sequences" json:"stop_sequences"`
	Routing             *RoutingConfig `yaml:"routing,omitempty" json:"routing,omitempty"`
	NoTransportRetry    bool           `yaml:"-" json:"-"`
	Enabled             bool           `yaml:"enabled" json:"enabled"`
	Stream              bool           `yaml:"stream" json:"stream"`
	Provider            string         `yaml:"provider" json:"provider"`
	WireAPI             string         `yaml:"wire_api" json:"wire_api"`
	BaseURL             string         `yaml:"base_url" json:"base_url"`
	APIKey              string         `yaml:"api_key" json:"api_key"`
	AuthToken           string         `yaml:"auth_token" json:"auth_token"`
	Model               string         `yaml:"model" json:"model"`
	Temperature         float32        `yaml:"temperature" json:"temperature"`
	MaxTokens           int            `yaml:"max_tokens" json:"max_tokens"`
	TimeoutSeconds      int            `yaml:"timeout_seconds" json:"timeout_seconds"`
	MaxConcurrency      int            `yaml:"max_concurrency" json:"max_concurrency"`
	ReasoningEffort     string         `yaml:"reasoning_effort" json:"reasoning_effort"`
	MaxSteps            int            `yaml:"max_steps" json:"max_steps"`
	MaxContextChars     int            `yaml:"max_context_chars" json:"max_context_chars"`
	ContextWindowTokens int            `yaml:"context_window_tokens" json:"context_window_tokens"`
	PromptCache         bool           `yaml:"prompt_cache" json:"prompt_cache"`
	// CompactionLLMSummary uses the model to summarize dropped history during
	// compaction instead of the deterministic summary. It trades extra tokens
	// for higher-fidelity context retention.
	CompactionLLMSummary bool `yaml:"compaction_llm_summary" json:"compaction_llm_summary"`
	// DisableVision forces native images in conversation history to be downgraded
	// into text placeholders when sending requests to this model.
	DisableVision bool `yaml:"disable_vision,omitempty" json:"disable_vision,omitempty"`
}

// RuntimeConfig controls local CLI behavior rather than model behavior.
type RuntimeConfig struct {
	AcceptanceChecks         map[string]AcceptanceCheck `yaml:"acceptance_checks" json:"acceptance_checks"`
	MaxActiveAgents          int                        `yaml:"max_active_agents" json:"max_active_agents"`
	MaxAgentNodes            int                        `yaml:"max_agent_nodes" json:"max_agent_nodes"`
	MaxModelConcurrency      int                        `yaml:"max_model_concurrency" json:"max_model_concurrency"`
	ModelEndpointConcurrency int                        `yaml:"model_endpoint_concurrency" json:"model_endpoint_concurrency"`
	ModelRequestsPerMinute   int                        `yaml:"model_requests_per_minute" json:"model_requests_per_minute"`
	SubagentWorkspace        string                     `yaml:"subagent_workspace" json:"subagent_workspace"`
	Sandbox                  SandboxConfig              `yaml:"sandbox" json:"sandbox"`
	SkillToolGates           map[string][]string        `yaml:"skill_tool_gates" json:"skill_tool_gates"`
	PlanningEnabled          bool                       `yaml:"planning_enabled" json:"planning_enabled"`
	StartInPlan              bool                       `yaml:"start_in_plan" json:"start_in_plan"`
	OutputRecoveryTurns      int                        `yaml:"output_recovery_turns" json:"output_recovery_turns"`
	ProcessMemoryMB          int                        `yaml:"process_memory_mb" json:"process_memory_mb"`
	ContextBackend           string                     `yaml:"context_backend" json:"context_backend"`
	SubagentRoles            map[string]SubagentRole    `yaml:"subagent_roles" json:"subagent_roles"`
	MaxParallelSubagents     int                        `yaml:"max_parallel_subagents" json:"max_parallel_subagents"`
	MaxModelCalls            int                        `yaml:"max_model_calls" json:"max_model_calls"`
	MaxTotalTokens           int                        `yaml:"max_total_tokens" json:"max_total_tokens"`
	TaskTimeoutSeconds       int                        `yaml:"task_timeout_seconds" json:"task_timeout_seconds"`
	DataDir                  string                     `yaml:"data_dir" json:"data_dir"`
	Approval                 string                     `yaml:"approval" json:"approval"`
	ToolProfile              string                     `yaml:"tool_profile" json:"tool_profile"`
	DeferredTools            []string                   `yaml:"deferred_tools" json:"deferred_tools"`
	SettlementTurns          int                        `yaml:"settlement_turns" json:"settlement_turns"`
	SelfReview               bool                       `yaml:"self_review" json:"self_review"`
	ReviewIterations         int                        `yaml:"review_iterations" json:"review_iterations"`
	ReviewSteps              int                        `yaml:"review_steps" json:"review_steps"`
	ReviewVerify             bool                       `yaml:"review_verify" json:"review_verify"`
	ReviewCommands           []string                   `yaml:"review_commands" json:"review_commands"`
	ReviewRequired           bool                       `yaml:"review_required" json:"review_required"`
	// Subagents enables the subagent_run tool for delegated sub-tasks.
	Subagents bool `yaml:"subagents" json:"subagents"`
	// SubagentMaxDepth bounds nested delegation (0 uses the built-in default).
	SubagentMaxDepth int `yaml:"subagent_max_depth" json:"subagent_max_depth"`
	// Telemetry emits an end-of-run token/tool usage summary.
	Telemetry bool `yaml:"telemetry" json:"telemetry"`
	// LoopMaxIterations is the default round limit of the interactive /loop
	// command (1-100); 0 falls back to the built-in default of 5.
	LoopMaxIterations int `yaml:"loop_max_iterations" json:"loop_max_iterations"`
	// StreamRules configures Time-Traveling Stream Rules (TTSR) that abort and
	// roll back tainted streaming turns with corrective instructions.
	StreamRules []StreamRuleConfig `yaml:"stream_rules" json:"stream_rules"`
	// MaxStreamRollbacks caps TTSR rollbacks per run (0 uses default 4; <0 disables).
	MaxStreamRollbacks int `yaml:"max_stream_rollbacks" json:"max_stream_rollbacks"`
}

// StreamRuleConfig configures one Time-Traveling Stream Rule in config.yaml.
type StreamRuleConfig struct {
	ID          string   `yaml:"id" json:"id"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Pattern     string   `yaml:"pattern" json:"pattern"`
	Scope       string   `yaml:"scope,omitempty" json:"scope,omitempty"`
	ToolNames   []string `yaml:"tool_names,omitempty" json:"tool_names,omitempty"`
	Instruction string   `yaml:"instruction" json:"instruction"`
	MaxTriggers int      `yaml:"max_triggers,omitempty" json:"max_triggers,omitempty"`
}

type AcceptanceCheck struct {
	Argv           []string `yaml:"argv" json:"argv"`
	TimeoutSeconds int      `yaml:"timeout_seconds" json:"timeout_seconds"`
}

type SandboxConfig struct {
	Backend        string   `yaml:"backend" json:"backend"`
	Profile        string   `yaml:"profile,omitempty" json:"profile,omitempty"`
	Worker         string   `yaml:"worker" json:"worker"`
	Image          string   `yaml:"image" json:"image"`
	Network        string   `yaml:"network" json:"network"`
	MemoryMB       int      `yaml:"memory_mb" json:"memory_mb"`
	CPUs           float64  `yaml:"cpus,omitempty" json:"cpus,omitempty"`
	TmpfsMB        int      `yaml:"tmpfs_mb,omitempty" json:"tmpfs_mb,omitempty"`
	PidsLimit      int      `yaml:"pids_limit,omitempty" json:"pids_limit,omitempty"`
	IdleTTLSeconds int      `yaml:"idle_ttl_seconds,omitempty" json:"idle_ttl_seconds,omitempty"`
	DNS            []string `yaml:"dns,omitempty" json:"dns,omitempty"`
	AllowNetRaw    bool     `yaml:"allow_net_raw,omitempty" json:"allow_net_raw,omitempty"`
	AllowCIDRs     []string `yaml:"allow_cidrs,omitempty" json:"allow_cidrs,omitempty"`
	CallbackPorts  string   `yaml:"callback_ports,omitempty" json:"callback_ports,omitempty"`
	TimeoutSeconds int      `yaml:"timeout_seconds" json:"timeout_seconds"`
}

// NormalizedSandboxProfile canonicalizes a SandboxConfig.Profile string.
func NormalizedSandboxProfile(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "workstation":
		return "workstation"
	case "host":
		return "host"
	default:
		return "strict"
	}
}

// ParseCallbackPortPool validates an optional callback port pool ("4444" or
// "40000-40019") in the unprivileged 1024..65535 range (at most 256 ports).
func ParseCallbackPortPool(spec string) (int, int, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return 0, 0, nil
	}
	loStr, hiStr, hasDash := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(loStr))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid callback port %q", spec)
	}
	hi := lo
	if hasDash {
		hi, err = strconv.Atoi(strings.TrimSpace(hiStr))
		if err != nil {
			return 0, 0, fmt.Errorf("invalid callback port range %q", spec)
		}
	}
	if lo < 1024 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("callback ports must be within 1024-65535")
	}
	if hi-lo >= 256 {
		return 0, 0, fmt.Errorf("callback port pool cannot exceed 256 ports")
	}
	return lo, hi, nil
}

// ValidateAllowCIDRs validates optional allowlisted target CIDRs for sandbox
// egress firewall rules while rejecting loopback, IMDS link-local, and catch-all
// prefixes.
func ValidateAllowCIDRs(cidrs []string) error {
	if len(cidrs) > 64 {
		return errors.New("allow_cidrs cannot exceed 64 entries")
	}
	_, imdsNet, _ := net.ParseCIDR("169.254.0.0/16")
	_, loopNet, _ := net.ParseCIDR("127.0.0.0/8")
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ip == nil || ipNet == nil {
			return fmt.Errorf("invalid allow_cidrs entry %q (expected CIDR e.g. 10.10.0.0/16)", raw)
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 || ones < 8 {
			return fmt.Errorf("allow_cidrs entry %q must be an IPv4 CIDR with prefix /8../32", raw)
		}
		if loopNet.Contains(ip) || imdsNet.Contains(ip) {
			return fmt.Errorf("allow_cidrs entry %q cannot open loopback or link-local IMDS range", raw)
		}
	}
	return nil
}

// ValidateSandboxExtendedFields validates profile, resource, CIDR, and callback
// port extensions on SandboxConfig.
func ValidateSandboxExtendedFields(sb SandboxConfig) error {
	switch strings.ToLower(strings.TrimSpace(sb.Profile)) {
	case "", "strict", "workstation", "host":
	default:
		return fmt.Errorf("sandbox profile must be strict, workstation, or host, got %q", sb.Profile)
	}
	if sb.CPUs < 0 || sb.CPUs > 32 {
		return errors.New("invalid sandbox cpu limit")
	}
	if sb.TmpfsMB < 0 || (sb.TmpfsMB > 0 && (sb.TmpfsMB < 64 || sb.TmpfsMB > 16384)) {
		return errors.New("sandbox tmpfs_mb must be 0 or 64..16384")
	}
	if sb.PidsLimit < 0 || (sb.PidsLimit > 0 && (sb.PidsLimit < 64 || sb.PidsLimit > 8192)) {
		return errors.New("sandbox pids_limit must be 0 or 64..8192")
	}
	if sb.IdleTTLSeconds < 0 || (sb.IdleTTLSeconds > 0 && (sb.IdleTTLSeconds < 30 || sb.IdleTTLSeconds > 86400)) {
		return errors.New("sandbox idle_ttl_seconds must be 0 or 30..86400")
	}
	if err := ValidateAllowCIDRs(sb.AllowCIDRs); err != nil {
		return err
	}
	if _, _, err := ParseCallbackPortPool(sb.CallbackPorts); err != nil {
		return err
	}
	return nil
}

// IsAllowedDockerSandboxNetwork reports whether name is a safe Docker bridge
// network ("bridge" or a dedicated user-defined isolated bridge name like
// "lansu-sandbox-net"). Explicitly rejects "host", "none", "container", and
// "container:<id>" so containers can never join host or sibling namespaces.
func IsAllowedDockerSandboxNetwork(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return false
	}
	low := strings.ToLower(n)
	if low == "bridge" {
		return true
	}
	if low == "host" || low == "none" || low == "container" || low == "default" || strings.HasPrefix(low, "container:") {
		return false
	}
	if len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return false
			}
			continue
		}
		if !alnum && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}
type SubagentRole struct {
	ModelRoute    *ModelRoute `yaml:"model_route,omitempty" json:"model_route,omitempty"`
	Prompt        string      `yaml:"prompt" json:"prompt"`
	Tools         []string    `yaml:"tools" json:"tools"`
	ReadOnly      bool        `yaml:"readonly" json:"readonly"`
	MaxSteps      int         `yaml:"max_steps" json:"max_steps"`
	MaxModelCalls int         `yaml:"max_model_calls" json:"max_model_calls"`
}

// ModelRoute is host configuration, never a model-selected credential or URL.
type ModelRoute struct {
	Routing             *RoutingConfig `yaml:"routing,omitempty" json:"routing,omitempty"`
	Pricing             Pricing        `yaml:"pricing" json:"pricing"`
	MaxTokens           int            `yaml:"max_tokens" json:"max_tokens"`
	ContextWindowTokens int            `yaml:"context_window_tokens" json:"context_window_tokens"`
	ReasoningEffort     string         `yaml:"reasoning_effort" json:"reasoning_effort"`
	Provider            string         `yaml:"provider" json:"provider"`
	Model               string         `yaml:"model" json:"model"`
	BaseURL             string         `yaml:"base_url" json:"base_url"`
	WireAPI             string         `yaml:"wire_api" json:"wire_api"`
	APIKeyEnv           string         `yaml:"api_key_env" json:"api_key_env"`
}

type Pricing struct {
	InputPerMillion      float64 `yaml:"input_per_million" json:"input_per_million"`
	OutputPerMillion     float64 `yaml:"output_per_million" json:"output_per_million"`
	CacheReadPerMillion  float64 `yaml:"cache_read_per_million,omitempty" json:"cache_read_per_million,omitempty"`
	CacheWritePerMillion float64 `yaml:"cache_write_per_million,omitempty" json:"cache_write_per_million,omitempty"`
	Free                 bool    `yaml:"free" json:"free"`
}
type RoutingConfig struct {
	Fallbacks      []ModelRoute `yaml:"fallbacks" json:"fallbacks"`
	MaxAttempts    int          `yaml:"max_attempts" json:"max_attempts"`
	BaseDelayMS    int          `yaml:"base_delay_ms" json:"base_delay_ms"`
	MaxCostUSD     float64      `yaml:"max_cost_usd" json:"max_cost_usd"`
	PrimaryPricing Pricing      `yaml:"primary_pricing" json:"primary_pricing"`
}

// SkillsConfig controls the optional, progressively loaded skill library.
type SkillsConfig struct {
	Dirs         []string `yaml:"dirs" json:"dirs"`
	MaxBodyBytes int      `yaml:"max_body_bytes" json:"max_body_bytes"`
}

// MemoryConfig controls project-scoped, file-backed experience memory.
type MemoryConfig struct {
	Dir        string `yaml:"dir" json:"dir"`
	AutoInject bool   `yaml:"auto_inject" json:"auto_inject"`
	QueryLimit int    `yaml:"query_limit" json:"query_limit"`
}

type MCPConfig struct {
	Enabled bool              `yaml:"enabled" json:"enabled"`
	Servers []MCPServerConfig `yaml:"servers" json:"servers"`
}

// MCPServerConfig describes an optional stdio, legacy SSE, or Streamable HTTP
// MCP server. Effects are
// explicit policy labels such as read, write, exec, network, or unknown.
type MCPServerConfig struct {
	OAuth   *MCPOAuthConfig `yaml:"oauth,omitempty" json:"oauth,omitempty"`
	Name    string          `yaml:"name" json:"name"`
	Enabled bool            `yaml:"enabled" json:"enabled"`
	// Active marks tools exposed by this server as requiring an active task
	// scope. It is kept separate from Enabled so a connected server can expose
	// read-only tools without authorizing intrusive actions.
	Active         bool     `yaml:"active" json:"active"`
	Transport      string   `yaml:"transport" json:"transport"`
	Command        string   `yaml:"command" json:"command"`
	Args           []string `yaml:"args" json:"args"`
	Env            []string `yaml:"env" json:"env"`
	URL            string   `yaml:"url" json:"url"`
	BearerTokenEnv string   `yaml:"bearer_token_env" json:"bearer_token_env"`
	ToolAllow      []string `yaml:"tool_allow" json:"tool_allow"`
	ToolDeny       []string `yaml:"tool_deny" json:"tool_deny"`
	Effects        []string `yaml:"effects" json:"effects"`
}

type MCPOAuthConfig struct {
	ClientID    string   `yaml:"client_id" json:"client_id"`
	RedirectURL string   `yaml:"redirect_url" json:"redirect_url"`
	Issuer      string   `yaml:"issuer" json:"issuer"`
	MetadataURL string   `yaml:"metadata_url" json:"metadata_url"`
	Scopes      []string `yaml:"scopes" json:"scopes"`
	TokenFile   string   `yaml:"token_file" json:"token_file"`
}

// Options controls where Load looks for configuration. Empty HomeDir and
// ProjectDir values use the current user's home and the process working
// directory respectively. LookupEnv is primarily useful for deterministic
// callers and tests; nil uses os.LookupEnv.
type Options struct {
	HomeDir            string
	ProjectDir         string
	ConfigPath         string
	TrustProjectConfig bool
	TrustStorePath     string
	LookupEnv          func(string) (string, bool)
}

// Default returns a usable baseline that can be layered with files and env.
func Default() Config {
	return Config{
		LLM: LLMConfig{
			Stream:               true,
			Provider:             "openai_compatible",
			WireAPI:              "chat_completions",
			BaseURL:              "",
			Model:                "gpt-4o-mini",
			Temperature:          0.2,
			MaxTokens:            2048,
			TimeoutSeconds:       120,
			MaxConcurrency:       2,
			MaxSteps:             30,
			MaxContextChars:      120000,
			PromptCache:          true,
			CompactionLLMSummary: true,
		},
		Runtime: RuntimeConfig{
			SubagentWorkspace: "shared",
			MaxActiveAgents:   3, MaxModelConcurrency: 3, ModelEndpointConcurrency: 2, MaxAgentNodes: 64,
			PlanningEnabled: false, OutputRecoveryTurns: 2, ContextBackend: "summary",
			MaxParallelSubagents: 3,
			MaxModelCalls:        200,
			TaskTimeoutSeconds:   1800,
			DataDir:              ".agent/data",
			Approval:             "ask",
			ToolProfile:          "pentest",
			SettlementTurns:      1,
			SelfReview:           true,
			ReviewIterations:     1,
			ReviewSteps:          6,
			ReviewVerify:         true,
			Subagents:            true,
			SubagentMaxDepth:     2,
			Telemetry:            true,
			LoopMaxIterations:    5,
		},
		Skills: SkillsConfig{MaxBodyBytes: 64 * 1024},
		Memory: MemoryConfig{Dir: ".agent/memory", AutoInject: true, QueryLimit: 8},
	}
}

// Load applies configuration in increasing precedence:
// defaults, ~/.agent/config.yaml, optionally trusted project config,
// ConfigPath, and finally AGENT_* environment variables. Project configuration
// is not trusted automatically because it could redirect environment API keys.
func Load(opts Options) (*Config, error) {
	cfg := Default()

	home, err := resolveHome(opts.HomeDir)
	if err != nil {
		return nil, err
	}
	project, err := resolveProjectDir(opts.ProjectDir)
	if err != nil {
		return nil, err
	}

	if err := overlayFile(&cfg, filepath.Join(home, ".agent", "config.yaml"), false); err != nil {
		return nil, err
	}
	trustProjectConfig := opts.TrustProjectConfig
	if !trustProjectConfig {
		storePath := strings.TrimSpace(opts.TrustStorePath)
		if storePath == "" {
			storePath, _ = trust.DefaultStorePath(home)
		}
		if storePath != "" {
			if res, checkErr := trust.NewStore(storePath).Check(project, trust.ScopeConfig); checkErr == nil && res.Allowed {
				trustProjectConfig = true
			}
		}
	}
	if trustProjectConfig {
		if err := overlayFile(&cfg, filepath.Join(project, ".agent", "config.yaml"), false); err != nil {
			return nil, err
		}
		if err := overlayFile(&cfg, filepath.Join(project, ".xbai", "config.yaml"), false); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(opts.ConfigPath) != "" {
		path, err := expandHomePath(opts.ConfigPath, home)
		if err != nil {
			return nil, err
		}
		if err := overlayFile(&cfg, path, true); err != nil {
			return nil, err
		}
	}

	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if err := overlayEnv(&cfg, lookup); err != nil {
		return nil, err
	}
	normalize(&cfg)
	ApplyProviderDefaults(&cfg.LLM)
	if reviewHasIndependentConfig(cfg.Review) {
		ApplyProviderDefaults(&cfg.Review)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks values whose meaning is owned by this package.
func (c Config) Validate() error {
	if c.Runtime.MaxActiveAgents < 0 || c.Runtime.MaxActiveAgents > 64 || c.Runtime.MaxModelConcurrency < 0 || c.Runtime.MaxModelConcurrency > 64 || c.Runtime.ModelEndpointConcurrency < 0 || c.Runtime.ModelEndpointConcurrency > 32 || c.Runtime.ModelRequestsPerMinute < 0 || c.Runtime.ModelRequestsPerMinute > 60000 || c.Runtime.MaxAgentNodes < 0 || c.Runtime.MaxAgentNodes > 4096 {
		return errors.New("invalid global agent/model admission limits")
	}
	for name, check := range c.Runtime.AcceptanceChecks {
		if name == "" || len(name) > 128 || len(check.Argv) == 0 || len(check.Argv) > 256 || check.TimeoutSeconds < 0 || check.TimeoutSeconds > 300 {
			return errors.New("invalid trusted acceptance check")
		}
	}
	switch c.Runtime.Approval {
	case "ask", "auto", "readonly":
	default:
		return fmt.Errorf("runtime.approval must be ask, auto, or readonly, got %q", c.Runtime.Approval)
	}
	if c.Runtime.DataDir == "" {
		return errors.New("runtime.data_dir cannot be empty")
	}
	if c.Runtime.ToolProfile == "" {
		return errors.New("runtime.tool_profile cannot be empty")
	}
	if c.Runtime.SettlementTurns < 0 || c.Runtime.SettlementTurns > 2 {
		return errors.New("runtime.settlement_turns must be between 0 and 2")
	}
	if c.Runtime.OutputRecoveryTurns < 0 || c.Runtime.OutputRecoveryTurns > 4 || c.Runtime.ProcessMemoryMB < 0 || c.Runtime.ProcessMemoryMB > 65536 {
		return errors.New("invalid recovery or process memory limit")
	}
	if c.Runtime.SubagentWorkspace != "" && c.Runtime.SubagentWorkspace != "shared" && c.Runtime.SubagentWorkspace != "isolated" {
		return errors.New("subagent_workspace must be shared or isolated")
	}
	if c.Runtime.ContextBackend != "summary" && !ArchivedContext(c.Runtime.ContextBackend) {
		return errors.New("context_backend must be summary or adaptive")
	}
	for name, role := range c.Runtime.SubagentRoles {
		if name == "" || role.MaxSteps < 0 || role.MaxModelCalls < 0 {
			return errors.New("invalid subagent role")
		}
		if r := role.ModelRoute; r != nil {
			if e := validateRouting(r.Routing); e != nil {
				return e
			}
			if r.MaxTokens < 0 || r.ContextWindowTokens < 0 {
				return errors.New("negative model route token limit")
			}
			if strings.TrimSpace(r.Provider) == "" || strings.TrimSpace(r.Model) == "" {
				return fmt.Errorf("subagent role %s model route requires provider and model", name)
			}
			if r.BaseURL != "" {
				u, e := url.Parse(r.BaseURL)
				if e != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
					return fmt.Errorf("invalid model route base_url")
				}
			}
			if strings.ContainsAny(r.APIKeyEnv, "=\x00\r\n ") {
				return fmt.Errorf("invalid model route api_key_env")
			}
		}
	}
	sb := c.Runtime.Sandbox
	switch sb.Backend {
	case "", "disabled":
	case "bwrap", "wsl-bwrap", "docker", "wsl-docker", "chroot":
		if sb.Worker == "" || !filepath.IsAbs(sb.Worker) {
			return errors.New("sandbox requires an absolute trusted worker path")
		}
	default:
		return errors.New("sandbox backend must be disabled, bwrap, wsl-bwrap, docker, wsl-docker or chroot")
	}
	if sb.MemoryMB < 0 || sb.MemoryMB > 65536 || sb.TimeoutSeconds < 0 || sb.TimeoutSeconds > 600 {
		return errors.New("invalid sandbox limits")
	}
	if err := ValidateSandboxExtendedFields(sb); err != nil {
		return err
	}
	if sb.Network != "" && sb.Network != "none" && !((sb.Backend == "docker" || sb.Backend == "wsl-docker") && IsAllowedDockerSandboxNetwork(sb.Network)) && !(sb.Backend == "chroot" && sb.Network == "container") {
		return errors.New("sandbox network must be none, or explicit bridge/isolated bridge with Docker")
	}
	if sb.Backend == "chroot" && sb.Network != "container" {
		return errors.New("chroot requires explicit container networking")
	}
	if c.Runtime.MaxParallelSubagents < 0 || c.Runtime.MaxParallelSubagents > 8 || c.Runtime.MaxModelCalls < 0 || c.Runtime.MaxTotalTokens < 0 || c.Runtime.TaskTimeoutSeconds < 0 || c.Runtime.TaskTimeoutSeconds > 604800 {
		return errors.New("invalid shared budget or subagent concurrency")
	}
	if c.LLM.ContextWindowTokens < 0 || c.Review.ContextWindowTokens < 0 {
		return errors.New("context_window_tokens cannot be negative")
	}
	if c.Runtime.ReviewIterations < 0 || c.Runtime.ReviewIterations > 5 {
		return fmt.Errorf("runtime.review_iterations must be between 0 and 5, got %d", c.Runtime.ReviewIterations)
	}
	if c.Runtime.ReviewSteps < 0 || c.Runtime.ReviewSteps > 20 {
		return fmt.Errorf("runtime.review_steps must be between 0 and 20, got %d", c.Runtime.ReviewSteps)
	}
	if c.Runtime.SubagentMaxDepth < 0 || c.Runtime.SubagentMaxDepth > 5 {
		return fmt.Errorf("runtime.subagent_max_depth must be between 0 and 5, got %d", c.Runtime.SubagentMaxDepth)
	}
	if c.Runtime.LoopMaxIterations < 0 || c.Runtime.LoopMaxIterations > 100 {
		return fmt.Errorf("runtime.loop_max_iterations must be between 0 and 100, got %d", c.Runtime.LoopMaxIterations)
	}
	if len(c.Runtime.ReviewCommands) > 10 {
		return fmt.Errorf("runtime.review_commands cannot contain more than 10 commands")
	}
	switch c.Runtime.ToolProfile {
	case "minimal", "review", "code", "pentest", "full":
	default:
		return fmt.Errorf("runtime.tool_profile must be minimal, review, code, pentest, or full, got %q", c.Runtime.ToolProfile)
	}
	for _, server := range c.MCP.Servers {
		if strings.TrimSpace(server.Name) == "" {
			return errors.New("mcp server name cannot be empty")
		}
		if o := server.OAuth; o != nil {
			tr := strings.ToLower(strings.TrimSpace(server.Transport))
			if tr != "http" && tr != "streamable_http" && tr != "streamable-http" {
				return errors.New("MCP OAuth currently requires Streamable HTTP")
			}
			if o.ClientID == "" || o.RedirectURL == "" || o.TokenFile == "" || !filepath.IsAbs(o.TokenFile) || server.BearerTokenEnv != "" || server.Transport == "stdio" {
				return errors.New("MCP OAuth requires HTTP, client_id, redirect_url, absolute token_file and no bearer_token_env")
			}
		}
		switch strings.ToLower(strings.TrimSpace(server.Transport)) {
		case "", "stdio", "sse", "http", "streamable_http", "streamable-http":
		default:
			return fmt.Errorf("mcp server %q transport must be stdio, sse, or streamable_http", server.Name)
		}
	}
	if err := validateLLMOverride(c.LLM); err != nil {
		return fmt.Errorf("llm: %w", err)
	}
	if err := validateLLMOverride(c.Review); err != nil {
		return fmt.Errorf("review: %w", err)
	}
	return nil
}

func validateLLMOverride(cfg LLMConfig) error {
	if e := validateRouting(cfg.Routing); e != nil {
		return e
	}
	if math.IsNaN(float64(cfg.Temperature)) || math.IsInf(float64(cfg.Temperature), 0) {
		return errors.New("temperature must be finite")
	}
	if raw := strings.TrimSpace(cfg.BaseURL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return fmt.Errorf("base_url must be an http(s) URL without embedded credentials")
		}
	}
	if strings.TrimSpace(cfg.WireAPI) != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.WireAPI)) {
		case "chat", "chat_completions", "chat-completions", "responses", "response",
			"anthropic_messages", "anthropic-messages", "google_generative", "google-generative":
		default:
			return fmt.Errorf("unsupported wire_api %q", cfg.WireAPI)
		}
	}
	if cfg.MaxTokens < 0 || cfg.TimeoutSeconds < 0 || cfg.MaxSteps < 0 || cfg.MaxContextChars < 0 {
		return errors.New("numeric model limits cannot be negative")
	}
	return nil
}

func validateRouting(r *RoutingConfig) error {
	if r == nil {
		return nil
	}
	finite := func(v float64) bool { return v >= 0 && !math.IsNaN(v) && !math.IsInf(v, 0) }
	if r.MaxAttempts < 0 || r.MaxAttempts > 8 || r.BaseDelayMS < 0 || r.BaseDelayMS > 30000 || len(r.Fallbacks) > 7 || !finite(r.MaxCostUSD) {
		return errors.New("invalid routing retry or cost limits")
	}
	price := func(p Pricing) bool {
		return finite(p.InputPerMillion) && finite(p.OutputPerMillion) && (r.MaxCostUSD == 0 || p.Free || p.InputPerMillion > 0 && p.OutputPerMillion > 0)
	}
	if !price(r.PrimaryPricing) {
		return errors.New("cost-limited primary route requires explicit pricing")
	}
	for _, f := range r.Fallbacks {
		if f.Routing != nil || f.Provider == "" || f.Model == "" || !price(f.Pricing) {
			return errors.New("invalid fallback route or pricing")
		}
		if e := validateLLMOverride(LLMConfig{BaseURL: f.BaseURL, WireAPI: f.WireAPI, MaxTokens: f.MaxTokens, ContextWindowTokens: f.ContextWindowTokens}); e != nil {
			return e
		}
	}
	return nil
}

// ReviewLLM returns the effective reviewer configuration: the primary LLM is
// the baseline and non-zero values in the optional review section override it.
func (c Config) ReviewLLM() LLMConfig {
	out := c.LLM
	override := c.Review
	// A reviewer may be configured independently of the primary model. The
	// bool is intentionally not the only signal: YAML cannot distinguish an
	// omitted false value from an explicit false value, while a model/endpoint
	// in the review block is an unambiguous request to use that reviewer.
	if reviewHasIndependentConfig(override) {
		out.Routing = nil
		out.Enabled = true
	}
	if strings.TrimSpace(override.Provider) != "" && canonicalProvider(override.Provider) != canonicalProvider(c.LLM.Provider) {
		// A provider switch must not inherit an endpoint or credential intended
		// for the primary provider. The provider constructor will supply its
		// own default endpoint; users can still set review.base_url/api_key.
		out.BaseURL = ""
		out.APIKey = ""
		out.AuthToken = ""
	}
	if strings.TrimSpace(override.Provider) != "" {
		out.Provider = override.Provider
	}
	if strings.TrimSpace(override.WireAPI) != "" {
		out.WireAPI = override.WireAPI
	}
	if strings.TrimSpace(override.BaseURL) != "" {
		out.BaseURL = override.BaseURL
	}
	if strings.TrimSpace(override.APIKey) != "" {
		out.APIKey = override.APIKey
	}
	if strings.TrimSpace(override.AuthToken) != "" {
		out.AuthToken = override.AuthToken
	}
	if strings.TrimSpace(override.Model) != "" {
		out.Model = override.Model
	}
	if override.Temperature != 0 {
		out.Temperature = override.Temperature
	}
	if override.MaxTokens != 0 {
		out.MaxTokens = override.MaxTokens
	}
	if override.TimeoutSeconds != 0 {
		out.TimeoutSeconds = override.TimeoutSeconds
	}
	if override.MaxConcurrency != 0 {
		out.MaxConcurrency = override.MaxConcurrency
	}
	if strings.TrimSpace(override.ReasoningEffort) != "" {
		out.ReasoningEffort = override.ReasoningEffort
	}
	if override.MaxSteps != 0 {
		out.MaxSteps = override.MaxSteps
	}
	if override.MaxContextChars != 0 {
		out.MaxContextChars = override.MaxContextChars
	}
	if override.ContextWindowTokens != 0 {
		out.ContextWindowTokens = override.ContextWindowTokens
	}
	if override.Routing != nil {
		out.Routing = override.Routing
	}
	return out
}

func reviewHasIndependentConfig(cfg LLMConfig) bool {
	return cfg.Enabled ||
		strings.TrimSpace(cfg.Provider) != "" ||
		strings.TrimSpace(cfg.WireAPI) != "" ||
		strings.TrimSpace(cfg.BaseURL) != "" ||
		strings.TrimSpace(cfg.APIKey) != "" ||
		strings.TrimSpace(cfg.AuthToken) != "" ||
		strings.TrimSpace(cfg.Model) != ""
}

func canonicalProvider(provider string) string {
	return CanonicalProvider(provider)
}

// Redacted returns a copy suitable for logs and diagnostic output.
func (c Config) Redacted() Config {
	out := c
	out.LLM.BaseURL = redactURL(out.LLM.BaseURL)
	out.Review.BaseURL = redactURL(out.Review.BaseURL)
	if out.LLM.APIKey != "" {
		out.LLM.APIKey = RedactedSecret
	}
	if out.LLM.AuthToken != "" {
		out.LLM.AuthToken = RedactedSecret
	}
	if out.Review.APIKey != "" {
		out.Review.APIKey = RedactedSecret
	}
	if out.Review.AuthToken != "" {
		out.Review.AuthToken = RedactedSecret
	}
	if len(c.MCP.Servers) > 0 {
		out.MCP.Servers = make([]MCPServerConfig, len(c.MCP.Servers))
		for i, server := range c.MCP.Servers {
			out.MCP.Servers[i] = server
			out.MCP.Servers[i].Args = redactArgs(server.Args)
			out.MCP.Servers[i].Env = redactEnv(server.Env)
			out.MCP.Servers[i].ToolAllow = append([]string(nil), server.ToolAllow...)
			out.MCP.Servers[i].ToolDeny = append([]string(nil), server.ToolDeny...)
			out.MCP.Servers[i].Effects = append([]string(nil), server.Effects...)
			out.MCP.Servers[i].URL = redactURL(server.URL)
		}
	}
	return out
}

func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}

func redactArgs(args []string) []string {
	return policy.RedactArgumentList(args)
}

func redactEnv(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := append([]string(nil), values...)
	for i, value := range out {
		key, _, ok := strings.Cut(value, "=")
		if !ok || !sensitiveKey(key) {
			continue
		}
		out[i] = key + "=" + RedactedSecret
	}
	return out
}

func sensitiveKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	for _, marker := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

// ExampleYAML returns a parseable configuration template with no secret.
func ExampleYAML() ([]byte, error) {
	cfg := Default()
	cfg.LLM.APIKey = ""
	return yaml.Marshal(cfg)
}

// SaveExample writes a new configuration template. It refuses to overwrite an
// existing file so an init command cannot destroy a user's credentials.
func SaveExample(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("config example path cannot be empty")
	}
	body, err := ExampleYAML()
	if err != nil {
		return fmt.Errorf("marshal config example: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create config example %s: %w", path, err)
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write config example %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close config example %s: %w", path, err)
	}
	return nil
}

func resolveHome(home string) (string, error) {
	if strings.TrimSpace(home) == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home: %w", err)
		}
	}
	abs, err := filepath.Abs(home)
	if err != nil {
		return "", fmt.Errorf("resolve user home %s: %w", home, err)
	}
	return filepath.Clean(abs), nil
}

func resolveProjectDir(project string) (string, error) {
	if strings.TrimSpace(project) == "" {
		var err error
		project, err = os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve project directory: %w", err)
		}
	}
	abs, err := filepath.Abs(project)
	if err != nil {
		return "", fmt.Errorf("resolve project directory %s: %w", project, err)
	}
	return filepath.Clean(abs), nil
}

func expandHomePath(path, home string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home, nil
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func overlayFile(cfg *Config, path string, required bool) error {
	const maxConfigBytes = 1 << 20
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && !required {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect config %s: %w", path, err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return fmt.Errorf("config %s must be a regular non-symlink file", path)
	}
	if before.Size() > maxConfigBytes {
		return fmt.Errorf("config %s exceeds %d bytes", path, maxConfigBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return fmt.Errorf("config %s changed while opening", path)
	}
	body, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	if len(body) > maxConfigBytes {
		return fmt.Errorf("config %s exceeds %d bytes", path, maxConfigBytes)
	}
	if err := yaml.Unmarshal(body, cfg); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	return nil
}

type envValue struct {
	name  string
	value string
}

func firstEnv(lookup func(string) (string, bool), names ...string) (envValue, bool) {
	for _, name := range names {
		if value, ok := lookup(name); ok {
			return envValue{name: name, value: strings.TrimSpace(value)}, true
		}
	}
	return envValue{}, false
}

func overlayEnv(cfg *Config, lookup func(string) (string, bool)) error {
	setString := func(dst *string, names ...string) {
		if value, ok := firstEnv(lookup, names...); ok {
			*dst = value.value
		}
	}
	setBool := func(dst *bool, names ...string) error {
		value, ok := firstEnv(lookup, names...)
		if !ok {
			return nil
		}
		parsed, err := strconv.ParseBool(value.value)
		if err != nil {
			return fmt.Errorf("parse %s as bool: %w", value.name, err)
		}
		*dst = parsed
		return nil
	}
	setInt := func(dst *int, names ...string) error {
		value, ok := firstEnv(lookup, names...)
		if !ok {
			return nil
		}
		parsed, err := strconv.Atoi(value.value)
		if err != nil {
			return fmt.Errorf("parse %s as integer: %w", value.name, err)
		}
		*dst = parsed
		return nil
	}
	setFloat32 := func(dst *float32, names ...string) error {
		value, ok := firstEnv(lookup, names...)
		if !ok {
			return nil
		}
		parsed, err := strconv.ParseFloat(value.value, 32)
		if err != nil {
			return fmt.Errorf("parse %s as number: %w", value.name, err)
		}
		*dst = float32(parsed)
		return nil
	}

	if err := setBool(&cfg.LLM.Enabled, "AGENT_LLM_ENABLED"); err != nil {
		return err
	}
	if err := setBool(&cfg.LLM.Stream, "AGENT_LLM_STREAM", "AGENT_STREAM"); err != nil {
		return err
	}
	setString(&cfg.LLM.Provider, "AGENT_LLM_PROVIDER", "AGENT_PROVIDER")
	setString(&cfg.LLM.WireAPI, "AGENT_LLM_WIRE_API", "AGENT_WIRE_API")
	setString(&cfg.LLM.BaseURL, "AGENT_LLM_BASE_URL", "AGENT_BASE_URL")
	providerEnv := append([]string{"AGENT_LLM_API_KEY", "AGENT_API_KEY"}, ProviderAPIKeyEnv(cfg.LLM.Provider)...)
	setString(&cfg.LLM.APIKey, providerEnv...)
	authTokenEnv := append([]string{"AGENT_LLM_AUTH_TOKEN"}, ProviderAuthTokenEnv(cfg.LLM.Provider)...)
	setString(&cfg.LLM.AuthToken, authTokenEnv...)
	setString(&cfg.LLM.Model, "AGENT_LLM_MODEL", "AGENT_MODEL")
	if err := setFloat32(&cfg.LLM.Temperature, "AGENT_LLM_TEMPERATURE", "AGENT_TEMPERATURE"); err != nil {
		return err
	}
	if err := setInt(&cfg.LLM.MaxTokens, "AGENT_LLM_MAX_TOKENS", "AGENT_MAX_TOKENS"); err != nil {
		return err
	}
	if err := setInt(&cfg.LLM.TimeoutSeconds, "AGENT_LLM_TIMEOUT_SECONDS", "AGENT_TIMEOUT_SECONDS"); err != nil {
		return err
	}
	if err := setInt(&cfg.LLM.MaxConcurrency, "AGENT_LLM_MAX_CONCURRENCY", "AGENT_MAX_CONCURRENCY"); err != nil {
		return err
	}
	setString(&cfg.LLM.ReasoningEffort, "AGENT_LLM_REASONING_EFFORT", "AGENT_REASONING_EFFORT")
	if err := setInt(&cfg.LLM.MaxSteps, "AGENT_LLM_MAX_STEPS", "AGENT_MAX_STEPS"); err != nil {
		return err
	}
	if err := setInt(&cfg.LLM.MaxContextChars, "AGENT_LLM_MAX_CONTEXT_CHARS", "AGENT_MAX_CONTEXT_CHARS"); err != nil {
		return err
	}
	if err := setBool(&cfg.LLM.CompactionLLMSummary, "AGENT_LLM_COMPACTION_LLM_SUMMARY"); err != nil {
		return err
	}
	setString(&cfg.Review.Provider, "AGENT_REVIEW_PROVIDER")
	if err := setBool(&cfg.Review.Enabled, "AGENT_REVIEW_ENABLED"); err != nil {
		return err
	}
	if err := setBool(&cfg.Review.Stream, "AGENT_REVIEW_STREAM"); err != nil {
		return err
	}
	setString(&cfg.Review.WireAPI, "AGENT_REVIEW_WIRE_API")
	setString(&cfg.Review.BaseURL, "AGENT_REVIEW_BASE_URL")
	reviewProviderEnv := []string{"AGENT_REVIEW_API_KEY"}
	if strings.TrimSpace(cfg.Review.Provider) != "" {
		reviewProviderEnv = append(reviewProviderEnv, ProviderAPIKeyEnv(cfg.Review.Provider)...)
	}
	setString(&cfg.Review.APIKey, reviewProviderEnv...)
	reviewAuthTokenEnv := []string{"AGENT_REVIEW_AUTH_TOKEN"}
	if strings.TrimSpace(cfg.Review.Provider) != "" {
		reviewAuthTokenEnv = append(reviewAuthTokenEnv, ProviderAuthTokenEnv(cfg.Review.Provider)...)
	}
	setString(&cfg.Review.AuthToken, reviewAuthTokenEnv...)
	setString(&cfg.Review.Model, "AGENT_REVIEW_MODEL")
	if err := setFloat32(&cfg.Review.Temperature, "AGENT_REVIEW_TEMPERATURE"); err != nil {
		return err
	}
	if err := setInt(&cfg.Review.MaxTokens, "AGENT_REVIEW_MAX_TOKENS"); err != nil {
		return err
	}
	if err := setInt(&cfg.Review.TimeoutSeconds, "AGENT_REVIEW_TIMEOUT_SECONDS"); err != nil {
		return err
	}
	setString(&cfg.Review.ReasoningEffort, "AGENT_REVIEW_REASONING_EFFORT")
	if err := setInt(&cfg.Review.MaxSteps, "AGENT_REVIEW_MAX_STEPS"); err != nil {
		return err
	}
	if err := setInt(&cfg.Review.MaxContextChars, "AGENT_REVIEW_MAX_CONTEXT_CHARS"); err != nil {
		return err
	}

	setString(&cfg.Runtime.DataDir, "AGENT_RUNTIME_DATA_DIR", "AGENT_DATA_DIR")
	setString(&cfg.Runtime.Approval, "AGENT_RUNTIME_APPROVAL", "AGENT_APPROVAL")
	setString(&cfg.Runtime.ToolProfile, "AGENT_RUNTIME_TOOL_PROFILE", "AGENT_TOOL_PROFILE")
	for _, setting := range []struct {
		target *int
		key    string
	}{{&cfg.Runtime.MaxParallelSubagents, "AGENT_MAX_PARALLEL_SUBAGENTS"}, {&cfg.Runtime.MaxModelCalls, "AGENT_MAX_MODEL_CALLS"}, {&cfg.Runtime.MaxTotalTokens, "AGENT_MAX_TOTAL_TOKENS"}, {&cfg.Runtime.TaskTimeoutSeconds, "AGENT_TASK_TIMEOUT_SECONDS"}, {&cfg.LLM.ContextWindowTokens, "AGENT_CONTEXT_WINDOW_TOKENS"}} {
		if err := setInt(setting.target, setting.key); err != nil {
			return err
		}
	}
	if err := setInt(&cfg.Runtime.SettlementTurns, "AGENT_RUNTIME_SETTLEMENT_TURNS"); err != nil {
		return err
	}
	if value, ok := firstEnv(lookup, "AGENT_RUNTIME_DEFERRED_TOOLS"); ok {
		cfg.Runtime.DeferredTools = strings.FieldsFunc(value.value, func(r rune) bool { return r == ',' || r == ';' })
		for i := range cfg.Runtime.DeferredTools {
			cfg.Runtime.DeferredTools[i] = strings.TrimSpace(cfg.Runtime.DeferredTools[i])
		}
	}
	if err := setBool(&cfg.Runtime.SelfReview, "AGENT_RUNTIME_SELF_REVIEW", "AGENT_SELF_REVIEW"); err != nil {
		return err
	}
	if err := setInt(&cfg.Runtime.ReviewIterations, "AGENT_RUNTIME_REVIEW_ITERATIONS", "AGENT_REVIEW_ITERATIONS"); err != nil {
		return err
	}
	if err := setInt(&cfg.Runtime.ReviewSteps, "AGENT_RUNTIME_REVIEW_STEPS", "AGENT_REVIEW_STEPS"); err != nil {
		return err
	}
	if err := setBool(&cfg.Runtime.ReviewVerify, "AGENT_RUNTIME_REVIEW_VERIFY", "AGENT_REVIEW_VERIFY"); err != nil {
		return err
	}
	if err := setBool(&cfg.Runtime.ReviewRequired, "AGENT_RUNTIME_REVIEW_REQUIRED", "AGENT_REVIEW_REQUIRED"); err != nil {
		return err
	}
	if err := setBool(&cfg.Runtime.Subagents, "AGENT_RUNTIME_SUBAGENTS", "AGENT_SUBAGENTS"); err != nil {
		return err
	}
	if err := setInt(&cfg.Runtime.SubagentMaxDepth, "AGENT_RUNTIME_SUBAGENT_MAX_DEPTH", "AGENT_SUBAGENT_MAX_DEPTH"); err != nil {
		return err
	}
	if err := setBool(&cfg.Runtime.Telemetry, "AGENT_RUNTIME_TELEMETRY", "AGENT_TELEMETRY"); err != nil {
		return err
	}
	if err := setInt(&cfg.Runtime.LoopMaxIterations, "AGENT_RUNTIME_LOOP_MAX_ITERATIONS", "AGENT_LOOP_MAX_ITERATIONS"); err != nil {
		return err
	}
	if value, ok := firstEnv(lookup, "AGENT_RUNTIME_REVIEW_COMMANDS", "AGENT_REVIEW_COMMANDS"); ok {
		cfg.Runtime.ReviewCommands = splitCommandList(value.value)
	}
	setString(&cfg.Memory.Dir, "AGENT_MEMORY_DIR")
	if err := setBool(&cfg.Memory.AutoInject, "AGENT_MEMORY_AUTO_INJECT"); err != nil {
		return err
	}
	if err := setInt(&cfg.Memory.QueryLimit, "AGENT_MEMORY_QUERY_LIMIT"); err != nil {
		return err
	}
	if value, ok := firstEnv(lookup, "AGENT_SKILLS_DIRS"); ok {
		cfg.Skills.Dirs = splitPathList(value.value)
	}
	if err := setBool(&cfg.MCP.Enabled, "AGENT_MCP_ENABLED"); err != nil {
		return err
	}
	return nil
}

func normalize(cfg *Config) {
	cfg.LLM.Provider = strings.TrimSpace(cfg.LLM.Provider)
	cfg.LLM.WireAPI = strings.ToLower(strings.TrimSpace(cfg.LLM.WireAPI))
	cfg.LLM.BaseURL = strings.TrimSpace(cfg.LLM.BaseURL)
	cfg.LLM.APIKey = strings.TrimSpace(cfg.LLM.APIKey)
	cfg.LLM.AuthToken = strings.TrimSpace(cfg.LLM.AuthToken)
	cfg.LLM.Model = strings.TrimSpace(cfg.LLM.Model)
	cfg.LLM.ReasoningEffort = strings.ToLower(strings.TrimSpace(cfg.LLM.ReasoningEffort))
	cfg.Review.Provider = strings.TrimSpace(cfg.Review.Provider)
	cfg.Review.WireAPI = strings.ToLower(strings.TrimSpace(cfg.Review.WireAPI))
	cfg.Review.BaseURL = strings.TrimSpace(cfg.Review.BaseURL)
	cfg.Review.APIKey = strings.TrimSpace(cfg.Review.APIKey)
	cfg.Review.AuthToken = strings.TrimSpace(cfg.Review.AuthToken)
	cfg.Review.Model = strings.TrimSpace(cfg.Review.Model)
	cfg.Review.ReasoningEffort = strings.ToLower(strings.TrimSpace(cfg.Review.ReasoningEffort))
	cfg.Runtime.DataDir = strings.TrimSpace(cfg.Runtime.DataDir)
	cfg.Runtime.Approval = strings.ToLower(strings.TrimSpace(cfg.Runtime.Approval))
	cfg.Runtime.ToolProfile = strings.ToLower(strings.TrimSpace(cfg.Runtime.ToolProfile))
	for i := range cfg.Runtime.ReviewCommands {
		cfg.Runtime.ReviewCommands[i] = strings.TrimSpace(cfg.Runtime.ReviewCommands[i])
	}
	cfg.Memory.Dir = strings.TrimSpace(cfg.Memory.Dir)
	for i := range cfg.Skills.Dirs {
		cfg.Skills.Dirs[i] = strings.TrimSpace(cfg.Skills.Dirs[i])
	}
	for i := range cfg.MCP.Servers {
		cfg.MCP.Servers[i].Name = strings.TrimSpace(cfg.MCP.Servers[i].Name)
		switch strings.ToLower(strings.TrimSpace(cfg.MCP.Servers[i].Transport)) {
		case "", "stdio":
			cfg.MCP.Servers[i].Transport = "stdio"
		case "http", "streamable_http", "streamable-http":
			cfg.MCP.Servers[i].Transport = "streamable_http"
		default:
			cfg.MCP.Servers[i].Transport = strings.ToLower(strings.TrimSpace(cfg.MCP.Servers[i].Transport))
		}
		cfg.MCP.Servers[i].Command = strings.TrimSpace(cfg.MCP.Servers[i].Command)
		cfg.MCP.Servers[i].URL = strings.TrimSpace(cfg.MCP.Servers[i].URL)
		cfg.MCP.Servers[i].BearerTokenEnv = strings.TrimSpace(cfg.MCP.Servers[i].BearerTokenEnv)
	}
}

func splitPathList(value string) []string {
	var out []string
	for _, item := range filepath.SplitList(value) {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func splitCommandList(value string) []string {
	var out []string
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
