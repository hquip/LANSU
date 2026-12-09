package config

import (
	"sort"
	"strings"
)

// ProviderSupport describes how much of a provider's transport is implemented
// by x-bai. The catalog is deliberately explicit so a provider name never
// silently falls back to an unrelated endpoint or credential scheme.
type ProviderSupport string

const (
	ProviderNative       ProviderSupport = "native"
	ProviderOpenAICompat ProviderSupport = "openai_compatible"
	ProviderAnthropic    ProviderSupport = "anthropic_compatible"
	ProviderCredential   ProviderSupport = "credentials_required"
	ProviderExtension    ProviderSupport = "extension_required"
)

// ProviderDefinition is the safe, non-secret metadata used by CLI selection,
// configuration loading, and the model transport factory. APIKeyEnv contains
// environment variable names only; values are never stored in this catalog.
type ProviderDefinition struct {
	ID             string          `json:"id" yaml:"id"`
	Name           string          `json:"name" yaml:"name"`
	DefaultBaseURL string          `json:"default_base_url,omitempty" yaml:"default_base_url,omitempty"`
	DefaultWireAPI string          `json:"default_wire_api" yaml:"default_wire_api"`
	APIKeyEnv      []string        `json:"api_key_env,omitempty" yaml:"api_key_env,omitempty"`
	AuthMode       string          `json:"auth_mode" yaml:"auth_mode"`
	Support        ProviderSupport `json:"support" yaml:"support"`
	Notes          string          `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// piProviderDefinitions mirrors the 40 built-in providers in Pi's local
// catalog. Entries marked credentials_required still have a stable identity
// and can be wired through an extension or an explicitly supplied endpoint;
// x-bai does not pretend to implement their OAuth/cloud credential flows.
var piProviderDefinitions = [...]ProviderDefinition{
	{ID: "amazon-bedrock", Name: "Amazon Bedrock", DefaultWireAPI: "bedrock", AuthMode: "aws", Support: ProviderCredential, APIKeyEnv: []string{"AWS_BEARER_TOKEN_BEDROCK", "AWS_PROFILE", "AWS_ACCESS_KEY_ID"}, Notes: "requires AWS credential chain or bearer token"},
	{ID: "ant-ling", Name: "Ant Ling", DefaultBaseURL: "https://api.ant-ling.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"ANT_LING_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "anthropic", Name: "Anthropic", DefaultBaseURL: "https://api.anthropic.com/v1", DefaultWireAPI: "anthropic_messages", AuthMode: "x-api-key", APIKeyEnv: []string{"ANTHROPIC_API_KEY", "CLAUDE_API_KEY"}, Support: ProviderNative},
	{ID: "azure-openai-responses", Name: "Azure OpenAI", DefaultWireAPI: "responses", AuthMode: "api-key", APIKeyEnv: []string{"AZURE_OPENAI_API_KEY"}, Support: ProviderCredential, Notes: "set base_url to the deployment endpoint"},
	{ID: "baseten", Name: "Baseten", DefaultBaseURL: "https://inference.baseten.co/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"BASETEN_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "cerebras", Name: "Cerebras", DefaultBaseURL: "https://api.cerebras.ai/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"CEREBRAS_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "cloudflare-ai-gateway", Name: "Cloudflare AI Gateway", DefaultWireAPI: "chat_completions", AuthMode: "cf-aig-bearer", APIKeyEnv: []string{"CLOUDFLARE_API_KEY"}, Support: ProviderCredential, Notes: "requires account and gateway identifiers"},
	{ID: "cloudflare-workers-ai", Name: "Cloudflare Workers AI", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"CLOUDFLARE_API_KEY"}, Support: ProviderCredential, Notes: "requires account and model endpoint"},
	{ID: "deepseek", Name: "DeepSeek", DefaultBaseURL: "https://api.deepseek.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"DEEPSEEK_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "fireworks", Name: "Fireworks", DefaultBaseURL: "https://api.fireworks.ai/inference/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"FIREWORKS_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "github-copilot", Name: "GitHub Copilot", DefaultBaseURL: "https://api.individual.githubcopilot.com", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"COPILOT_GITHUB_TOKEN"}, Support: ProviderCredential, Notes: "requires Copilot token/OAuth exchange"},
	{ID: "google", Name: "Google Gemini", DefaultBaseURL: "https://generativelanguage.googleapis.com/v1beta", DefaultWireAPI: "google_generative", AuthMode: "x-goog-api-key", APIKeyEnv: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}, Support: ProviderNative},
	{ID: "google-vertex", Name: "Google Vertex AI", DefaultWireAPI: "google_vertex", AuthMode: "google-credentials", APIKeyEnv: []string{"GOOGLE_CLOUD_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"}, Support: ProviderCredential, Notes: "requires Google Cloud ADC/project/location"},
	{ID: "groq", Name: "Groq", DefaultBaseURL: "https://api.groq.com/openai/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"GROQ_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "huggingface", Name: "Hugging Face", DefaultBaseURL: "https://router.huggingface.co/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"HF_TOKEN", "HUGGINGFACE_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "kimi-coding", Name: "Kimi For Coding", DefaultBaseURL: "https://api.kimi.com/coding", DefaultWireAPI: "anthropic_messages", AuthMode: "x-api-key", APIKeyEnv: []string{"KIMI_API_KEY"}, Support: ProviderAnthropic, Notes: "subscription OAuth is not included; API key path is supported"},
	{ID: "minimax", Name: "MiniMax", DefaultBaseURL: "https://api.minimax.io/anthropic", DefaultWireAPI: "anthropic_messages", AuthMode: "x-api-key", APIKeyEnv: []string{"MINIMAX_API_KEY"}, Support: ProviderAnthropic},
	{ID: "minimax-cn", Name: "MiniMax CN", DefaultBaseURL: "https://api.minimaxi.com/anthropic", DefaultWireAPI: "anthropic_messages", AuthMode: "x-api-key", APIKeyEnv: []string{"MINIMAX_CN_API_KEY"}, Support: ProviderAnthropic},
	{ID: "mistral", Name: "Mistral", DefaultBaseURL: "https://api.mistral.ai/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"MISTRAL_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "moonshotai", Name: "Moonshot AI", DefaultBaseURL: "https://api.moonshot.ai/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"MOONSHOT_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "moonshotai-cn", Name: "Moonshot AI CN", DefaultBaseURL: "https://api.moonshot.cn/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"MOONSHOT_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "nvidia", Name: "NVIDIA NIM", DefaultBaseURL: "https://integrate.api.nvidia.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"NVIDIA_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "openai", Name: "OpenAI", DefaultBaseURL: "https://api.openai.com/v1", DefaultWireAPI: "responses", AuthMode: "bearer", APIKeyEnv: []string{"OPENAI_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "openai-codex", Name: "OpenAI Codex", DefaultBaseURL: "https://chatgpt.com/backend-api", DefaultWireAPI: "openai_codex", AuthMode: "oauth", Support: ProviderCredential, Notes: "requires ChatGPT OAuth; use OpenAI API key with provider openai instead"},
	{ID: "opencode", Name: "OpenCode Zen", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"OPENCODE_API_KEY"}, Support: ProviderCredential, Notes: "supply the endpoint returned by OpenCode"},
	{ID: "opencode-go", Name: "OpenCode Go", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"OPENCODE_API_KEY"}, Support: ProviderCredential, Notes: "supply the endpoint returned by OpenCode"},
	{ID: "openrouter", Name: "OpenRouter", DefaultBaseURL: "https://openrouter.ai/api/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"OPENROUTER_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "qwen-token-plan", Name: "Qwen Token Plan", DefaultBaseURL: "https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"QWEN_TOKEN_PLAN_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "qwen-token-plan-cn", Name: "Qwen Token Plan CN", DefaultBaseURL: "https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"QWEN_TOKEN_PLAN_CN_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "qwen-token-plan-individual", Name: "Qwen Token Plan Individual", DefaultBaseURL: "https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"QWEN_TOKEN_PLAN_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "radius", Name: "Radius", DefaultWireAPI: "radius", AuthMode: "oauth", APIKeyEnv: []string{"RADIUS_API_KEY"}, Support: ProviderExtension, Notes: "requires a Radius gateway configuration"},
	{ID: "together", Name: "Together AI", DefaultBaseURL: "https://api.together.ai/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"TOGETHER_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "vercel-ai-gateway", Name: "Vercel AI Gateway", DefaultBaseURL: "https://ai-gateway.vercel.sh", DefaultWireAPI: "anthropic_messages", AuthMode: "x-api-key", APIKeyEnv: []string{"AI_GATEWAY_API_KEY"}, Support: ProviderAnthropic},
	{ID: "xai", Name: "xAI", DefaultBaseURL: "https://api.x.ai/v1", DefaultWireAPI: "responses", AuthMode: "bearer", APIKeyEnv: []string{"XAI_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "xiaomi", Name: "Xiaomi MiMo", DefaultBaseURL: "https://api.xiaomimimo.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"XIAOMI_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "xiaomi-token-plan-ams", Name: "Xiaomi Token Plan AMS", DefaultBaseURL: "https://token-plan-ams.xiaomimimo.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"XIAOMI_TOKEN_PLAN_AMS_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "xiaomi-token-plan-cn", Name: "Xiaomi Token Plan CN", DefaultBaseURL: "https://token-plan-cn.xiaomimimo.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"XIAOMI_TOKEN_PLAN_CN_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "xiaomi-token-plan-sgp", Name: "Xiaomi Token Plan SGP", DefaultBaseURL: "https://token-plan-sgp.xiaomimimo.com/v1", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"XIAOMI_TOKEN_PLAN_SGP_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "zai", Name: "Z.AI", DefaultBaseURL: "https://api.z.ai/api/coding/paas/v4", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"ZAI_API_KEY"}, Support: ProviderOpenAICompat},
	{ID: "zai-coding-cn", Name: "Z.AI Coding CN", DefaultBaseURL: "https://open.bigmodel.cn/api/coding/paas/v4", DefaultWireAPI: "chat_completions", AuthMode: "bearer", APIKeyEnv: []string{"ZAI_CODING_CN_API_KEY"}, Support: ProviderOpenAICompat},
	// Ollama is an x-bai local adapter in addition to Pi's 40 built-ins.
	{ID: "ollama", Name: "Ollama (local)", DefaultBaseURL: "http://127.0.0.1:11434/v1", DefaultWireAPI: "chat_completions", AuthMode: "none", Support: ProviderOpenAICompat, Notes: "local OpenAI-compatible endpoint"},
}

var providerAliases = map[string]string{
	"claude": "anthropic", "claude_native": "anthropic", "gemini": "google", "google-gemini": "google",
	"vertex": "google-vertex", "azure": "azure-openai-responses", "azure-openai": "azure-openai-responses",
	"gpt": "openai", "openai-compatible": "openai", "openai_compatible": "openai",
	"kimi": "moonshotai", "moonshot": "moonshotai", "glm": "zai", "qwen": "qwen-token-plan",
	"mimo": "xiaomi", "local": "ollama",
}

// ProviderDefinitions returns a defensive, stable copy of the catalog.
func ProviderDefinitions() []ProviderDefinition {
	out := make([]ProviderDefinition, len(piProviderDefinitions))
	for i, definition := range piProviderDefinitions {
		out[i] = definition
		out[i].APIKeyEnv = append([]string(nil), definition.APIKeyEnv...)
	}
	return out
}

// IsTransportSupported reports whether x-bai ships a native or wire-compatible
// HTTP transport for support (excluding placeholder OAuth/cloud-SDK entries).
func IsTransportSupported(support ProviderSupport) bool {
	return support == ProviderNative || support == ProviderOpenAICompat || support == ProviderAnthropic
}

// ProviderAvailability summarizes whether a catalog provider has both a wired
// transport and usable credentials in the current environment.
type ProviderAvailability struct {
	Definition         ProviderDefinition `json:"definition"`
	TransportSupported bool               `json:"transport_supported"`
	HasCredentials     bool               `json:"has_credentials"`
	Runnable           bool               `json:"runnable"`
	Reason             string             `json:"reason,omitempty"`
}

var unimplementedWireAPIs = map[string]bool{
	"bedrock":       true,
	"google_vertex": true,
	"openai_codex":  true,
	"radius":        true,
}

// CheckProviderAvailability evaluates whether a provider entry can actually
// execute requests given an optional explicit base URL and environment lookup.
func CheckProviderAvailability(def ProviderDefinition, explicitBaseURL string, lookupEnv func(string) (string, bool)) ProviderAvailability {
	av := ProviderAvailability{Definition: def}
	if unimplementedWireAPIs[strings.ToLower(strings.TrimSpace(def.DefaultWireAPI))] {
		av.TransportSupported = false
		av.Reason = "transport integration not implemented (use an OpenAI/Anthropic compatible proxy or supported provider)"
		return av
	}
	hasEndpoint := strings.TrimSpace(def.DefaultBaseURL) != "" || strings.TrimSpace(explicitBaseURL) != ""
	av.TransportSupported = (IsTransportSupported(def.Support) || (def.Support == ProviderCredential && strings.TrimSpace(explicitBaseURL) != "")) && hasEndpoint
	if !av.TransportSupported {
		if def.Notes != "" {
			av.Reason = def.Notes
		} else {
			av.Reason = "provider requires an explicit endpoint or external credential flow"
		}
		return av
	}
	if strings.EqualFold(strings.TrimSpace(def.AuthMode), "none") {
		av.HasCredentials = true
		av.Runnable = true
		return av
	}
	if lookupEnv != nil {
		for _, envName := range def.APIKeyEnv {
			if val, ok := lookupEnv(envName); ok && strings.TrimSpace(val) != "" {
				av.HasCredentials = true
				break
			}
		}
	}
	if !av.HasCredentials {
		if len(def.APIKeyEnv) > 0 {
			av.Reason = "missing credential env (" + strings.Join(def.APIKeyEnv, " or ") + ")"
		} else {
			av.Reason = "missing provider credentials"
		}
		return av
	}
	av.Runnable = true
	return av
}

// RunnableProviderCatalog evaluates every built-in provider against lookupEnv.
func RunnableProviderCatalog(lookupEnv func(string) (string, bool)) []ProviderAvailability {
	defs := ProviderDefinitions()
	out := make([]ProviderAvailability, 0, len(defs))
	for _, def := range defs {
		out = append(out, CheckProviderAvailability(def, "", lookupEnv))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Definition.ID < out[j].Definition.ID })
	return out
}

// AvailableProviders returns only built-in providers that have both a working
// transport and active credentials in lookupEnv. When includeLocal is false,
// keyless local adapters (ollama) are excluded unless configured explicitly.
func AvailableProviders(lookupEnv func(string) (string, bool), includeLocal bool) []ProviderDefinition {
	catalog := RunnableProviderCatalog(lookupEnv)
	out := make([]ProviderDefinition, 0, len(catalog))
	for _, item := range catalog {
		if !item.Runnable {
			continue
		}
		if !includeLocal && strings.EqualFold(item.Definition.AuthMode, "none") {
			continue
		}
		out = append(out, item.Definition)
	}
	return out
}

// PiProviderCount is kept explicit as a compatibility check against Pi's
// built-in catalog. The returned catalog also includes x-bai's Ollama adapter.
func PiProviderCount() int { return 40 }

func ProviderIDs() []string {
	definitions := ProviderDefinitions()
	ids := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		ids = append(ids, definition.ID)
	}
	sort.Strings(ids)
	return ids
}

func LookupProvider(raw string) (ProviderDefinition, bool) {
	id := CanonicalProvider(raw)
	for _, definition := range piProviderDefinitions {
		if definition.ID == id {
			definition.APIKeyEnv = append([]string(nil), definition.APIKeyEnv...)
			return definition, true
		}
	}
	return ProviderDefinition{}, false
}

func CanonicalProvider(raw string) string {
	id := strings.ToLower(strings.TrimSpace(raw))
	if alias, ok := providerAliases[id]; ok {
		return alias
	}
	return id
}

func ProviderAPIKeyEnv(raw string) []string {
	definition, ok := LookupProvider(raw)
	if !ok {
		return []string{"OPENAI_API_KEY"}
	}
	return append([]string(nil), definition.APIKeyEnv...)
}

func ProviderAuthTokenEnv(raw string) []string {
	switch CanonicalProvider(raw) {
	case "anthropic":
		return []string{"ANTHROPIC_AUTH_TOKEN"}
	default:
		return nil
	}
}

func ProviderDefaultBaseURL(raw string) string {
	definition, ok := LookupProvider(raw)
	if !ok {
		return ""
	}
	return definition.DefaultBaseURL
}

func ProviderDefaultWireAPI(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "openai_compatible") || strings.EqualFold(strings.TrimSpace(raw), "openai-compatible") {
		return "chat_completions"
	}
	definition, ok := LookupProvider(raw)
	if !ok {
		return "chat_completions"
	}
	return definition.DefaultWireAPI
}

func ProviderAuthMode(raw string) string {
	definition, ok := LookupProvider(raw)
	if !ok {
		return "bearer"
	}
	return definition.AuthMode
}

// ResolveProviderAPIKey resolves only the first non-empty value from the
// provider's documented environment variables. It returns the variable name
// as a diagnostic source, never the secret itself.
func ResolveProviderAPIKey(raw string, lookup func(string) (string, bool)) (value, source string, ok bool) {
	if lookup == nil {
		return "", "", false
	}
	for _, name := range ProviderAPIKeyEnv(raw) {
		if candidate, exists := lookup(name); exists && strings.TrimSpace(candidate) != "" {
			return strings.TrimSpace(candidate), name, true
		}
	}
	return "", "", false
}

// ParseModelReference accepts `provider/model` while preserving slashes in a
// provider-specific model id after the first separator. A bare model keeps the
// supplied default provider.
func ParseModelReference(raw, defaultProvider string) (provider, model string) {
	raw = strings.TrimSpace(raw)
	provider = CanonicalProvider(defaultProvider)
	model = raw
	if index := strings.IndexByte(raw, '/'); index > 0 {
		candidate := CanonicalProvider(raw[:index])
		if _, known := LookupProvider(candidate); known {
			provider, model = candidate, strings.TrimSpace(raw[index+1:])
		}
	}
	return provider, model
}

// ApplyProviderDefaults canonicalizes the provider and fills only omitted
// transport fields. Explicit custom endpoints and wire APIs always win.
func ApplyProviderDefaults(cfg *LLMConfig) {
	if cfg == nil {
		return
	}
	rawProvider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	// Keep the historical spelling visible in config/doctor output while using
	// `openai` as its catalog lookup alias internally.
	if rawProvider != "" && rawProvider != "openai_compatible" {
		cfg.Provider = CanonicalProvider(rawProvider)
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = ProviderDefaultBaseURL(rawProvider)
	}
	if strings.TrimSpace(cfg.WireAPI) == "" {
		cfg.WireAPI = ProviderDefaultWireAPI(rawProvider)
	}
}
