package embedded

import (
	"context"
	"errors"
	"strings"

	"xbai/config"
	"xbai/llm"
)

type VisionImage = llm.VisionImage
type VisionImageInfo = llm.VisionImageInfo

type VisionOptions struct {
	Config, Workspace, Provider, WireAPI, Model, BaseURL, APIKey string
	Question                                                     string
	TimeoutSeconds                                               int
	Images                                                       []VisionImage
	// ExplicitRoute isolates an independently configured vision credential from
	// the regular agent config and environment.
	ExplicitRoute bool
}

func InspectImage(data []byte) (VisionImageInfo, error) { return llm.InspectVisionImage(data) }

func AnalyzeImages(ctx context.Context, opts VisionOptions) (string, error) {
	var cfg config.LLMConfig
	providerChanged := false
	if !opts.ExplicitRoute {
		loaded, err := config.Load(config.Options{ProjectDir: opts.Workspace, ConfigPath: opts.Config})
		if err != nil {
			return "", errors.New("读取视觉模型配置失败，请检查模型配置")
		}
		cfg = loaded.LLM
		newProvider := config.CanonicalProvider(opts.Provider)
		changedProvider := newProvider != "" && newProvider != config.CanonicalProvider(cfg.Provider)
		providerChanged = changedProvider
		changedURL := opts.BaseURL != "" && strings.TrimRight(opts.BaseURL, "/") != strings.TrimRight(cfg.BaseURL, "/")
		if (changedProvider || changedURL) && opts.APIKey == "" && (cfg.APIKey != "" || cfg.AuthToken != "") {
			return "", errors.New("视觉路由与主配置不同，须显式提供对应密钥或配置独立视觉模型")
		}
	}
	if opts.Provider != "" {
		cfg.Provider = opts.Provider
	}
	if opts.WireAPI != "" {
		cfg.WireAPI = opts.WireAPI
	} else if opts.ExplicitRoute || providerChanged {
		cfg.WireAPI = config.ProviderDefaultWireAPI(cfg.Provider)
	}
	if opts.Model != "" {
		cfg.Model = opts.Model
	}
	if opts.BaseURL != "" {
		cfg.BaseURL = opts.BaseURL
	}
	if opts.APIKey != "" {
		cfg.APIKey = opts.APIKey
		cfg.AuthToken = ""
	}
	if opts.TimeoutSeconds > 0 {
		cfg.TimeoutSeconds = opts.TimeoutSeconds
	}
	return llm.AnalyzeVision(ctx, cfg, opts.Question, opts.Images)
}
