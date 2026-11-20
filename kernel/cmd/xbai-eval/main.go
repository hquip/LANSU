package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"xbai/config"
	"xbai/evaluation"
)

func main() {
	live := flag.Bool("live", false, "explicitly use the configured real model; may consume provider credits")
	check := flag.Bool("check", false, "show model readiness without exposing credentials or calling the model")
	cfgPath := flag.String("config", "", "trusted model config for live mode")
	claudePath := flag.String("claude-config", "", "read model connection fields from existing Claude settings JSON")
	output := flag.String("output", "eval-report.json", "JSON report path")
	backend := flag.String("context-backend", "summary", "summary or adaptive archived context")
	suite := flag.String("suite", "core", "core, security, history or all")
	keep := flag.Bool("keep-artifacts", false, "retain generated fixtures and private traces for inspection")
	flag.Parse()
	var cfg config.LLMConfig
	if *live || *check {
		if *claudePath != "" {
			if *cfgPath != "" {
				fmt.Fprintln(os.Stderr, "choose --config or --claude-config")
				os.Exit(1)
			}
			var err error
			cfg, err = config.LoadClaudeSettings(*claudePath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		} else {
			loaded, err := config.Load(config.Options{ConfigPath: *cfgPath})
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			cfg = loaded.LLM
		}
	}
	if *check {
		u, _ := url.Parse(cfg.BaseURL)
		origin := ""
		if u != nil {
			origin = u.Scheme + "://" + u.Host
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"enabled": cfg.Enabled, "provider": cfg.Provider, "model": cfg.Model, "endpoint_origin": origin, "credential_present": cfg.APIKey != "" || cfg.AuthToken != ""})
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	report, err := evaluation.Run(ctx, evaluation.Options{LLM: cfg, Live: *live, Backend: *backend, Suite: *suite, KeepArtifacts: *keep})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err == nil {
		err = os.WriteFile(*output, b, 0600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("mode=%s completion=%.0f%% model_calls=%d tokens=%d manual=%d report=%s\n", report.Mode, report.CompletionRate*100, report.ModelCalls, report.Tokens, report.ManualInterventions, *output)
	if report.CompletionRate < 1 {
		os.Exit(2)
	}
}
