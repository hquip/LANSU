package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"xbai/llm"
)

// Explicit preflight performs a small model reply and MCP tools/list only.
// Polling status never launches processes, model calls or target requests.
func (s *Server) startWorkflowPreflight() bool {
	if !s.workflowProbeRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer s.workflowProbeRunning.Store(false)
		ctx, cancel := context.WithTimeout(s.ctx, 120*time.Second)
		defer cancel()
		jobs := map[string]func(context.Context) (int, error){}
		for _, role := range []string{"pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "asset_mapper", "js_analyst", "component_analyst", "retester", "reporter", "review_assistant"} {
			cfg, ok := s.workflowModel(role)
			if !ok {
				continue
			}
			jobs[workflowProbeKey("model", cfg)] = func(ctx context.Context) (int, error) {
				prov, err := cfg.NewProvider()
				if err != nil {
					return 0, err
				}
				message, _, _, err := prov.Complete(ctx, llm.CompletionRequest{System: []string{"Connectivity check. Reply only OK."}, Messages: []llm.ChatMessage{llm.UserText("OK")}, MaxTokens: 64, Thinking: "disabled"})
				if err == nil && message.Text() == "" {
					err = fmt.Errorf("empty probe response")
				}
				return 0, err
			}
		}
		servers, _ := s.m.pg.ListMCP()
		wanted := map[int64]bool{}
		for _, cap := range s.taskWorkflowCapabilities() {
			for _, item := range cap["mcps"].([]map[string]any) {
				wanted[item["id"].(int64)] = true
			}
		}
		for _, m := range servers {
			if m.Enabled && wanted[m.ID] {
				jobs[workflowMCPKey(m)] = func(ctx context.Context) (int, error) {
					cl, err := connectMCP(ctx, m)
					if err != nil {
						return 0, err
					}
					defer cl.Close()
					ts, err := cl.Tools(ctx)
					return len(ts), err
				}
			}
		}
		var wg sync.WaitGroup
		slots := make(chan struct{}, 3)
		for key, job := range jobs {
			checking, _ := json.Marshal(workflowProbe{State: "checking", CheckedAt: time.Now().UTC()})
			_ = s.m.pg.SetSetting(key, string(checking))
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-slots }()
				probeCtx, done := context.WithTimeout(ctx, 30*time.Second)
				defer done()
				started := time.Now()
				count, err := job(probeCtx)
				value := workflowProbe{State: "ready", CheckedAt: time.Now().UTC(), DurationMS: time.Since(started).Milliseconds(), ToolCount: count}
				if err != nil {
					value.State = "failed"
					value.Reason = "调用失败或超时，请检查模型/工具服务、凭据及依赖"
				}
				body, _ := json.Marshal(value)
				_ = s.m.pg.SetSetting(key, string(body))
			}()
		}
		wg.Wait()
	}()
	return true
}
