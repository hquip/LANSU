package server

import (
	"encoding/json"
	"fmt"
	"lansu/agent"
	"lansu/claudesdk"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveJSAnalysisValidatedDelivery(t *testing.T) {
	project := liveAcceptanceRoot(t)
	for _, executor := range []string{"native", "claude_sdk"} {
		t.Run(executor, func(t *testing.T) {
			started := time.Now()
			s, job, _, executorCtx, _, _ := jsAnalysisJobFixture(t, false, func(s *Server) {
				s.skillDir = filepath.Join(project, "skills")
				profile := liveProfile(t)
				profile.Name = "js-acceptance-" + executor
				id, e := s.m.pg.SaveProfile(&profile)
				if e != nil {
					t.Fatal("isolated model profile unavailable")
				}
				if e = s.m.pg.SetActiveProfile(id); e != nil {
					t.Fatal(e)
				}
				var runtime json.RawMessage
				liveSourceAPI(t, "/agent-runtime/settings", &runtime)
				if e = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime)); e != nil {
					t.Fatal(e)
				}
				role, e := s.m.pg.GetAgentByKey("js_analyst")
				if e != nil {
					t.Fatal(e)
				}
				_, e = s.m.pg.SavePrompt(role.ID, agent.BuiltinPromptSeeds()["js_analyst"], "JS analysis candidate", "isolated acceptance")
				if e != nil {
					t.Fatal(e)
				}
				_ = s.m.pg.SetAgentExecutor("js_analyst", executor)
				_ = s.m.pg.SetAgentRunSeconds("js_analyst", 180)
				_ = s.m.pg.SetAgentMaxTurns("js_analyst", 36)
				_ = s.m.pg.SetAgentSkillVisibility(role.ID, []string{"js-analysis"})
				_ = s.m.pg.SetAgentVisibilityKind(role.ID, "mcp", nil)
				if executor == "claude_sdk" {
					cfg, e := claudesdk.LoadConfig(filepath.Join(project, "data"))
					if e != nil {
						t.Fatal("installed SDK unavailable")
					}
					path := claudesdk.ConfigPath(s.m.dir)
					if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
						t.Fatal(e)
					}
					encoded, _ := json.Marshal(cfg)
					if e = os.WriteFile(path, encoded, 0600); e != nil {
						t.Fatal(e)
					}
				}
				wireAgentAugment(s.m.pg, s.skillDir, s.hostTools, s)
				cfg, ok := s.loadLLMConfig()
				if !ok {
					t.Fatal("isolated model config unavailable")
				}
				if e = s.applyLLM(cfg); e != nil {
					t.Fatal("isolated provider initialization failed")
				}
			})
			<-s.delegationSlots
			deadline := time.Now().Add(200 * time.Second)
			for time.Now().Before(deadline) {
				stored, e := s.m.pg.AgentDelegation(job.ID)
				if e != nil {
					t.Fatal(e)
				}
				job = stored
				if job.State != "queued" && job.State != "running" {
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
			if job.State != "completed" {
				t.Fatalf("real JS %s did not deliver: state=%s reason=%s", executor, job.State, job.Error)
			}
			root := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ParentConversationID), "delegations")
			body, e := os.ReadFile(filepath.Join(root, fmt.Sprint(job.ID), "js-analysis.json"))
			if e != nil {
				t.Fatal(e)
			}
			if !strings.Contains(string(body), "computed_coverage") {
				t.Fatal("real output bypassed validation")
			}
			var calls int
			if e = s.m.pg.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='tool_use' AND tool='inspect_js_material'`, job.ChildConversationID).Scan(&calls); e != nil || calls == 0 {
				t.Fatal("real agent did not use bounded inspector", e)
			}
			if _, e = executorTool(t, s, "get_task_analysis_result", executorCtx, map[string]any{"delegation_id": job.ID}); e != nil {
				t.Fatal(e)
			}
			if e = s.m.pg.DeliverAgentDelegation(job.ID); e != nil {
				t.Fatal(e)
			}
			stored, _ := s.m.pg.AgentDelegation(job.ID)
			if !stored.Delivered || !stored.ExecutorCollected {
				t.Fatal("real delivery missed a receipt")
			}
			liveArtifact(t, "js-contract-"+executor+".json", map[string]any{"passed": true, "executor": executor, "elapsed_seconds": time.Since(started).Seconds(), "inspector_calls": calls, "strict_delivery": true, "dual_collection": true})
		})
	}
}
