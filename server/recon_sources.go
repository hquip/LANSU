package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/db"
	"lansu/recon"
	"os"
	"path/filepath"
	"time"
	"xbai/mcp"
)

// ConfigureReconSources registers source-backed stdio services without starting
// the task engine. Secrets remain in the user's referenced environment files.
func ConfigureReconSources(pg *db.DB, dataDir, executable string, force bool) error {
	cfg, err := recon.LoadConfig(dataDir)
	if err != nil {
		return err
	}
	existing, err := pg.ListMCP()
	if err != nil {
		return err
	}
	byName := map[string]*db.MCPServer{}
	for _, entry := range existing {
		byName[entry.Name] = entry
	}
	for _, spec := range []struct {
		name string
		cfg  recon.ServiceConfig
	}{{"assetx", cfg.AssetX}, {"cehui", cfg.Cehui}} {
		if spec.cfg.Python == "" || spec.cfg.EnvFile == "" {
			continue
		}
		row := byName[spec.name]
		created := row == nil
		if created {
			row = &db.MCPServer{Name: spec.name}
		} else {
			managed := jsonStrMap(row.Env)["LANSU_RECON_MANAGED"] == "1"
			if !managed && !force {
				continue
			}
			if force {
				backup, _ := json.MarshalIndent(row, "", "  ")
				dir := filepath.Join(dataDir, "runtime", "recon")
				if err = os.MkdirAll(dir, 0700); err != nil {
					return err
				}
				path := filepath.Join(dir, fmt.Sprintf("previous-%s-%d.json", spec.name, time.Now().UnixNano()))
				if err = os.WriteFile(path, backup, 0600); err != nil {
					return err
				}
			}
		}
		args, _ := json.Marshal([]string{"-recon-mcp=" + spec.name, "-data=" + dataDir})
		environment := jsonStrMap(row.Env)
		if environment == nil {
			environment = map[string]string{}
		}
		environment["LANSU_RECON_MANAGED"] = "1"
		if created || force || environment["LANSU_MCP_ENV_FILE"] == "" {
			environment["LANSU_MCP_ENV_FILE"] = spec.cfg.EnvFile
		}
		env, _ := json.Marshal(environment)
		row.Transport = "stdio"
		row.Command = executable
		row.Args = args
		row.Env = env
		row.URL = ""
		if created || force {
			row.Enabled = spec.cfg.Enabled
		} else {
			row.Enabled = row.Enabled && spec.cfg.Enabled
		}
		id, err := pg.SaveMCP(row)
		if err != nil {
			return err
		}
		for _, key := range []string{"worker", "pentest", "planner", "mainagent"} {
			if force {
				agent, err := pg.GetAgentByKey(key)
				if err != nil {
					return err
				}
				if agent == nil {
					continue
				}
				if err = pg.ToggleVisibility(agent.ID, "mcp", id, true); err != nil {
					return err
				}
				if err = pg.ToggleSkillVisibility(agent.ID, "asset-intelligence", true); err != nil {
					return err
				}
			} else {
				if _, err = pg.Exec("INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) SELECT id,'mcp',$2,true FROM agents WHERE key=$1 ON CONFLICT DO NOTHING", key, id); err != nil {
					return err
				}
				if _, err = pg.Exec("INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) SELECT id,'asset-intelligence',true FROM agents WHERE key=$1 ON CONFLICT DO NOTHING", key); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type ReconProbe struct {
	Name              string
	Connected         bool
	ToolCount         int
	AccountCheck      string
	ConfiguredEngines []string
	Error             string
}

// ProbeReconSources performs only initialize/tools/list and read-only status.
// No domain search, provider fan-out, target scan or account-credit check runs.
func ProbeReconSources(ctx context.Context, dataDir, executable string, accounts bool, cache *db.DB) ([]ReconProbe, error) {
	cfg, err := recon.LoadConfig(dataDir)
	if err != nil {
		return nil, err
	}
	out := []ReconProbe{}
	for _, spec := range []struct {
		name string
		cfg  recon.ServiceConfig
	}{{"assetx", cfg.AssetX}, {"cehui", cfg.Cehui}} {
		probe := ReconProbe{Name: spec.name}
		if !spec.cfg.Enabled {
			probe.Error = "source disabled"
			out = append(out, probe)
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		client := mcp.NewStdio(executable, []string{"-recon-mcp=" + spec.name, "-data=" + dataDir}, nil, mcp.WithClientInfo("LANSU", "recon"))
		if err = client.Connect(callCtx); err != nil {
			probe.Error = "MCP initialize failed"
			client.Close()
			cancel()
			out = append(out, probe)
			continue
		}
		definitions, e := client.ListTools(callCtx)
		if e != nil {
			probe.Error = "MCP tools/list failed"
		} else {
			probe.Connected = true
			probe.ToolCount = len(definitions)
			if cache != nil {
				rows, e := cache.ListMCP()
				if e != nil {
					client.Close()
					cancel()
					return nil, e
				}
				for _, row := range rows {
					if row.Name == spec.name {
						entries := []db.MCPTool{}
						for _, definition := range definitions {
							entries = append(entries, db.MCPTool{Name: "mcp__" + spec.name + "__" + definition.Name, Description: definition.Description})
						}
						if e = cache.SaveMCPTools(row.ID, entries); e != nil {
							client.Close()
							cancel()
							return nil, e
						}
						break
					}
				}
			}
		}
		if accounts && probe.Connected {
			name := "assetx_me"
			if spec.name == "cehui" {
				name = "list_engines"
			}
			result, e := client.CallTool(callCtx, name, map[string]any{})
			if e != nil || result == nil || result.IsError {
				probe.AccountCheck = "failed"
			} else {
				probe.AccountCheck = "ok"
				if spec.name == "cehui" {
					var data struct {
						Engines []struct {
							Name       string
							Configured bool
						}
					}
					if json.Unmarshal([]byte(result.Text()), &data) == nil {
						for _, engine := range data.Engines {
							if engine.Configured {
								probe.ConfiguredEngines = append(probe.ConfiguredEngines, engine.Name)
							}
						}
					}
				}
			}
		}
		client.Close()
		cancel()
		out = append(out, probe)
	}
	return out, nil
}
