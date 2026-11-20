package server

import (
	"encoding/json"
	"lansu/db"
	"lansu/recon"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReconRegistrationReferencesAndCustomization(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, _, _ := trafficEvidenceServer(t)
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	secret := filepath.Join(dir, "source.env")
	os.WriteFile(python, []byte("fixture"), 0600)
	os.WriteFile(secret, []byte("ASSETX_TOKEN=secret-fixture"), 0600)
	cfg := recon.Config{AssetX: recon.ServiceConfig{Python: python, EnvFile: secret, Enabled: true}, Cehui: recon.ServiceConfig{Python: python, EnvFile: secret, Enabled: true}}
	if err := recon.SaveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	var previous []*db.MCPServer
	for _, row := range mustListMCPForRecon(t, s.m.pg) {
		if row.Name == "assetx" || row.Name == "cehui" {
			previous = append(previous, row)
			s.m.pg.DeleteMCP(row.ID)
		}
	}
	t.Cleanup(func() {
		for _, row := range mustListMCPForRecon(t, s.m.pg) {
			if row.Name == "assetx" || row.Name == "cehui" {
				s.m.pg.DeleteMCP(row.ID)
			}
		}
		for _, row := range previous {
			row.ID = 0
			s.m.pg.SaveMCP(row)
		}
	})
	if err := ConfigureReconSources(s.m.pg, dir, "fixture-lansu", true); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, row := range mustListMCPForRecon(t, s.m.pg) {
		if row.Name != "assetx" && row.Name != "cehui" {
			continue
		}
		count++
		if !row.Enabled || row.Transport != "stdio" || row.Command != "fixture-lansu" {
			t.Fatal("source not enabled as stdio")
		}
		var env map[string]string
		json.Unmarshal(row.Env, &env)
		if env["LANSU_MCP_ENV_FILE"] != secret || string(row.Env) == "" {
			t.Fatal("secret reference missing")
		}
		if strings.Contains(string(row.Env), "secret-fixture") {
			t.Fatal("credential copied")
		}
		env["LANSU_MCP_ENV_FILE"] = secret + ".custom"
		row.Env, _ = json.Marshal(env)
		row.Enabled = false
		s.m.pg.SaveMCP(row)
	}
	if count != 2 {
		t.Fatal("two selected sources not registered")
	}
	if err := ConfigureReconSources(s.m.pg, dir, "updated-lansu", false); err != nil {
		t.Fatal(err)
	}
	for _, row := range mustListMCPForRecon(t, s.m.pg) {
		if row.Name == "assetx" || row.Name == "cehui" {
			if row.Enabled || row.Command != "updated-lansu" {
				t.Fatal("restart resurrected disabled source or failed to update managed binary")
			}
			if jsonStrMap(row.Env)["LANSU_MCP_ENV_FILE"] != secret+".custom" {
				t.Fatal("restart overwrote the user's environment reference")
			}
		}
	}
	worker, _ := s.m.pg.GetAgentByKey("worker")
	names, _ := s.m.pg.AgentSkillNames(worker.ID)
	found := false
	for _, name := range names {
		if name == "asset-intelligence" {
			found = true
		}
	}
	if !found {
		t.Fatal("worker cannot load selected intelligence skill")
	}
}
func mustListMCPForRecon(t *testing.T, pg *db.DB) []*db.MCPServer {
	t.Helper()
	rows, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}
