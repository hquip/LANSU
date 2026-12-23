package server

import (
	"context"
	"encoding/json"
	"errors"
	"lansu/agent"
	"lansu/apitest"
	"lansu/db"
	"lansu/llmrec"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"xbai/mcp"
)

var apiCoreTools = map[string]bool{
	"executionSurfaceInventory": true, "safeExecProbePlan": true, "sqliAutoProbe": true, "sqliProvePoc": true, "fuzzApiEndpoints": true, "authMatrixTest": true, "idorProbe": true, "httpRaw": true, "jwtDecode": true, "codec": true, "diffResponses": true, "extractSecrets": true, "graphqlIntrospect": true, "probeEndpoints": true, "executeWorkflow": true, "batchExecuteTools": true, "recordServiceChange": true, "executeServiceChange": true, "updateServiceChange": true,
	"websocket_connect": true, "websocket_send": true, "websocket_receive": true, "websocket_list": true, "websocket_close": true, "websocket_status": true,
	// item #1 新增的防御回归/证据校验工具（item #8 接线启用）。
	"businessStateModel": true, "validateBusinessTransition": true, "auditAuthFlowPolicy": true, "validateAuthBoundary": true, "auditParserControls": true, "validateParserRegression": true, "validateClientRegression": true,
}

// specialistAPITools 把 item #1 新增的目录工具按漏洞域绑定给最小权限攻击专职角色。
var specialistAPITools = map[string][]string{
	"businessStateModel":         {"auth_logic_tester"},
	"validateBusinessTransition": {"auth_logic_tester"},
	"auditAuthFlowPolicy":        {"auth_logic_tester"},
	"validateAuthBoundary":       {"auth_logic_tester"},
	"auditParserControls":        {"injection_tester"},
	"validateParserRegression":   {"injection_tester"},
	"validateClientRegression":   {"client_xss_tester"},
}

func ProbeAPITest(ctx context.Context, dataDir, executable string) ([]mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	client := mcp.NewStdio(executable, []string{"-apitest-mcp", "-data=" + dataDir}, nil, mcp.WithClientInfo("LANSU", "apitest-probe"))
	defer client.Close()
	if err := client.Connect(ctx); err != nil {
		return nil, err
	}
	return client.ListTools(ctx)
}
func ConfigureAPITest(pg *db.DB, dataDir, executable string) error {
	_, err := apitest.LoadConfig(dataDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	definitions, err := apitest.Catalog()
	if err != nil {
		return err
	}
	var row *db.MCPServer
	existing, err := pg.ListMCP()
	if err != nil {
		return err
	}
	for _, entry := range existing {
		if entry.Name == "apitest" {
			row = entry
			break
		}
	}
	fresh := row == nil
	if fresh {
		row = &db.MCPServer{Name: "apitest", Enabled: true}
	} else if jsonStrMap(row.Env)["LANSU_APITEST_MANAGED"] != "1" {
		body, _ := json.MarshalIndent(row, "", "  ")
		backup := filepath.Join(dataDir, "runtime", "apitest", "previous-"+strconv.FormatInt(time.Now().UnixNano(), 10)+".json")
		if err = os.WriteFile(backup, body, 0600); err != nil {
			return err
		}
	}
	env := jsonStrMap(row.Env)
	if env == nil {
		env = map[string]string{}
	}
	env["LANSU_APITEST_MANAGED"] = "1"
	env["LANSU_APITEST_DATA_DIR"] = dataDir
	row.Env, _ = json.Marshal(env)
	row.Command = executable
	row.Transport = "stdio"
	row.URL = ""
	row.Args, _ = json.Marshal([]string{"-apitest-mcp", "-data=" + dataDir})
	id, err := pg.SaveMCP(row)
	if err != nil {
		return err
	}
	cached := []db.MCPTool{}
	for _, definition := range definitions {
		agents := json.RawMessage("[]")
		roles := []string{}
		if apiCoreTools[definition.Name] {
			roles = append(roles, "worker", "pentest")
		}
		roles = append(roles, specialistAPITools[definition.Name]...)
		if len(roles) > 0 {
			if b, mErr := json.Marshal(roles); mErr == nil {
				agents = json.RawMessage(b)
			}
		}
		key := "mcp__apitest__" + definition.Name
		if err = pg.SeedTool(key, definition.Description, definition.InputSchema, agents); err != nil {
			return err
		}
		cached = append(cached, db.MCPTool{Name: key, Description: definition.Description, Schema: definition.InputSchema})
	}
	if err = pg.SaveMCPTools(id, cached); err != nil {
		return err
	}
	// item #8：apitest MCP 可见性与其耦合技能按角色启用。通用执行者保留全量
	// api-testing；三个攻击专职角色各自只获得本域技能（含 item #1 新增剧本）。
	roleSkills := map[string][]string{
		"worker":            {"api-testing"},
		"pentest":           {"api-testing"},
		"auth_logic_tester": {"api-testing", "business-logic-testing", "auth-session-testing"},
		"injection_tester":  {"api-testing", "server-parser-testing"},
		"client_xss_tester": {"client-security-testing"},
	}
	for _, role := range []string{"worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester"} {
		if _, err = pg.Exec("INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) SELECT id,'mcp',$2,true FROM agents WHERE key=$1 ON CONFLICT DO NOTHING", role, id); err != nil {
			return err
		}
		for _, skillName := range roleSkills[role] {
			if _, err = pg.Exec("INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) SELECT id,$2,true FROM agents WHERE key=$1 ON CONFLICT DO NOTHING", role, skillName); err != nil {
				return err
			}
		}
	}
	return nil
}
func prepareAPITestContext(ctx context.Context, pg *db.DB, row *db.MCPServer, agentKey string) (*db.MCPServer, error) {
	env := jsonStrMap(row.Env)
	if row.Name != "apitest" || env["LANSU_APITEST_MANAGED"] != "1" {
		return row, nil
	}
	copied := *row
	dataDir := env["LANSU_APITEST_DATA_DIR"]
	if !filepath.IsAbs(dataDir) {
		return nil, errors.New("APITest data directory must be absolute")
	}
	info := agent.RunInfoFrom(ctx)
	taskID := info.TaskID
	if taskID <= 0 {
		taskID, _ = strconv.ParseInt(llmrec.TaskIDFrom(ctx), 10, 64)
	}
	delete(env, "LANSU_APITEST_TASK_ID")
	delete(env, "LANSU_APITEST_SESSION_ID")
	if taskID > 0 {
		task, err := pg.GetTask(taskID)
		if err != nil || task == nil {
			return nil, errors.New("APITest task unavailable")
		}
		env["LANSU_APITEST_TASK_ID"] = strconv.FormatInt(taskID, 10)
		env["LANSU_APITEST_TASK_ROOT"] = filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10))
	} else if safeChatID.MatchString(info.SessionID) {
		env["LANSU_APITEST_SESSION_ID"] = info.SessionID
		env["LANSU_APITEST_TASK_ROOT"] = filepath.Join(dataDir, "sessions", info.SessionID)
	} else {
		return nil, errors.New("APITest requires a task or session context")
	}
	allowed := []string{}
	rows, err := pg.ListTools()
	if err != nil {
		return nil, err
	}
	for _, tool := range rows {
		if tool.Enabled && contains(tool.Agents, agentKey) && strings.HasPrefix(tool.Key, "mcp__apitest__") {
			allowed = append(allowed, strings.TrimPrefix(tool.Key, "mcp__apitest__"))
		}
	}
	if restriction, exists := env["LANSU_APITEST_ALLOWED_TOOLS"]; exists {
		var configured []string
		if json.Unmarshal([]byte(restriction), &configured) != nil {
			return nil, errors.New("invalid configured APITest allowlist")
		}
		subset := map[string]bool{}
		for _, name := range configured {
			subset[name] = true
		}
		effective := []string{}
		for _, name := range allowed {
			if subset[name] {
				effective = append(effective, name)
			}
		}
		allowed = effective
	}
	raw, _ := json.Marshal(allowed)
	env["LANSU_APITEST_ALLOWED_TOOLS"] = string(raw)
	// A managed agent must not use APITest's persistent Python interpreter as a
	// second host shell. Structured HTTP/analysis tools remain available; local
	// scripts belong in the session's OS sandbox.
	env["LANSU_APITEST_HOST_EXECUTION"] = "disabled"
	copied.Env, _ = json.Marshal(env)
	return &copied, nil
}
func apiTestToolVisible(row *db.MCPServer, qualified string) bool {
	env := jsonStrMap(row.Env)
	if row.Name != "apitest" || env["LANSU_APITEST_MANAGED"] != "1" {
		return true
	}
	if env["LANSU_APITEST_HOST_EXECUTION"] == "disabled" &&
		(qualified == "mcp__apitest__executeWorkflow" || qualified == "mcp__apitest__executeServiceChange") {
		return false
	}
	var allowed []string
	if json.Unmarshal([]byte(env["LANSU_APITEST_ALLOWED_TOOLS"]), &allowed) != nil {
		return false
	}
	for _, name := range allowed {
		if qualified == "mcp__apitest__"+name {
			return true
		}
	}
	return false
}
