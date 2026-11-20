package server

import (
	"encoding/json"
	"testing"

	"lansu/db"
)

func TestManagedAPITestDoesNotAdvertiseHostInterpreters(t *testing.T) {
	env, _ := json.Marshal(map[string]string{
		"LANSU_APITEST_MANAGED": "1", "LANSU_APITEST_HOST_EXECUTION": "disabled",
		"LANSU_APITEST_ALLOWED_TOOLS": `["executeWorkflow","executeServiceChange","httpRaw","batchExecuteTools"]`,
	})
	row := &db.MCPServer{Name: "apitest", Env: env}
	for _, name := range []string{"executeWorkflow", "executeServiceChange"} {
		if apiTestToolVisible(row, "mcp__apitest__"+name) {
			t.Fatalf("host interpreter remained visible: %s", name)
		}
	}
	for _, name := range []string{"httpRaw", "batchExecuteTools"} {
		if !apiTestToolVisible(row, "mcp__apitest__"+name) {
			t.Fatalf("structured tool was unnecessarily removed: %s", name)
		}
	}
}
