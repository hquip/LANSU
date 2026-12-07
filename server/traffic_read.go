package server

import (
	"encoding/json"
	"log"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

// Upgrade only the new paging parameters. Binding, enabled state and existing
// parameter descriptions/defaults stay owned by the administrator.
func upgradeTrafficReadTool(pg *db.DB, definition actool.Tool) {
	current, err := pg.GetTool("traffic_get")
	if err != nil || current == nil || !current.System {
		return
	}
	var schema map[string]any
	if err = json.Unmarshal(current.Schema, &schema); err != nil {
		log.Printf("[traffic] read schema: %v", err)
		return
	}
	properties, _ := schema["properties"].(map[string]any)
	if properties == nil {
		properties = map[string]any{}
		schema["properties"] = properties
	}
	defaults := definition.Spec().Parameters["properties"].(map[string]any)
	changed := false
	for _, key := range []string{"part", "offset", "length"} {
		if _, exists := properties[key]; !exists {
			properties[key], changed = defaults[key], true
		}
	}
	// Remove rigid schema-level maximum on length so an oversized length in a
	// parallel traffic_get batch clamps gracefully instead of rejecting the
	// entire batch before execution.
	if lengthProp, ok := properties["length"].(map[string]any); ok {
		if _, hasMax := lengthProp["maximum"]; hasMax {
			delete(lengthProp, "maximum")
			changed = true
		}
	}
	if !changed {
		return
	}
	description := current.Description
	const previous = "按 id 取一条已抓流量的请求/响应原文（过大会截断）。配合 traffic_search 用，避免重复 curl。"
	if description == previous || strings.TrimSpace(description) == "" {
		description = definition.Spec().Description
	} else {
		description += "\n" + definition.Spec().Description
	}
	raw, err := json.Marshal(schema)
	if err == nil {
		bindings, marshalErr := json.Marshal(current.Agents)
		if marshalErr != nil {
			log.Printf("[traffic] read bindings: %v", marshalErr)
			return
		}
		err = pg.UpdateTool(current.Key, description, raw, bindings, current.Enabled)
	}
	if err != nil {
		log.Printf("[traffic] upgrade paged read: %v", err)
	}
}
