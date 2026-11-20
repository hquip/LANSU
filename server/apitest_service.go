package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"lansu/apitest"
	"lansu/db"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func RunResearchServiceRecord(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	taskID, err := strconv.ParseInt(os.Getenv("LANSU_APITEST_TASK_ID"), 10, 64)
	if err != nil || taskID <= 0 {
		return errors.New("task context required")
	}
	dataDir, err = filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if !apitest.SamePath(os.Getenv("LANSU_APITEST_TASK_ROOT"), filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10))) {
		return errors.New("task root mismatch")
	}
	var request struct {
		Action string
		Args   struct {
			ChangeID string `json:"changeId"`
			Change   map[string]any
			Patch    map[string]any
		}
	}
	if json.NewDecoder(io.LimitReader(input, 1<<20)).Decode(&request) != nil {
		return errors.New("invalid journal input")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		return errors.New("database configuration unavailable")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		return errors.New("database unavailable")
	}
	defer pg.Close()
	value, err := ApplyNativeServiceRecord(ctx, pg, taskID, request.Action, request.Args.ChangeID, request.Args.Change, request.Args.Patch)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(value)
}
func ApplyNativeServiceRecord(ctx context.Context, pg *db.DB, taskID int64, action, key string, change, patch map[string]any) (db.ResearchItem, error) {
	var empty db.ResearchItem
	if action != "record" && action != "begin" && action != "update" {
		return empty, errors.New("unknown journal action")
	}
	text := func(object map[string]any, key string) string {
		value, _ := object[key].(string)
		return strings.TrimSpace(value)
	}
	if key == "" {
		key = text(change, "change_id")
	}
	if key == "" {
		return empty, errors.New("stable change_id is required")
	}
	var item db.ResearchItem
	if len(change) > 0 {
		if action == "update" {
			return empty, errors.New("update must reference an existing change")
		}
		billing, _ := change["billing"].(map[string]any)
		cleanup, _ := change["cleanup"].(map[string]any)
		for _, field := range []string{"service", "account", "resource", "action", "before_state"} {
			if text(change, field) == "" {
				return empty, fmt.Errorf("service plan requires %s", field)
			}
		}
		if text(billing, "mode") == "" || text(cleanup, "verification") == "" {
			return empty, errors.New("billing and cleanup verification must be declared")
		}
		steps, _ := cleanup["steps"].([]any)
		if len(steps) == 0 {
			return empty, errors.New("cleanup steps required")
		}
		serialized, _ := json.Marshal(billing)
		recovery, _ := json.Marshal(cleanup)
		payload := db.ResearchPayload{Title: text(change, "service"), State: "planned", Action: text(change, "action"), Destination: text(change, "service") + "/" + text(change, "resource") + " identity:" + text(change, "account"), SideEffect: "declared billing=" + string(serialized) + "; before=" + text(change, "before_state"), RollbackPlan: string(recovery)}
		var err error
		item, err = pg.SaveResearchItem(ctx, taskID, "service_change", key, 0, payload)
		if err != nil {
			return empty, err
		}
	} else {
		var id int64
		if err := pg.QueryRowContext(ctx, "SELECT id FROM research_items WHERE task_id=$1 AND kind='service_change' AND item_key=$2", taskID, key).Scan(&id); err != nil {
			return empty, err
		}
		var err error
		item, err = pg.ResearchItem(ctx, taskID, id)
		if err != nil {
			return empty, err
		}
	}
	switch action {
	case "record":
		return item, nil
	case "begin":
		if item.Payload.State != "planned" {
			return empty, errors.New("change already submitted or outcome unknown; automatic replay is forbidden")
		}
		item.Payload.State = "unknown"
		item.Payload.Observed = "Submitted intent recorded before dispatch. Business result is unknown."
	case "update":
		allowed := map[string]bool{"operation_status": true, "observed": true, "command_ids": true, "cleanup": true, "billing": true, "result_refs": true, "notes": true, "updated_at": true}
		for field := range patch {
			if !allowed[field] {
				return empty, errors.New("service identity/plan fields are immutable")
			}
		}
		state := text(patch, "operation_status")
		if cleanup, ok := patch["cleanup"].(map[string]any); ok && text(cleanup, "status") == "closed" {
			if text(cleanup, "remaining_billing") != "no" {
				return empty, errors.New("closed cleanup must account for remaining billing")
			}
			state = "closed"
		}
		if state == "closed" {
			cleanup, ok := patch["cleanup"].(map[string]any)
			if !ok || text(cleanup, "status") != "closed" || text(cleanup, "remaining_billing") != "no" {
				return empty, errors.New("closed requires verified cleanup and remaining billing accounted for")
			}
			item.Payload.CleanupStatus = "closed"
			item.Payload.RemainingBilling = "no"
		}
		switch state {
		case "active", "applied":
			item.Payload.State = "applied"
		case "restored", "closed":
			item.Payload.State = state
		case "unknown", "failed", "blocked":
			item.Payload.State = "unknown"
		case "":
		default:
			return empty, errors.New("unsupported service observation state")
		}
		if commands, ok := patch["command_ids"].([]any); ok {
			item.Payload.CommandIDs = nil
			for _, raw := range commands {
				switch value := raw.(type) {
				case float64:
					if value != float64(int64(value)) {
						return empty, errors.New("invalid command ID")
					}
					item.Payload.CommandIDs = append(item.Payload.CommandIDs, int64(value))
				case json.Number:
					id, err := value.Int64()
					if err != nil {
						return empty, err
					}
					item.Payload.CommandIDs = append(item.Payload.CommandIDs, id)
				}
			}
		}
		snapshot, _ := json.Marshal(patch)
		item.Payload.Observed = string(snapshot)
	default:
		return empty, errors.New("unknown journal action")
	}
	return pg.SaveResearchItem(ctx, taskID, "service_change", key, item.Version, item.Payload)
}
