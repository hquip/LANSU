package server

import (
	"context"
	"encoding/json"
	"errors"
)

// A controller that keeps polling still makes bounded delivery progress. One
// page is returned per call; no payload is acknowledged without being returned.
func (s *Server) collectReadyControllerDelivery(ctx context.Context, owner int64, snapshot controllerUpdateSnapshot) (map[string]any, error) {
	if len(snapshot.ReadyStepIDs) > 0 {
		step, e := s.m.pg.TaskStep(ctx, snapshot.ReadyStepIDs[0])
		if e != nil || step == nil || step.ControllerID != owner {
			return nil, errors.New("流程交付归属不可用")
		}
		offset, e := s.m.pg.TaskStepReadOffset(ctx, step.ID, false)
		if e != nil {
			return nil, e
		}
		value, e := s.taskStepResponse(ctx, step, true, false, offset, 8192)
		if e != nil {
			return nil, e
		}
		var result map[string]any
		if json.Unmarshal([]byte(value.Output), &result) != nil {
			return nil, errors.New("流程交付编码失败")
		}
		return map[string]any{"kind": "task_step", "id": step.ID, "is_error": value.IsError, "result": result}, nil
	}
	ready := snapshot.readyResults()
	if len(ready) == 0 {
		return nil, nil
	}
	id := ready[0]
	args, _ := json.Marshal(map[string]any{"delegation_id": id})
	value, e := s.readAgentResultTool(ctx, args, false)
	if e != nil {
		return nil, e
	}
	var result any
	if json.Unmarshal([]byte(value.Output), &result) != nil {
		result = map[string]any{"error": value.Output}
	}
	return map[string]any{"kind": "delegation", "id": id, "is_error": value.IsError, "result": result}, nil
}
