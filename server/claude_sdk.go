package server

import (
	"fmt"
	"lansu/claudesdk"
)

func (s *Server) validateClaudeSDKRuntime() error {
	_, err := claudesdk.LoadConfig(s.m.dir)
	return err
}
func (s *Server) agentExecutor(key string) (string, error) {
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil {
		return "", err
	}
	if a == nil {
		return "", fmt.Errorf("agent unavailable")
	}
	if a.Executor == "" {
		return "native", nil
	}
	return a.Executor, nil
}
