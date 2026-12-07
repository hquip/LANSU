package cliapp

import (
	"xbai/config"
	"xbai/harness"
)

func cliStreamRules(cfgs []config.StreamRuleConfig) []harness.StreamRule {
	if len(cfgs) == 0 {
		return nil
	}
	out := make([]harness.StreamRule, 0, len(cfgs))
	for _, c := range cfgs {
		out = append(out, harness.StreamRule{
			ID:          c.ID,
			Description: c.Description,
			Pattern:     c.Pattern,
			Scope:       c.Scope,
			ToolNames:   append([]string(nil), c.ToolNames...),
			Instruction: c.Instruction,
			MaxTriggers: c.MaxTriggers,
		})
	}
	return out
}
