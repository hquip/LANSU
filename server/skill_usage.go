package server

import (
	"context"
	"encoding/json"
	"log"
	"path/filepath"
	"strings"

	nativeModel "xbai/llm"
	nativePolicy "xbai/permission"
	nativeScope "xbai/scope"
	"xbai/skill"
	actool "xbai/tool"

	"lansu/agent"
	"lansu/db"
)

// maxLedgerSkillName caps the skill name stored for a MISS — that string comes
// straight from the model and is otherwise unbounded.
const maxLedgerSkillName = 128

// meteredSkill wraps the Skill meta-tool to append one skill_usage row per call.
// The metering lives here rather than in Registry.OnInvoke because OnInvoke only
// receives the resolved Skill: it never fires for an unknown skill name (xbai
// returns a tool error before the hook) and it cannot see the caller's args. Both
// matter — a miss tells you which procedure the agents wished existed.
type meteredSkill struct {
	actool.Tool
	pg       *db.DB
	reg      *skill.Registry
	agentKey string
	ri       agent.RunInfo
}

// meterSkillTool returns t unchanged when there is no DB to meter into.
func meterSkillTool(t actool.Tool, pg *db.DB, reg *skill.Registry, agentKey string, ri agent.RunInfo) actool.Tool {
	if pg == nil {
		return t
	}
	return &meteredSkill{Tool: t, pg: pg, reg: reg, agentKey: agentKey, ri: ri}
}

func (m *meteredSkill) ExecuteApplication(ctx context.Context, input json.RawMessage, tc *actool.ExecutionContext) (actool.Result, error) {
	m.record(input)
	return actool.CallResult(ctx, m.Tool, input, tc)
}

// record appends the ledger row. Best-effort by design: a metering failure must
// never turn into a failed skill invocation, so every error path just logs.
func (m *meteredSkill) record(input json.RawMessage) {
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return // malformed call; xbai will reject it too
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return
	}
	// Resolve to the directory name so the ledger keys match agent_skill_visibility
	// and the skills page (a skill's display Name can differ from its directory).
	found := false
	if m.reg != nil {
		if s, ok := m.reg.Lookup(name); ok {
			found = true
			if filepath.Dir(s.Path) != "" {
				name = filepath.Base(filepath.Dir(s.Path))
			}
		}
	}
	if len(name) > maxLedgerSkillName {
		name = name[:maxLedgerSkillName]
	}
	err := m.pg.InsertSkillUsage(&db.SkillUsage{
		Skill:         name,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
		ArgsLen:       len(in.Args),
		Found:         found,
	})
	if err != nil {
		log.Printf("[skillusage] insert: %v", err)
	}
}
func (m *meteredSkill) Call(ctx context.Context, args string, sc nativeScope.Scope) (string, error) {
	return actool.ExecuteHandler(ctx, args, sc, m.ExecuteApplication)
}
func (t *meteredSkill) Spec() nativeModel.ToolSpec { spec := t.Tool.Spec(); return spec }
func (t *meteredSkill) EffectsFor(args string) nativePolicy.Effects {
	return actool.ToolEffects(t.Tool, args)
}
func (t *meteredSkill) IsConcurrencySafe(args string) bool {
	return actool.ConcurrencySafe(t.Tool, args)
}
func (t *meteredSkill) Inspect(ctx context.Context, args string, pc nativePolicy.PolicyContext) nativePolicy.CheckResult {
	return actool.Inspect(ctx, t.Tool, args, pc)
}
