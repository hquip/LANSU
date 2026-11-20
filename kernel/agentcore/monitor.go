package agentcore

import (
	"context"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type completionNotice struct{ Owner, Text string }

func drainShellNotices(owner string) []string {
	shellSessions.mu.Lock()
	defer shellSessions.mu.Unlock()
	var out []string
	remaining := shellSessions.notices[:0]
	for _, n := range shellSessions.notices {
		if n.Owner == owner {
			out = append(out, n.Text)
		} else {
			remaining = append(remaining, n)
		}
	}
	shellSessions.notices = remaining
	return out
}

type MonitorTool struct{ Start *ShellStartTool }

func (*MonitorTool) Active() bool                { return false }
func (*MonitorTool) Effects() permission.Effects { return permission.Effects{permission.EffectExec} }
func (t *MonitorTool) Spec() llm.ToolSpec {
	s := t.Start.Spec()
	s.Name = "monitor"
	s.Description = "Start an authorized background process using the managed shell-session lifecycle. Completion is delivered at the next model turn; read or stop it with shell session tools."
	return s
}
func (t *MonitorTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	return t.Start.Call(ctx, args, sc)
}
