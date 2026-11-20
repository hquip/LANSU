package harness

import "xbai/hook"

// Hooks is shared with hosts and subagents; hook owns the nil-safe lifecycle.
type Hooks = hook.Hooks
