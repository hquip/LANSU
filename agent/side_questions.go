package agent

import (
	"context"
	"strconv"
	"strings"

	"lansu/sidequestion"
	session "xbai/session"
)

func attachSideCapture(ctx context.Context, opts *session.Options) context.Context {
	ri := RunInfoFrom(ctx)
	p := sidequestion.Parent{TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID}
	if strings.HasPrefix(ri.SessionID, "conv-") {
		conversationID, _ := strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
		if conversationID > 0 {
			p = sidequestion.Parent{ConversationID: conversationID}
		}
	}
	if p.ConversationID == 0 && (p.TaskID == 0 || p.ExplorationID == 0) {
		return ctx
	}
	ctx, opts.Deps = sidequestion.Attach(ctx, p, opts.Deps, opts.Provider)
	return ctx
}
