// Package oast implements LANSU's native out-of-band / OAST blind-callback
// infrastructure: a self-hosted lightweight HTTP + DNS receiver that issues a
// unique correlation token per (task_id, intent_id) and records every inbound
// interaction as retained evidence. It replaces the dependence on an external
// HTTPS DNSLog platform for observing blind SSRF / XXE / RCE / SQLi OOB /
// stored-XSS callbacks / JNDI & template injection.
//
// The receiver is purely inbound: it never issues outbound requests to targets
// and therefore does not touch the egress authorization boundary enforced in
// server/egress_probe.go. A target reaches it only because a payload the agent
// planted carries a token under the configured domain.
package oast

import (
	"context"
	"time"
)

// TokenRecord is a correlation identifier bound to one task + intent. The raw
// token string is embedded into blind payloads; a callback carrying it is
// attributed back to the exploration that planted it.
type TokenRecord struct {
	ID            int64
	Token         string
	TaskID        int64
	ExplorationID int64
	IntentID      int64 // 0 == not bound to a specific intent
	VulnClass     string
	Note          string
	Worker        string
	CreatedAt     time.Time
	ExpiresAt     *time.Time
}

// InteractionRecord is one received callback (a DNS query or an HTTP request).
// It is persisted verbatim so a confirmed blind finding keeps its proof even
// after the listener restarts.
type InteractionRecord struct {
	ID         int64
	TokenID    int64 // 0 == unmatched (host under our domain but no known token)
	Token      string
	Protocol   string // "dns" | "http"
	RemoteAddr string
	QueryType  string // DNS qtype (A/AAAA/…) or HTTP method
	Host       string
	Path       string
	Raw        string         // compact human-readable summary of the request
	Meta       map[string]any // headers, body preview, dns class, …
	ReceivedAt time.Time
}

// Store persists tokens and interactions. It is implemented by *db.DB; the
// interface keeps the oast package free of any database dependency so it can be
// unit-tested with an in-memory fake.
type Store interface {
	InsertOASTToken(ctx context.Context, rec TokenRecord) (int64, error)
	ActiveOASTTokens(ctx context.Context) ([]TokenRecord, error)
	InsertOASTInteraction(ctx context.Context, rec InteractionRecord) (int64, error)
}

// Sink is notified after a matched interaction has been persisted. PR3 attaches
// a sink that reflects the callback into the exploration graph and binds it as
// traffic evidence. A nil sink simply records the interaction.
type Sink func(ctx context.Context, tok TokenRecord, rec InteractionRecord)
