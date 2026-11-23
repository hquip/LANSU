package db

import (
	"context"
	"testing"
	"time"

	"lansu/oast"
)

func TestOASTTokenAndInteractionRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("oast", "native oob callback")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	intent, err := es.AddIntent(map[string]any{"summary": "blind ssrf intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	exp := time.Now().Add(time.Hour).UTC()
	id, err := d.InsertOASTToken(ctx, oast.TokenRecord{
		Token: "tok0123456789abc", TaskID: 101, ExplorationID: expID, IntentID: intent,
		VulnClass: "blind_ssrf", Note: "probe", Worker: "attacker", ExpiresAt: &exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("no token id")
	}

	active, err := d.ActiveOASTTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got *oast.TokenRecord
	for i := range active {
		if active[i].ID == id {
			got = &active[i]
		}
	}
	if got == nil {
		t.Fatal("inserted token not returned as active")
	}
	if got.IntentID != intent || got.VulnClass != "blind_ssrf" || got.ExpiresAt == nil {
		t.Fatalf("token round-trip mismatch: %+v", got)
	}

	iid, err := d.InsertOASTInteraction(ctx, oast.InteractionRecord{
		TokenID: id, Token: got.Token, Protocol: "dns", RemoteAddr: "9.9.9.9",
		QueryType: "A", Host: "x." + got.Token + ".oast.lansu.local",
		Raw: "A x... from=9.9.9.9", Meta: map[string]any{"qclass": "IN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if iid == 0 {
		t.Fatal("no interaction id")
	}

	// Expired tokens drop out of the active set used to rebuild the match index.
	past := time.Now().Add(-time.Hour).UTC()
	expiredID, err := d.InsertOASTToken(ctx, oast.TokenRecord{
		Token: "expired000000abc", TaskID: 101, ExplorationID: expID, ExpiresAt: &past,
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err = d.ActiveOASTTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range active {
		if a.ID == expiredID {
			t.Fatal("expired token must not be active")
		}
	}

	// Cascade: dropping the exploration removes its tokens (and their interactions).
	if _, err := d.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM oast_tokens WHERE id=$1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("token should cascade-delete with its exploration")
	}
}

func TestOASTPollQueries(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("oast poll", "poll queries")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	intent, err := es.AddIntent(map[string]any{"summary": "intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// A task must exist for the intent-validity cross-task guard.
	var taskID int64
	if err := d.QueryRow(`INSERT INTO tasks(description, goal, exploration_id) VALUES('t','g',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)

	ctx := context.Background()
	tokID, err := d.InsertOASTToken(ctx, oast.TokenRecord{
		Token: "polltoken000abcd", TaskID: taskID, ExplorationID: expID, IntentID: intent, VulnClass: "blind_sqli",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := d.InsertOASTInteraction(ctx, oast.InteractionRecord{
			TokenID: tokID, Token: "polltoken000abcd", Protocol: "http", QueryType: "GET", Host: "h", Path: "/p",
		}); err != nil {
			t.Fatal(err)
		}
	}

	tok, err := d.OASTTokenByToken(ctx, "polltoken000abcd")
	if err != nil || tok == nil {
		t.Fatalf("token lookup failed: %v %v", tok, err)
	}
	if tok.ID != tokID || tok.TaskID != taskID || tok.IntentID != intent {
		t.Fatalf("token mismatch: %+v", tok)
	}
	if miss, err := d.OASTTokenByToken(ctx, "nope"); err != nil || miss != nil {
		t.Fatalf("unknown token should be nil: %v %v", miss, err)
	}

	list, err := d.ListOASTInteractions(ctx, tokID, 0)
	if err != nil || len(list) != 3 {
		t.Fatalf("expected 3 interactions, got %d (%v)", len(list), err)
	}

	ok, err := d.OASTIntentValid(ctx, taskID, intent)
	if err != nil || !ok {
		t.Fatalf("intent should be valid: %v %v", ok, err)
	}
	if ok, _ := d.OASTIntentValid(ctx, taskID, 999999); ok {
		t.Fatal("non-existent intent must be invalid")
	}
}

func TestOASTWritebackIdempotency(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("oast wb", "writeback idempotency")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)

	ctx := context.Background()
	tokID, err := d.InsertOASTToken(ctx, oast.TokenRecord{Token: "wbtoken00000abcd", TaskID: 7, ExplorationID: expID})
	if err != nil {
		t.Fatal(err)
	}
	iid, err := d.InsertOASTInteraction(ctx, oast.InteractionRecord{TokenID: tokID, Token: "wbtoken00000abcd", Protocol: "dns", Host: "h"})
	if err != nil {
		t.Fatal(err)
	}

	if node, err := d.OASTWritebackNode(ctx, tokID); err != nil || node != 0 {
		t.Fatalf("expected no writeback yet, got %d (%v)", node, err)
	}
	if err := d.SetOASTInteractionWriteback(ctx, iid, 4242); err != nil {
		t.Fatal(err)
	}
	if node, err := d.OASTWritebackNode(ctx, tokID); err != nil || node != 4242 {
		t.Fatalf("expected writeback node 4242, got %d (%v)", node, err)
	}
}

func TestOASTInteractionSanitizesBinary(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	id, err := d.InsertOASTInteraction(ctx, oast.InteractionRecord{
		Protocol: "http", QueryType: "POST", Host: "h\x00ost", Path: "/p\x00",
		Raw:  "raw\x00bytes",
		Meta: map[string]any{"body_preview": "bad\x00\xff\xfebytes", "headers": []string{"X: a\x00b"}},
	})
	if err != nil {
		t.Fatalf("binary callback must be stored, not rejected: %v", err)
	}
	if id == 0 {
		t.Fatal("no interaction id")
	}
	d.Exec(`DELETE FROM oast_interactions WHERE id=$1`, id)
}
