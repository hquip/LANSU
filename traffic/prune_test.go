package traffic

import (
	"fmt"
	"strings"
	"testing"
)

func TestFTSDedupSkipsDuplicateLargeResponseBody(t *testing.T) {
	tr, _ := openTraffic(t)
	host := "console.dup.example"
	marker := "UNIQUE_KEEPALIVE_SHELL_MARKER_9911"
	shell := []byte(strings.Repeat("<div>static-keepalive-shell-padding</div>", 600) + marker)
	if len(shell) < ftsDedupMinBody {
		t.Fatalf("test payload too small: %d", len(shell))
	}

	tr.record(newFlow(host, "GET", "/?hl=en", nil, shell, withRespType("text/html")))
	tr.record(newFlow(host, "GET", "/?hl=en", nil, shell, withRespType("text/html")))
	tr.record(newFlow(host, "GET", "/?hl=en", nil, shell, withRespType("text/html")))

	var totalEx int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&totalEx); err != nil {
		t.Fatal(err)
	}
	if totalEx != 3 {
		t.Fatalf("expected all 3 exchanges recorded, got %d", totalEx)
	}
	// Only the first copy should have indexed the duplicate large response body into ex_fts.
	var ftsHits int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote(marker)).Scan(&ftsHits); err != nil {
		t.Fatal(err)
	}
	if ftsHits != 1 {
		t.Fatalf("expected 1 FTS hit after deduping identical large bodies, got %d", ftsHits)
	}
}

func TestPruneKeepLatestPreservesCapxImportedAndBoundsRows(t *testing.T) {
	tr, _ := openTraffic(t)
	host := "prune.example"
	for i := 1; i <= 15; i++ {
		f := newFlow(host, "GET", fmt.Sprintf("/item/%d", i), nil, []byte(fmt.Sprintf("payload-body-%d", i)), withRespType("text/plain"))
		f.ID = fmt.Sprintf("capx-1000-%d", i)
		tr.record(f)
	}

	deleted, err := tr.PruneKeepLatest(5)
	if err != nil {
		t.Fatalf("PruneKeepLatest failed: %v", err)
	}
	if deleted != 10 {
		t.Fatalf("expected 10 pruned exchanges, got %d", deleted)
	}
	tr.reaping.Wait()

	var remaining, capxSeen int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM capx_imported`).Scan(&capxSeen); err != nil {
		t.Fatal(err)
	}
	if remaining != 5 {
		t.Fatalf("expected 5 remaining exchanges, got %d", remaining)
	}
	// capx_imported MUST keep all 15 IDs so RecoverHTTP never re-imports pruned rows.
	if capxSeen != 15 {
		t.Fatalf("expected capx_imported preserved at 15, got %d", capxSeen)
	}
}
