package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type schemaExecFunc func(context.Context, string, ...any) (sql.Result, error)

func (f schemaExecFunc) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f(ctx, query, args...)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	deadlockAttempts := 0
	delays := []time.Duration{}
	err := applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		deadlockAttempts++
		if deadlockAttempts < 3 {
			return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
		}
		return nil, nil
	}), func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatal(err)
	}
	if deadlockAttempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", deadlockAttempts)
	}
	if len(delays) != 2 || delays[0] != schemaDeadlockRetryDelays[0] || delays[1] != schemaDeadlockRetryDelays[1] {
		t.Fatalf("schema retry delays=%v", delays)
	}

	nonRetryable := errors.New("permission denied")
	nonRetryableAttempts := 0
	err = applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		nonRetryableAttempts++
		return nil, nonRetryable
	}), func(time.Duration) {
		t.Fatal("non-deadlock error must not be retried")
	})
	if !errors.Is(err, nonRetryable) || nonRetryableAttempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", nonRetryableAttempts, err)
	}
}

// testDSN returns the isolated test DSN, failing immediately if a non-test
// database was configured and skipping when no test database env var is set.
func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		if errors.Is(err, ErrNonTestDatabase) {
			t.Fatal(err)
		}
		t.Skipf("no isolated test database (%v) — skipping", err)
	}
	return dsn
}

func TestValidateTestDSNRejectsBusinessDatabase(t *testing.T) {
	for _, bad := range []string{
		"",
		"postgres://lansu:secret@127.0.0.1:5432/lansu?sslmode=disable",
		"postgres://lansu:secret@127.0.0.1:5432/postgres?sslmode=disable",
		"postgres://lansu:secret@127.0.0.1:5432/production?sslmode=disable",
		"host=127.0.0.1 port=5432 user=lansu dbname=lansu sslmode=disable",
		"postgres://127.0.0.1/attestation?sslmode=disable",
		"postgres://127.0.0.1/" + strings.Repeat("x", 63) + "_test?sslmode=disable",
		"postgres://127.0.0.1/fixture_test?dbname=unrelated&sslmode=disable",
		"host=127.0.0.1 dbname=fixture_test dbname=unrelated sslmode=disable",
	} {
		if err := ValidateTestDSN(bad); !errors.Is(err, ErrNonTestDatabase) {
			t.Fatalf("ValidateTestDSN(%q) = %v, want ErrNonTestDatabase", bad, err)
		}
		if _, err := Open(bad); !errors.Is(err, ErrNonTestDatabase) {
			t.Fatalf("Open(%q) = %v, want ErrNonTestDatabase", bad, err)
		}
	}
	for _, good := range []string{
		"postgres://lansu:secret@127.0.0.1:5432/lansu_test?sslmode=disable",
		"postgres://lansu:secret@127.0.0.1:5432/lansu_db_test_123?sslmode=disable",
		"postgres://lansu:secret@127.0.0.1:5432/lansu_startup_test_42?sslmode=disable",
		"host=127.0.0.1 port=5432 user=lansu dbname=lansu_unit_test sslmode=disable",
		"host=127.0.0.1 user=lansu dbname = 'lansu_unit_test' sslmode=disable",
	} {
		if err := ValidateTestDSN(good); err != nil {
			t.Fatalf("ValidateTestDSN(%q) unexpected error: %v", good, err)
		}
	}

	t.Setenv("LANSU_TEST_PG_DSN", "")
	t.Setenv("LANSU_PG_DSN", "")
	if _, _, err := DSN(); !errors.Is(err, ErrTestDSNRequired) {
		t.Fatalf("DSN() without test env = %v, want ErrTestDSNRequired", err)
	}

	t.Setenv("LANSU_TEST_PG_DSN", "postgres://lansu:secret@127.0.0.1:5432/lansu?sslmode=disable")
	if _, _, err := DSN(); !errors.Is(err, ErrNonTestDatabase) {
		t.Fatalf("DSN() with business LANSU_TEST_PG_DSN = %v, want ErrNonTestDatabase", err)
	}
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Skips if PG is unreachable.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	var initialAgents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&initialAgents); err != nil {
		t.Fatal(err)
	}

	// Schema migrations can seed additional agents alongside this catalog.
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM agents WHERE key=$1 AND builtin)`, a.key).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Errorf("missing builtin agent %q", a.key)
		}
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	var agents int
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != initialAgents {
		t.Fatalf("after re-open want %d agents, got %d", initialAgents, agents)
	}
}
