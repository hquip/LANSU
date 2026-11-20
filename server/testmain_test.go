package server

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"lansu/db"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	db.EnableTestIsolationGuard()
	dsn, _, err := db.DSN()
	if err != nil {
		if errors.Is(err, db.ErrNonTestDatabase) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if os.Getenv("LANSU_TEST_EXPECT_DATABASE") != "" {
			os.Exit(1)
		}
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		if os.Getenv("LANSU_TEST_EXPECT_DATABASE") != "" {
			os.Exit(1)
		}
		os.Exit(m.Run())
	}
	defer conn.Close()
	if expected := os.Getenv("LANSU_TEST_EXPECT_DATABASE"); expected != "" {
		var actual string
		if err := conn.QueryRow(`SELECT current_database()`).Scan(&actual); err != nil || actual != expected || !strings.HasPrefix(expected, "lansu_startup_test_") {
			os.Exit(1)
		}
	}
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
