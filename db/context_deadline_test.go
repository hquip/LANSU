package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
	"time"
)

type stallingConnector struct{}

func (stallingConnector) Connect(context.Context) (driver.Conn, error) { return stallingConn{}, nil }
func (stallingConnector) Driver() driver.Driver                        { return nil }

type stallingConn struct{}

func (stallingConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (stallingConn) Close() error                        { return nil }
func (stallingConn) Begin() (driver.Tx, error)           { return nil, errors.New("begin without context") }

func (stallingConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stallingConn) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stallingConn) ExecContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func newStallingTestDB(t *testing.T) *DB {
	t.Helper()
	raw := sql.OpenDB(stallingConnector{})
	t.Cleanup(func() { _ = raw.Close() })
	return &DB{DB: raw}
}

func TestContextAwareDBMethodsAbortOnDeadline(t *testing.T) {
	d := newStallingTestDB(t)
	exp := d.Exploration(1)

	cases := []struct {
		name string
		run  func(context.Context) error
	}{
		{"AppendActivityContext", func(ctx context.Context) error {
			_, err := exp.AppendActivityContext(ctx, Activity{Kind: "progress", Summary: "pending"})
			return err
		}},
		{"ExplorationDiagContext", func(ctx context.Context) error {
			_, _, _, err := d.ExplorationDiagContext(ctx, 1)
			return err
		}},
		{"AppendConvActivityContext", func(ctx context.Context) error {
			_, err := d.AppendConvActivityContext(ctx, 1, Activity{Kind: "progress", Summary: "pending"})
			return err
		}},
		{"GetTaskContext", func(ctx context.Context) error {
			_, err := d.GetTaskContext(ctx, 1)
			return err
		}},
		{"TaskLLMProfilesContext", func(ctx context.Context) error {
			_, err := d.TaskLLMProfilesContext(ctx, 1)
			return err
		}},
		{"MarkTaskLLMProfileQuotaExhaustedAtRevisionContext", func(ctx context.Context) error {
			_, err := d.MarkTaskLLMProfileQuotaExhaustedAtRevisionContext(ctx, 1, 2, 1, "quota exhausted")
			return err
		}},
		{"ProfileByIDContext", func(ctx context.Context) error {
			_, err := d.ProfileByIDContext(ctx, 1)
			return err
		}},
		{"PoolProfilesContext", func(ctx context.Context) error {
			_, err := d.PoolProfilesContext(ctx)
			return err
		}},
		{"GetAgentByKeyContext", func(ctx context.Context) error {
			_, err := d.GetAgentByKeyContext(ctx, "planner")
			return err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			start := time.Now()
			err := tc.run(ctx)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s returned %v, want context.DeadlineExceeded", tc.name, err)
			}
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Fatalf("%s stalled past deadline: %s", tc.name, elapsed)
			}
		})
	}
}
