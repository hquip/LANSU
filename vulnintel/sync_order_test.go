package vulnintel

import (
	"context"
	"testing"
)

func TestPersistSyncStateNilStoreSafeWithCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := persistSyncState(ctx, nil, SyncState{Source: "nvd"}); err != nil {
		t.Fatalf("expected nil store persistSyncState to be no-op, got %v", err)
	}
	var nilStore *Store
	if err := nilStore.recordError(ctx, "nvd", context.DeadlineExceeded); err != nil {
		t.Fatalf("expected nil store recordError to be no-op, got %v", err)
	}
}
