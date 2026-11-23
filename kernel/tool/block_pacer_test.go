package tool

import (
	"context"
	"errors"
	"testing"
	"time"
)

func testBlockPacer() (*blockPacer, *time.Time) {
	now := time.Unix(0, 0)
	return newBlockPacer(func() time.Time { return now }, func(_ context.Context, delay time.Duration) error {
		now = now.Add(delay)
		return nil
	}), &now
}

func TestBlockPacerGrowsCapsAndResets(t *testing.T) {
	pacer, _ := testBlockPacer()
	ctx := context.Background()
	for _, seconds := range []int{2, 4, 8, 16, 32, 60, 60} {
		pacer.observe("EXAMPLE.test.", BlockSignal{Kind: WAFBlocked})
		waited, err := pacer.wait(ctx, "example.test", maxBlockBackoff)
		if waited != time.Duration(seconds)*time.Second || err != nil {
			t.Fatalf("waited %v, error %v; want %ds", waited, err, seconds)
		}
	}
	pacer.observe("example.test", BlockSignal{})
	pacer.observe("example.test", BlockSignal{Kind: Challenge})
	waited, err := pacer.wait(ctx, "example.test", maxBlockBackoff)
	if waited != 2*time.Second || err != nil {
		t.Fatalf("wait after clean response = %v, %v; want 2s, nil", waited, err)
	}
}

func TestBlockPacerRespectsTargetDeadline(t *testing.T) {
	pacer, now := testBlockPacer()
	ctx := context.Background()
	pacer.observe("limited.test", BlockSignal{Kind: RateLimited, RetryAfter: 90 * time.Second})
	pacer.observe("limited.test", BlockSignal{})
	if got, err := pacer.wait(ctx, "other.test", maxBlockBackoff); got != 0 || err != nil {
		t.Fatalf("cooldown affected another host: %v, %v", got, err)
	}
	if got, err := pacer.wait(ctx, "limited.test", maxBlockBackoff); got != 0 || !errors.Is(err, errTargetCoolingDown) {
		t.Fatalf("long Retry-After must suppress the request: %v, %v", got, err)
	}
	*now = now.Add(60 * time.Second)
	if got, err := pacer.wait(ctx, "limited.test", maxBlockBackoff); got != 30*time.Second || err != nil {
		t.Fatalf("remaining Retry-After = %v, %v; want 30s, nil", got, err)
	}
}

func TestBlockPacerHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pacer := newBlockPacer(time.Now, func(ctx context.Context, delay time.Duration) error {
		cancel()
		return waitBlockBackoff(ctx, delay)
	})
	pacer.observe("example.test", BlockSignal{Kind: Challenge})
	if _, err := pacer.wait(ctx, "example.test", maxBlockBackoff); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait returned %v, want context.Canceled", err)
	}
}
