package tool

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	minBlockBackoff = 2 * time.Second
	maxBlockBackoff = 60 * time.Second
)

var errTargetCoolingDown = errors.New("目标冷却期超出等待上限，已阻止发送请求")

type blockCooldown struct {
	until    time.Time
	interval time.Duration
}

type blockPacer struct {
	mu    sync.Mutex
	hosts map[string]blockCooldown
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

var targetBlockPacer = newBlockPacer(time.Now, waitBlockBackoff)

func newBlockPacer(now func() time.Time, sleep func(context.Context, time.Duration) error) *blockPacer {
	return &blockPacer{hosts: make(map[string]blockCooldown), now: now, sleep: sleep}
}

func waitBlockBackoff(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func blockPaceHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func (p *blockPacer) wait(ctx context.Context, host string, budget time.Duration) (time.Duration, error) {
	host = blockPaceHost(host)
	start := p.now()
	waited := false
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		p.mu.Lock()
		until := p.hosts[host].until
		p.mu.Unlock()
		now := p.now()
		delay := until.Sub(now)
		if delay <= 0 {
			if waited {
				return now.Sub(start), nil
			}
			return 0, nil
		}
		if until.After(start.Add(budget)) {
			return 0, errTargetCoolingDown
		}
		if err := p.sleep(ctx, delay); err != nil {
			return 0, err
		}
		waited = true
	}
}

func (p *blockPacer) observe(host string, signal BlockSignal) {
	host = blockPaceHost(host)
	if host == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch signal.Kind {
	case RateLimited, WAFBlocked, Challenge:
		now := p.now()
		for key, cooldown := range p.hosts {
			if now.Sub(cooldown.until) >= 5*time.Minute {
				delete(p.hosts, key)
			}
		}
		cooldown := p.hosts[host]
		interval := min(maxBlockBackoff, max(minBlockBackoff, signal.RetryAfter, 2*cooldown.interval))
		until := now.Add(max(interval, signal.RetryAfter))
		if until.Before(cooldown.until) {
			until = cooldown.until
		}
		p.hosts[host] = blockCooldown{until: until, interval: interval}
	case "":
		// A clean in-flight response resets the streak without canceling a cooldown.
		if cooldown := p.hosts[host]; cooldown.until.After(p.now()) {
			p.hosts[host] = blockCooldown{until: cooldown.until}
		} else {
			delete(p.hosts, host)
		}
	}
}

// BlockObserver, if set, is notified of every application-layer block signal
// observed on a target response. The server wires it to proxy-pool
// coordination. It must not block and must tolerate concurrent calls.
var BlockObserver func(host string, signal BlockSignal)

func notifyBlockObserver(host string, signal BlockSignal) {
	observer := BlockObserver
	if observer == nil || !signal.Blocked() {
		return
	}
	if host = blockPaceHost(host); host != "" {
		observer(host, signal)
	}
}
