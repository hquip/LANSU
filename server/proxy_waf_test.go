package server

import (
	"testing"
	"time"
)

func wafTestManager(t *testing.T) *Manager {
	t.Helper()
	m := proxyTestManager(t)
	if err := m.pg.SetSetting(settingProxyRotateWAF, "true"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingProxyWAFThreshold, "2"); err != nil {
		t.Fatal(err)
	}
	m.globalProxy = "http://a"
	m.proxyPool = &proxyPoolState{active: "a", entries: []proxyPoolEntry{
		{ProxyPoolEntry: ProxyPoolEntry{ID: "a", Enabled: true, Health: "healthy"}, RawURL: "http://a"},
		{ProxyPoolEntry: ProxyPoolEntry{ID: "b", Enabled: true, Health: "healthy"}, RawURL: "http://b"},
	}}
	return m
}

func TestRecordTargetBlockRotatesAtThresholdWithReason(t *testing.T) {
	m := wafTestManager(t)
	if m.RecordTargetBlock("target.example", "waf_blocked", 0) {
		t.Fatal("rotated before reaching threshold")
	}
	if !m.RecordTargetBlock("target.example", "waf_blocked", 0) {
		t.Fatal("did not rotate at threshold 2")
	}
	if got := m.GlobalProxy(); got != "http://b" {
		t.Fatalf("active egress after rotation = %q", got)
	}
	logs := m.proxyPool.logs
	if len(logs) == 0 || logs[len(logs)-1].Reason != "waf" {
		t.Fatalf("rotation reason not waf: %+v", logs)
	}
	if c := m.proxyPool.targetBlocks["target.example"]; c.count != 0 {
		t.Fatalf("host count not reset after rotation: %+v", c)
	}
}

func TestRecordTargetBlockRateLimitReason(t *testing.T) {
	m := wafTestManager(t)
	m.RecordTargetBlock("t.example", "rate_limited", 0)
	m.RecordTargetBlock("t.example", "rate_limited", 0)
	logs := m.proxyPool.logs
	if len(logs) == 0 || logs[len(logs)-1].Reason != "ratelimit" {
		t.Fatalf("rate-limit rotation reason wrong: %+v", logs)
	}
}

func TestRecordTargetBlockPreservesMemberHealth(t *testing.T) {
	m := wafTestManager(t)
	m.proxyPool.entries[0].ConsecutiveFailures = 2
	m.proxyPool.entries[0].Health = "healthy"
	m.RecordTargetBlock("t.example", "waf_blocked", 0)
	m.RecordTargetBlock("t.example", "waf_blocked", 0)
	if m.proxyPool.entries[0].ConsecutiveFailures != 2 || m.proxyPool.entries[0].Health != "healthy" {
		t.Fatalf("member health altered by target block: %+v", m.proxyPool.entries[0])
	}
}

func TestRecordTargetBlockDisabled(t *testing.T) {
	m := wafTestManager(t)
	if err := m.pg.SetSetting(settingProxyRotateWAF, "false"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if m.RecordTargetBlock("t.example", "waf_blocked", 0) {
			t.Fatal("rotated while waf rotation disabled")
		}
	}
	if m.GlobalProxy() != "http://a" {
		t.Fatalf("active egress changed while disabled: %q", m.GlobalProxy())
	}
}

func TestRecordTargetBlockIgnoresBusinessDenial(t *testing.T) {
	m := wafTestManager(t)
	for i := 0; i < 5; i++ {
		if m.RecordTargetBlock("t.example", "auth_denied", 0) {
			t.Fatal("rotated on auth_denied")
		}
		if m.RecordTargetBlock("t.example", "denied_unclassified", 0) {
			t.Fatal("rotated on denied_unclassified")
		}
	}
	if m.GlobalProxy() != "http://a" {
		t.Fatalf("business denial changed egress: %q", m.GlobalProxy())
	}
}

func TestRecordTargetBlockWindowResetsStreak(t *testing.T) {
	m := wafTestManager(t)
	m.RecordTargetBlock("t.example", "waf_blocked", 0)
	// age the first block past the tracking window
	st := m.proxyPool.targetBlocks["t.example"]
	st.last = time.Now().Add(-targetBlockWindow - time.Minute)
	m.proxyPool.targetBlocks["t.example"] = st
	if m.RecordTargetBlock("t.example", "waf_blocked", 0) {
		t.Fatal("stale block outside window should not count toward threshold")
	}
	if m.GlobalProxy() != "http://a" {
		t.Fatalf("rotated on stale streak: %q", m.GlobalProxy())
	}
}
