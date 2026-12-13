package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutoEvolverTriggerDefersWhileTasksRunning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var busy atomic.Bool
	busy.Store(true)

	s := &Server{
		ctx:                  ctx,
		cancel:               cancel,
		triggerQ:             map[string][]triggeredRun{},
		triggerActive:        map[string]int{},
		triggerCfg:           map[string]triggerBehavior{},
		evolverDeferInterval: 40 * time.Millisecond,
		evolverBusyCheck:     func() bool { return busy.Load() },
	}
	defer s.Close()

	// Enqueue an automatic evolver trigger (conversationID == 0) while tasks are active.
	s.queueMu.Lock()
	s.triggerCfg[evolverAgentKey] = triggerBehavior{runMode: "serial", mergeMode: "all", maxParallel: 1}
	s.triggerQ[evolverAgentKey] = append(s.triggerQ[evolverAgentKey], triggeredRun{
		agentKey: evolverAgentKey,
		title:    "auto reflect",
		message:  "task 13 done",
		taskID:   13,
	})
	s.pumpLocked(evolverAgentKey)
	queuedWhileBusy := len(s.triggerQ[evolverAgentKey])
	activeWhileBusy := s.triggerActive[evolverAgentKey]
	timerArmed := s.evolverDeferTimer != nil
	s.queueMu.Unlock()

	if queuedWhileBusy != 1 || activeWhileBusy != 0 || !timerArmed {
		t.Fatalf("expected auto evolver to stay deferred while busy: queued=%d active=%d timerArmed=%v", queuedWhileBusy, activeWhileBusy, timerArmed)
	}

	// Verify manual evolver runs (conversationID > 0) are NOT deferred by active tasks.
	if s.shouldDeferAutoEvolver("reporter") {
		t.Fatal("non-evolver agents must not be deferred")
	}

	// Flip busy -> false and wake deferred evolver; queue should drain via pumpLocked.
	// Note: s.m is nil so runTriggeredRun would panic if executed; cancel ctx first to
	// verify clean shutdown, or verify timer clearing on wake when idle.
	// Here we verify timer re-arming stays coalesced while busy, then Close stops timer cleanly.
	time.Sleep(70 * time.Millisecond)
	s.queueMu.Lock()
	stillQueued := len(s.triggerQ[evolverAgentKey])
	stillActive := s.triggerActive[evolverAgentKey]
	s.queueMu.Unlock()
	if stillQueued != 1 || stillActive != 0 {
		t.Fatalf("expected evolver to remain deferred across retry tick while still busy: queued=%d active=%d", stillQueued, stillActive)
	}

	// Cancel context before flipping idle so wakeDeferredEvolver respects shutdown without nil DB panic.
	cancel()
	busy.Store(false)
	s.wakeDeferredEvolver()
	s.queueMu.Lock()
	deferTimerAfterCancel := s.evolverDeferTimer
	s.queueMu.Unlock()
	if deferTimerAfterCancel != nil {
		t.Fatal("expected deferred timer to be cleared on wake/shutdown")
	}
}

func TestFlagFastTrackTaskDetection(t *testing.T) {
	s := &Server{}
	if !s.isFlagFastTrackTask(0, "TSecBench d-01", "调用 /api/challenges/submit 校验 correct=true") {
		t.Fatal("expected TSecBench task to enable flag fast-track")
	}
	if s.isFlagFastTrackTask(0, "常规 SRC 漏洞挖掘", "输出高危漏洞报告") {
		t.Fatal("expected standard SRC task not to enable flag fast-track")
	}
	if s.isFlagFastTrackTask(0, "TSecBench d-01 获取 flag", "同时要求生成漏洞报告") {
		t.Fatal("expected explicit formal report request to disable flag fast-track")
	}
}
