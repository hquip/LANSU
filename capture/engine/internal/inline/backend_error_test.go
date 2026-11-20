package inline

import (
	"context"
	"errors"
	"lansu/captureengine/internal/store"
	"testing"
	"time"
)

type completionFailBackend struct{}

func (completionFailBackend) name() string    { return "fixture" }
func (completionFailBackend) available() bool { return true }
func (completionFailBackend) run(context.Context, string, *Engine, *store.Store) error {
	return errors.New("fixture driver permission failure")
}
func (completionFailBackend) send([]byte, bool) error { return nil }
func (completionFailBackend) runRedirect(context.Context, string, *Redirector, *store.Store) error {
	return errors.New("fixture redirect permission failure")
}
func TestBackendFailureIsReportedInStatus(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		manager := New(store.New(16))
		manager.be = completionFailBackend{}
		var err error
		if redirect {
			err = manager.StartRedirect(18080, 0)
		} else {
			err = manager.Start("tcp")
		}
		if err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && manager.LastError() == ""; {
			time.Sleep(time.Millisecond)
		}
		if manager.LastError() == "" {
			t.Fatal("driver failure disappeared from status")
		}
		running, _ := manager.Status()
		redirected, _, _ := manager.RedirectStatus()
		if running || redirected {
			t.Fatal("failed backend still advertised as running")
		}
	}
}
