package mobile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureJournalRecoversAfterHostCrash(t *testing.T) {
	first, fake := newCaptureController("original:8888")
	path := filepath.Join(t.TempDir(), "android-recovery.json")
	if err := first.SetCaptureJournal(path); err != nil {
		t.Fatal(err)
	}
	if _, err := first.StartCapture(19001, nil); err != nil {
		t.Fatal(err)
	}
	// Simulate a new host instance without calling Close on the crashed owner.
	second := &Controller{serial: "phone", run: fake.run}
	if err := second.SetCaptureJournal(path); err != nil {
		t.Fatal(err)
	}
	if len(second.RecoveryStatus()) != 1 {
		t.Fatal("recovery intent not persisted")
	}
	fake.fail = func(_ string, args []string) error {
		if strings.Join(args, " ") == "shell settings get global http_proxy" {
			return errors.New("device offline")
		}
		return nil
	}
	if err := second.RecoverCaptures(); err == nil || len(second.RecoveryStatus()) != 1 {
		t.Fatal("offline recovery lost its retry record")
	}
	fake.fail = nil
	if err := second.RecoverCaptures(); err != nil {
		t.Fatal(err)
	}
	if fake.devices["phone"].proxy != "original:8888" || len(fake.devices["phone"].reverse) != 0 {
		t.Fatal("original device settings not restored")
	}
	third := &Controller{serial: "phone", run: fake.run}
	if err := third.SetCaptureJournal(path); err != nil || len(third.RecoveryStatus()) != 0 {
		t.Fatal("completed recovery remained pending", err)
	}
}
func TestCaptureJournalPreservesExternalReplacement(t *testing.T) {
	first, fake := newCaptureController("original:8888")
	path := filepath.Join(t.TempDir(), "recovery.json")
	first.SetCaptureJournal(path)
	if _, err := first.StartCapture(19002, nil); err != nil {
		t.Fatal(err)
	}
	fake.devices["phone"].proxy = "other-tool:9999"
	fake.devices["phone"].reverse["tcp:19002"] = "tcp:9999"
	second := &Controller{serial: "phone", run: fake.run}
	if err := second.SetCaptureJournal(path); err != nil {
		t.Fatal(err)
	}
	if err := second.RecoverCaptures(); err != nil {
		t.Fatal(err)
	}
	if fake.devices["phone"].proxy != "other-tool:9999" || fake.devices["phone"].reverse["tcp:19002"] != "tcp:9999" {
		t.Fatal("recovery overwrote another tool's configuration")
	}
}
func TestCaptureJournalMustBeDurableBeforeMutation(t *testing.T) {
	controller, fake := newCaptureController("")
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "recovery.json")
	if err := controller.SetCaptureJournal(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.StartCapture(19003, nil); err == nil {
		t.Fatal("device routing changed without durable recovery intent")
	}
	if fake.writes != 0 {
		t.Fatal("ADB was mutated before the recovery journal was written")
	}
}
