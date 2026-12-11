package desktop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("CAPX_DESKTOP_TEST_EXIT") == "1" {
		os.Exit(7)
	}
	os.Exit(m.Run())
}

func TestOpenWithProfileStartFailureWrapsErrNoBrowser(t *testing.T) {
	dir := t.TempDir()
	// A non-executable text file exists on disk (passes os.Stat), so cmd.Start()
	// fails and must wrap ErrNoBrowser.
	fakeBin := filepath.Join(dir, "not-a-browser.txt")
	if err := os.WriteFile(fakeBin, []byte("not executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPX_BROWSER", fakeBin)
	err := OpenWithProfile(context.Background(), "http://127.0.0.1:0/", filepath.Join(dir, "profile"))
	if !errors.Is(err, ErrNoBrowser) {
		t.Fatalf("expected ErrNoBrowser when cmd.Start fails, got: %v", err)
	}
}

func TestOpenWithProfileAbnormalExitDoesNotWrapErrNoBrowser(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPX_BROWSER", exe)
	t.Setenv("CAPX_DESKTOP_TEST_EXIT", "1")
	err = OpenWithProfile(context.Background(), "http://127.0.0.1:0/", filepath.Join(t.TempDir(), "profile"))
	if err == nil {
		t.Fatal("expected non-zero exit error from launched process")
	}
	if errors.Is(err, ErrNoBrowser) {
		t.Fatalf("launched process abnormal exit must not wrap ErrNoBrowser: %v", err)
	}
}
