package mobile

import (
	"bytes"
	"context"
	"errors"
	"lansu/mobileengine/embedded"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "-android-analyze" {
		if os.Getenv("LANSU_ANDROID_TEST_BLOCK") == "1" {
			for {
				time.Sleep(time.Second)
			}
		}
		if err := RunWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestWorkerStrictProtocolAndNativeCancellation(t *testing.T) {
	for _, input := range []string{`{"unknown":true}`, `{"Action":"inspect"} {}`, "{", ""} {
		if err := RunWorker(context.Background(), strings.NewReader(input), &bytes.Buffer{}); err == nil {
			t.Fatal("invalid protocol request accepted")
		}
	}
	t.Setenv("LANSU_ANDROID_TEST_BLOCK", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := ExecuteNative(ctx, embedded.Request{Action: "inspect", Path: filepath.Join("engine", "testdata", "Test.dex")})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 5*time.Second {
		t.Fatal("native worker did not obey deadline", err)
	}
}
