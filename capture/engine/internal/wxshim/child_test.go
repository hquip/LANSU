package wxshim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A missing binary must be reported, not silently ignored: the whole point of the
// child runner is that the caller learns why nothing happened.
func TestRunInChildRequiresABinary(t *testing.T) {
	args := Args{RuntimeDir: t.TempDir(), Mode: "dump", Timeout: time.Second}
	if _, err := RunInChild("", args); err == nil {
		t.Fatal("empty binary should be rejected")
	} else if !strings.Contains(err.Error(), "未配置") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// Empty knobs must not reach the child as blank flags: every shim argument is a
// raw pointer, and an empty string parses differently from an absent flag.
func TestArgsFlagsSkipEmptyKnobs(t *testing.T) {
	got := Args{RuntimeDir: `D:\rt`, Mode: "dump"}.flags()
	want := []string{"-runtime-dir", `D:\rt`, "-mode", "dump", "-json"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("bare args: %q", got)
	}
	full := Args{RuntimeDir: `D:\rt`, Mode: "launch-applet", Config: "{}", Arg3: `D:\wmpf`,
		AppID: "wx1", Slots: "5,6", Remote: true, ThenLaunch: true}.flags()
	joined := strings.Join(full, " ")
	for _, needle := range []string{"-config {}", "-arg3 D:\\wmpf", "-app-id wx1",
		"-slots 5,6", "-remote", "-then-launch"} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("missing %q in %q", needle, joined)
		}
	}
}

// FindBinary has to prefer an explicit path, then the environment, and report
// nothing when neither exists, so the API can answer with a usable message.
func TestFindBinaryPrefersExplicitThenEnv(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, AgentBinary)
	if err := os.WriteFile(binary, []byte("stub"), 0o600); err != nil {
		t.Fatalf("prepare fixture: %v", err)
	}
	if got := FindBinary(binary); got != binary {
		t.Fatalf("explicit path: %q", got)
	}
	if got := FindBinary(filepath.Join(dir, "absent.exe")); got != "" {
		t.Fatalf("explicit missing path must not fall through, got %q", got)
	}
	t.Setenv("CAPX_WXSHIM_BIN", binary)
	if got := FindBinary(""); got != binary {
		t.Fatalf("env path: %q", got)
	}
	t.Setenv("CAPX_WXSHIM_BIN", filepath.Join(dir, "absent.exe"))
	if got := FindBinary(""); got != "" {
		t.Fatalf("stale env path must report nothing, got %q", got)
	}
}

// firstJSONLine reads the child's result object and ignores the panic dump a
// faulting shim prints before it.
func TestFirstJSONLineSkipsTheCrashDump(t *testing.T) {
	stdout := "Exception 0xc000001d\nPC=0x7fff\n{\"mode\":\"dump\"}\n"
	if got := firstJSONLine(stdout); got != `{"mode":"dump"}` {
		t.Fatalf("got %q", got)
	}
	if got := firstJSONLine("panic: boom"); got != "" {
		t.Fatalf("no json should give empty, got %q", got)
	}
}
