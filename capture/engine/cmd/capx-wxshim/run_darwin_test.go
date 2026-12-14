//go:build darwin

package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDarwinShimFailure(t *testing.T) {
	app := filepath.Join(t.TempDir(), "WeChat.app")
	framework := filepath.Join(app, "Contents", "MacOS", "WeChatAppEx.app", "Contents", "Frameworks", "WeChatAppEx Framework.framework", "WeChatAppEx Framework")
	if err := os.MkdirAll(filepath.Dir(framework), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(framework, []byte("not a Mach-O"), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, path, mode, diagnostic string
	}{
		{name: "missing runtime", path: filepath.Join(t.TempDir(), "WeChat.app"), mode: "status", diagnostic: "未发现 macOS 微信运行时"},
		{name: "inspection failed", path: app, mode: "status", diagnostic: "inspect "},
		{name: "unsupported mode", path: app, mode: "init-core", diagnostic: "macOS 宿主请通过 LANSU 控制台启动"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDarwinShimProcess$", "--", "-runtime-dir", tc.path, "-mode", tc.mode)
			cmd.Env = append(os.Environ(), "CAPX_TEST_DARWIN_SHIM=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("want exit 1, got %v; stdout=%s stderr=%s", err, stdout, stderr.String())
			}
			if len(stdout) != 0 || !strings.Contains(stderr.String(), tc.diagnostic) {
				t.Fatalf("want no stdout and stderr containing %q; stdout=%q stderr=%q", tc.diagnostic, stdout, stderr.String())
			}
		})
	}
}

func TestDarwinShimProcess(t *testing.T) {
	if os.Getenv("CAPX_TEST_DARWIN_SHIM") != "1" {
		return
	}
	os.Args = append(os.Args[:1], os.Args[3:]...)
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
}
