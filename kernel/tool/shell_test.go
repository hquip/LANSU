package tool

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestWindowsShellPreservesUnicodeQuotesAndLongCommands(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows shell regression")
	}
	for _, name := range []string{"powershell.exe", "pwsh.exe"} {
		t.Run(name, func(t *testing.T) {
			executable, err := exec.LookPath(name)
			if err != nil {
				t.Skip("shell not installed")
			}
			root := filepath.Join(t.TempDir(), "space and apostrophe's 中文")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"text": "中文输出", "quoted": "'value' \"$literal\" \\ folder"}
			raw, _ := json.Marshal(want)
			input := strings.ReplaceAll(string(raw), "'", "''")
			source := "#" + strings.Repeat("local regression ", 3000) + "\nConvertFrom-Json -InputObject '" + input + "' | ConvertTo-Json -Compress"
			cmd, _, cleanup, err := powershellCommand(executable, source, root, false)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			cmd.Dir = root
			cmd.Env = commandEnvironment(nil)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("shell failed: %v %s", err, out)
			}
			if !utf8.Valid(out) {
				t.Fatal("shell returned non-UTF8 text")
			}
			var actual map[string]string
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &actual); err != nil {
				t.Fatalf("invalid JSON: %v %s", err, out)
			}
			for key, value := range want {
				if actual[key] != value {
					t.Fatalf("field %s changed: %q", key, actual[key])
				}
			}
			cleanup()
			files, err := filepath.Glob(filepath.Join(root, ".xbai", "commands", "*.ps1"))
			if err != nil || len(files) != 0 {
				t.Fatal("completed command source was retained")
			}
		})
	}
}

func TestWindowsPythonDefaultsToUTF8InsideManagedShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows Python encoding regression")
	}
	python, err := exec.LookPath("python.exe")
	if err != nil {
		t.Skip("Python not installed")
	}
	root := t.TempDir()
	path := filepath.Join(root, "unicode.py")
	text := "中文标准输出"
	source := "print('" + text + "')\nwith open('default-encoding.txt','w') as f: f.write('" + text + "')\n"
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	command := "& '" + strings.ReplaceAll(python, "'", "''") + "' '" + strings.ReplaceAll(path, "'", "''") + "'"
	manager := NewProcessManager("unicode")
	defer manager.Close()
	id, err := manager.Start(context.Background(), command, root, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	value, err := manager.Wait(context.Background(), id, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	output, _ := value["output"].(string)
	if value["done"] != true || value["error"] != "" || !utf8.ValidString(output) || !strings.Contains(output, text) {
		t.Fatalf("unexpected managed output: %v", value)
	}
	raw, err := os.ReadFile(filepath.Join(root, "default-encoding.txt"))
	if err != nil || string(raw) != text {
		t.Fatalf("default file encoding was not UTF8: %v", err)
	}
}

func TestWindowsNativeCommandFailureReachesProcessExit(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows native exit regression")
	}
	for _, name := range []string{"powershell.exe", "pwsh.exe"} {
		t.Run(name, func(t *testing.T) {
			executable, err := exec.LookPath(name)
			if err != nil {
				t.Skip("shell not installed")
			}
			root := t.TempDir()
			for _, command := range []string{"& $env:COMSPEC /d /c exit 9", "Write-Error 'local fixture failure'", "Write-Output '中文字符串缺少结束引号"} {
				cmd, _, cleanup, err := powershellCommand(executable, command, root, false)
				if err != nil {
					t.Fatal(err)
				}
				cmd.Dir = root
				cmd.Env = commandEnvironment(nil)
				out, err := cmd.CombinedOutput()
				cleanup()
				if err == nil {
					t.Fatalf("failure reported success: %q %s", command, out)
				}
				if !utf8.Valid(out) || strings.Contains(string(out), "#< CLIXML") {
					t.Fatalf("error output was not plain UTF8: %s", out)
				}
			}
		})
	}
}

func TestNonzeroShellExitIsAToolFailure(t *testing.T) {
	result, err := CallResult(context.Background(), NewBash(), json.RawMessage("{\"command\":\"exit 7\"}"), &ExecutionContext{WorkingDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(result.Flatten(), "process error") {
		t.Fatalf("nonzero exit was treated as success: %+v", result)
	}
}
