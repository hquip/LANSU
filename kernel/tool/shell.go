package tool

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"

	"xbai/internal/filesystem"
	process "xbai/internal/process"
)

type shellRuntime struct{ path, name string }

func localShell() shellRuntime {
	if runtime.GOOS == "windows" {
		if path, err := exec.LookPath("pwsh.exe"); err == nil {
			return shellRuntime{path, "PowerShell 7 (pwsh)"}
		}
		if path, err := exec.LookPath("powershell.exe"); err == nil {
			return shellRuntime{path, "Windows PowerShell 5.1"}
		}
		return shellRuntime{"powershell.exe", "Windows PowerShell"}
	}
	if path, err := exec.LookPath("bash"); err == nil {
		return shellRuntime{path, "Bash"}
	}
	return shellRuntime{"sh", "POSIX sh"}
}

func ShellDescription(isolated bool) string {
	if isolated {
		return "Execution environment: Linux isolation, Bash, UTF-8. Use Linux shell syntax and /workspace paths."
	}
	shell := localShell()
	description := fmt.Sprintf("Execution environment: %s; actual shell: %s.", runtime.GOOS, shell.name)
	if runtime.GOOS == "windows" {
		description += " The tool name Bash is retained for compatibility; write PowerShell commands. Use Get-Command to locate programs and curl.exe for native curl. PowerShell and Python use UTF-8."
		if shell.name == "Windows PowerShell 5.1" {
			description += " This shell does not support && or Bash heredocs. Use semicolons and explicit status checks; put complex Python/JSON in UTF-8 files instead of nested inline quoting."
		} else {
			description += " Bash heredocs and Bash variable syntax are not PowerShell syntax."
		}
	}
	return description
}

func BashDescription(isolated bool) string {
	if isolated {
		return "Execute a shell command inside the isolated sandbox workspace. In persistent Docker sandboxes, set run_in_background=true for a managed background job (inspect/stop with TaskOutput/TaskStop/TaskList/Monitor), and use shell_open/shell_send/shell_read/shell_close when interactive PTY input is enabled. Foreground output streams live progress. Timeout is in milliseconds (default 120000, max 600000; values 1..600 are treated as seconds). " + ShellDescription(true)
	}
	return "Execute a shell command in the authorized working directory. Set run_in_background for a managed job; use TaskOutput/TaskStop to inspect it. Long foreground commands return a managed job on timeout. Timeout is in milliseconds (default 120000, max 600000; values 1..600 are treated as seconds). " + ShellDescription(false)
}

func ExecutionEnvironment(workingDir string, isolated bool) string {
	description := ShellDescription(isolated)
	if isolated {
		return description + "\nWorking directory: /workspace."
	}
	if workingDir != "" {
		description += "\nWorking directory: " + workingDir
	}
	if runtime.GOOS == "windows" {
		if path, err := exec.LookPath("python.exe"); err == nil {
			description += "\nPython executable: " + path
		}
	}
	return description
}

const powershellUTF8 = "$ProgressPreference = 'SilentlyContinue'\n" +
	"$ErrorActionPreference = 'Stop'\n" +
	"$xbaiUTF8 = [System.Text.UTF8Encoding]::new($false)\n" +
	"[Console]::OutputEncoding = $xbaiUTF8\n" +
	"[Console]::InputEncoding = $xbaiUTF8\n" +
	"$OutputEncoding = $xbaiUTF8\n" +
	"if ($PSVersionTable.PSVersion.Major -ge 7) { $PSStyle.OutputRendering = 'PlainText' }\n"

func encodedPowerShell(source string) string {
	units := utf16.Encode([]rune(source))
	raw := make([]byte, len(units)*2)
	for index, value := range units {
		binary.LittleEndian.PutUint16(raw[index*2:], value)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// A short encoded bootstrap reads a UTF-8 command file so neither the Windows
// command-line quoting rules nor its length limit rewrite user script content.
func powershellCommand(executable, command, dir string, interactive bool) (*exec.Cmd, string, func(), error) {
	if interactive {
		return process.Command(executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-Command", "-"), powershellUTF8 + "\n" + command + "\n", func() {}, nil
	}
	if dir == "" {
		dir = "."
	}
	root, err := filesystem.PrivateDir(filepath.Join(dir, ".xbai", "commands"))
	if err != nil {
		return nil, "", nil, err
	}
	file, err := os.CreateTemp(root, "command-*.ps1")
	if err != nil {
		return nil, "", nil, err
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	source := powershellUTF8 + "\n" + command + "\nif (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE }; exit 1 }\n"
	if _, err = file.WriteString(source); err != nil {
		file.Close()
		cleanup()
		return nil, "", nil, err
	}
	if err = file.Close(); err != nil {
		cleanup()
		return nil, "", nil, err
	}
	quotedPath := "'" + strings.ReplaceAll(path, "'", "''") + "'"
	bootstrap := powershellUTF8 + "\ntry {\n$source = [System.IO.File]::ReadAllText(" + quotedPath + ", [System.Text.Encoding]::UTF8)\n& ([scriptblock]::Create($source))\nif (-not $?) { exit 1 }\n} catch { [Console]::Error.WriteLine($_.ToString()); exit 1 }\n"
	cmd := process.Command(executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand", encodedPowerShell(bootstrap))
	return cmd, "", cleanup, nil
}

func commandForShell(command, dir string, interactive bool) (*exec.Cmd, string, func(), error) {
	shell := localShell()
	if runtime.GOOS == "windows" {
		return powershellCommand(shell.path, command, dir, interactive)
	}
	args := []string{"-c", command}
	initial := ""
	if interactive {
		args = nil
		initial = command + "\n"
	}
	return process.Command(shell.path, args...), initial, func() {}, nil
}

func isSensitiveHostEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	switch upper {
	case "LANSU_PG_DSN", "POSTGRES_PASSWORD", "DATABASE_URL",
		"LANSU_BASIC_AUTH_PASSWORD", "LANSU_BASIC_AUTH_HASH",
		"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
		"GOOGLE_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY",
		"CLAUDE_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN":
		return true
	}
	return false
}

func commandEnvironment(extra []string) []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+len(extra)+3)
	for _, kv := range raw {
		if k, _, ok := strings.Cut(kv, "="); ok && isSensitiveHostEnvKey(k) {
			continue
		}
		env = append(env, kv)
	}
	if runtime.GOOS == "windows" {
		env = append(env, "PYTHONIOENCODING=utf-8", "PYTHONUTF8=1", "NO_COLOR=1")
	}
	return append(env, extra...)
}
