package audit

import (
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

func pythonCommand(ctx context.Context, exe, script string) (*exec.Cmd, error) {
	if strings.HasSuffix(strings.ToLower(exe), ".cmd") || strings.HasSuffix(strings.ToLower(exe), ".bat") {
		if strings.ContainsAny(exe, "%\r\n\x00!&|<>^\"") {
			return nil, fmt.Errorf("unsafe Python shim path")
		}
		// Only a constant embedded helper is encoded here. Target source travels
		// through stdin JSON and is never substituted into a shell command.
		bootstrap := "import base64;exec(base64.b64decode('" + base64.StdEncoding.EncodeToString([]byte(script)) + "'))"
		cmd := exec.CommandContext(ctx, "cmd.exe")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: "cmd.exe /d /s /c \"\"" + exe + "\" -I -S -X utf8 -c \"" + bootstrap + "\"\""}
		return cmd, nil
	}
	cmd := exec.CommandContext(ctx, exe, "-I", "-S", "-X", "utf8", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd, nil
}
