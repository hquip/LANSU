//go:build windows

package wxshim

import (
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const createNoWindow = 0x08000000

// RunInChild executes the shim probe inside a separate capx-wxshim process.
//
// The shim's init slots cannot be called from the daemon: a wrong argument shape
// either reaches an instruction the CPU refuses (0xc000001d) or dereferences
// null, and either one takes the whole process down. Running the attempt in a
// child turns that into an exit code the caller can read.
func RunInChild(binary string, args Args) (RunResult, error) {
	res := RunResult{Binary: binary, Mode: args.Mode}
	if strings.TrimSpace(binary) == "" {
		return res, fmt.Errorf("未配置 shim 子进程可执行文件")
	}
	if args.Mode == "" {
		args.Mode = "dump"
		res.Mode = args.Mode
	}
	if args.Timeout <= 0 {
		args.Timeout = 30 * time.Second
	}
	cmd := execCommand(binary, args.flags()...)
	cmd.Dir = filepath.Dir(binary)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	started := time.Now()
	stdout, stderr, err := runCommand(cmd, args.Timeout)
	res.Elapsed = time.Since(started).Round(time.Millisecond).String()
	res.Ran = true
	res.Stdout = strings.TrimSpace(stdout)
	res.Stderr = strings.TrimSpace(stderr)
	switch {
	case err == nil:
		res.ExitOK = true
		res.Note = "子进程正常退出。"
	case strings.Contains(err.Error(), "timed out"):
		res.Code = -1
		res.Note = "子进程超时未退出，已被终止。"
	default:
		res.Code = exitCode(err)
		res.Note = fmt.Sprintf("子进程以退出码 %d 结束：调用在该进程内失败，daemon 未受影响。", res.Code)
	}
	if line := firstJSONLine(res.Stdout); line != "" {
		var payload any
		if err := unmarshalJSON(line, &payload); err == nil {
			res.Report = payload
		}
	}
	return res, nil
}
