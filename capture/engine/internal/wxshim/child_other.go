//go:build !windows

package wxshim

import (
	"fmt"
	"strings"
)

// RunInChild is unavailable off Windows.
func RunInChild(binary string, args Args) (RunResult, error) {
	res := RunResult{Binary: binary, Mode: args.Mode}
	if strings.TrimSpace(binary) == "" {
		return res, fmt.Errorf("未配置 shim 子进程可执行文件")
	}
	return res, ErrUnsupported
}
