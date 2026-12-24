//go:build !windows

package processtree

import (
	"os"
	"os/exec"
	"reflect"
	"sync"
	"syscall"
)

type unixHandle struct {
	pid  int
	once sync.Once
}

func start(cmd *exec.Cmd, limit int64) (Handle, error) {
	attributes := cmd.SysProcAttr
	if attributes == nil {
		attributes = &syscall.SysProcAttr{}
	}
	setsid := reflect.ValueOf(attributes).Elem().FieldByName("Setsid")
	useSetsid := setsid.IsValid() && setsid.Kind() == reflect.Bool && setsid.Bool()
	field := reflect.ValueOf(attributes).Elem().FieldByName("Setpgid")
	if !useSetsid && field.IsValid() && field.CanSet() && field.Kind() == reflect.Bool {
		field.SetBool(true)
		cmd.SysProcAttr = attributes
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &unixHandle{pid: cmd.Process.Pid}, nil
}

func (h *unixHandle) Terminate(cmd *exec.Cmd) {
	if h != nil && h.pid > 0 {
		if process, err := os.FindProcess(-h.pid); err == nil {
			_ = process.Kill()
		}
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (h *unixHandle) Close() {
	h.once.Do(func() {
		if h.pid > 0 {
			if group, err := os.FindProcess(-h.pid); err == nil {
				_ = group.Kill()
			}
		}
	})
}
