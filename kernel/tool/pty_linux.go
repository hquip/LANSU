//go:build linux

package tool

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	ioctlTIOCGPTN   = 0x80045430
	ioctlTIOCSPTLCK = 0x40045431
	ioctlTIOCSWINSZ = 0x5414
)

type ptyWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

// openLinuxPTY allocates a Linux master/slave pseudoterminal pair using
// /dev/ptmx without CGO or external packages.
func openLinuxPTY() (master *os.File, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		master.Close()
		return nil, nil, errno
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptn))); errno != 0 {
		master.Close()
		return nil, nil, errno
	}
	slaveName := fmt.Sprintf("/dev/pts/%d", ptn)
	slave, err = os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	ws := ptyWinsize{Row: 40, Col: 120}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), ioctlTIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
	return master, slave, nil
}

// attachInteractivePTY attaches a real Linux PTY to cmd for interactive shell
// sessions. Returns (master, closeSlaveInParent, ok). If PTY allocation fails
// (e.g. restricted sandbox without devpts), returns ok=false so the caller can
// fall back seamlessly to standard stdin/stdout pipes.
func attachInteractivePTY(cmd *exec.Cmd) (*os.File, func(), bool) {
	master, slave, err := openLinuxPTY()
	if err != nil {
		return nil, nil, false
	}
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	attrs := cmd.SysProcAttr
	if attrs == nil {
		attrs = &syscall.SysProcAttr{}
	}
	attrs.Setsid = true
	attrs.Setctty = true
	attrs.Ctty = 0
	cmd.SysProcAttr = attrs
	cmd.Env = append(cmd.Env, "TERM=xterm-256color")
	return master, func() { _ = slave.Close() }, true
}
