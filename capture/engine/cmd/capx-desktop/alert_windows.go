//go:build windows

package main

import (
	"strings"
	"syscall"
	"unsafe"
)

var (
	user32DLL   = syscall.NewLazyDLL("user32.dll")
	messageBoxW = user32DLL.NewProc("MessageBoxW")
)

const (
	mbOK        = 0x00000000
	mbIconError = 0x00000010
	mbTopmost   = 0x00040000
)

func showStartupError(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if strings.Contains(msg, "state directory is unavailable") || strings.Contains(msg, "lock") {
		msg = "Capx 已经在运行中（状态目录已被占用）。\n\n请直接切换回已打开的 Capx 窗口，或先关闭旧窗口再重新启动。\n\n详细信息：" + msg
	} else {
		msg = "Capx 启动失败：\n\n" + msg
	}
	titlePtr, _ := syscall.UTF16PtrFromString("Capx Desktop")
	textPtr, _ := syscall.UTF16PtrFromString(msg)
	_, _, _ = messageBoxW.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), uintptr(mbOK|mbIconError|mbTopmost))
}
