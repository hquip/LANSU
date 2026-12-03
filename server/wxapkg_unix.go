//go:build unix

package server

import "syscall"

const wxNonblock = syscall.O_NONBLOCK | syscall.O_NOFOLLOW
