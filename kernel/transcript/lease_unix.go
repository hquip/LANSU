//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package transcript

import (
	"golang.org/x/sys/unix"
	"os"
)

func lockFile(f *os.File) (func(), error) {
	if e := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return nil, e
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }, nil
}
