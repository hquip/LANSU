package transcript

import (
	"golang.org/x/sys/windows"
	"os"
)

func lockFile(f *os.File) (func(), error) {
	var ov windows.Overlapped
	if e := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov); e != nil {
		return nil, e
	}
	return func() { _ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ov) }, nil
}
