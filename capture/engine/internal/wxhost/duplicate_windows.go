//go:build windows

package wxhost

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// DuplicateEnd copies one end of a channel into this process and returns the new
// handle. The caller owns it and must call windows.CloseHandle.
//
// A parent-side reader lives in its own process and cannot simply open the pipe
// by name: opening a named pipe by name always yields a *client* end, and the
// frames a browser writes arrive at the *server* end that the host holds. Joining
// by name therefore produces a connection to a pipe nobody writes to, which looks
// exactly like "no frames ever arrived". Duplicating the host's server handle is
// the only way to read that side.
func DuplicateEnd(end ChannelEnd) (windows.Handle, error) {
	if end.PID == 0 || end.Handle == 0 {
		return 0, fmt.Errorf("wxhost: channel end has no owner or handle (pid=%d handle=%d)", end.PID, end.Handle)
	}
	proc, err := windows.OpenProcess(processQueryLimitedInformation|processDupHandle, false, end.PID)
	if err != nil {
		return 0, fmt.Errorf("wxhost: OpenProcess(%d): %w", end.PID, err)
	}
	defer windows.CloseHandle(proc)
	self, err := windows.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	var dup windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(end.Handle), self, &dup,
		0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, fmt.Errorf("wxhost: DuplicateHandle(pid=%d handle=0x%x): %w", end.PID, end.Handle, err)
	}
	return dup, nil
}

// DuplicateServer copies the server end of a cross-process channel into this
// process. It is the one call a reader that wants the frames the browser wrote
// needs, and it refuses any channel whose ends are not split.
func DuplicateServer(c NamedChannel) (windows.Handle, error) {
	if !c.CrossProcess {
		return 0, fmt.Errorf("wxhost: channel %q has both ends in one process; its frames cannot reach anyone else", c.Name)
	}
	for _, e := range c.Ends {
		if e.Server {
			return DuplicateEnd(e)
		}
	}
	return 0, fmt.Errorf("wxhost: channel %q has no server end", c.Name)
}
