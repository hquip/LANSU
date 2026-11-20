// Package processtree starts and terminates a command with its descendants.
package processtree

import (
	"context"
	"errors"
	"os/exec"
	backgroundprocess "xbai/internal/process"
)

type Handle interface {
	Terminate(*exec.Cmd)
	Close()
}
type limitedHandle struct {
	Handle
	watch *backgroundprocess.MemoryWatch
}

func (h *limitedHandle) Close()             { h.watch.Stop(); h.Handle.Close() }
func (h *limitedHandle) MemoryError() error { return h.watch.Err() }
func Start(cmd *exec.Cmd, limits ...int64) (Handle, error) {
	var limit int64
	if len(limits) > 0 {
		limit = limits[0]
	}
	if err := backgroundprocess.CheckMemorySupport(limit); err != nil {
		return nil, err
	}
	h, err := start(cmd, limit)
	if err != nil {
		return nil, err
	}
	watch := backgroundprocess.WatchMemory(cmd.Process.Pid, limit, func() { h.Terminate(cmd) })
	return &limitedHandle{Handle: h, watch: watch}, nil
}

// Run starts cmd under an OS process-tree boundary and waits for completion or
// context cancellation. Closing the boundary also removes surviving children.
func Run(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	handle, err := Start(cmd, backgroundprocess.MemoryLimit(ctx))
	if err != nil {
		return err
	}
	defer handle.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if h, ok := handle.(interface{ MemoryError() error }); ok {
			return errors.Join(err, h.MemoryError())
		}
		return err
	case <-ctx.Done():
		handle.Terminate(cmd)
		return <-done
	}
}
