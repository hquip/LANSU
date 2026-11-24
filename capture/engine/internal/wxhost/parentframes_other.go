//go:build !windows

package wxhost

import (
	"errors"
	"time"
)

// ReadServerFrames is unavailable outside Windows: the platform channel is a Windows named pipe.
func ReadServerFrames(channel NamedChannel, want int, timeout time.Duration) ([]ParentFrame, error) {
	_ = channel
	_ = want
	_ = timeout
	return nil, errors.New("wxhost: reading the platform channel is only implemented on Windows")
}

// WriteServerFrame is unavailable outside Windows.
func WriteServerFrame(channel NamedChannel, raw []byte) error {
	_ = channel
	_ = raw
	return errors.New("wxhost: writing the platform channel is only implemented on Windows")
}
