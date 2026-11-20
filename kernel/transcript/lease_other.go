//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package transcript

import (
	"fmt"
	"os"
)

func lockFile(*os.File) (func(), error) {
	return nil, fmt.Errorf("transcript locking unsupported on this platform")
}
