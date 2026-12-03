//go:build darwin && !cgo

package wxhostmac

import (
	"errors"
	"time"
)

func runEmbedderAttempt(rt Runtime, timeout time.Duration) (EmbedderAttempt, error) {
	return EmbedderAttempt{ModulePath: embedderModule(rt)}, errors.New("macOS WMPF embed requires CGO_ENABLED=1")
}
