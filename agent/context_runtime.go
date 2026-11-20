package agent

import (
	"log"
	"os"
	"path/filepath"
	"xbai/session"
)

func contextWarn(id string) func(string) {
	return func(message string) { log.Printf("[context] %s: %s", id, message) }
}

// The persisted platform toggle now selects native, archived context ranges.
func enableAdaptiveContext(options *session.Options, enabled func() bool, root, id string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	options.ContextBackend = "adaptive"
	options.ContextDirectory = filepath.Join(root, "context", id)
	if info, err := os.Stat(filepath.Join(root, "noa", id)); err == nil && info.IsDir() {
		options.ContextDirectory = filepath.Join(root, "noa", id)
	}
	if options.OnWarn == nil {
		options.OnWarn = onWarn
	}
}
