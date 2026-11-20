package config

import (
	"os"
	"strings"
)

// ApplyLegacyEnvironment preserves existing deployment configuration. New names
// take precedence; no database or configuration file is renamed or overwritten.
func ApplyLegacyEnvironment() {
	const oldPrefix = "ARTEX_"
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(key, oldPrefix) {
			continue
		}
		next := "LANSU_" + strings.TrimPrefix(key, oldPrefix)
		if _, present := os.LookupEnv(next); !present {
			_ = os.Setenv(next, value)
		}
	}
}
func init() { ApplyLegacyEnvironment() }
