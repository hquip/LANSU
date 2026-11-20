package config

import (
	"os"
	"testing"
)

func TestLegacyDeploymentEnvironmentKeepsNewNamePriority(t *testing.T) {
	t.Setenv("ARTEX_BRAND_TEST", "legacy")
	t.Setenv("LANSU_BRAND_TEST", "preferred")
	ApplyLegacyEnvironment()
	if os.Getenv("LANSU_BRAND_TEST") != "preferred" {
		t.Fatal("legacy value replaced new configuration")
	}
	t.Setenv("ARTEX_MIGRATION_TEST", "retained")
	old, had := os.LookupEnv("LANSU_MIGRATION_TEST")
	_ = os.Unsetenv("LANSU_MIGRATION_TEST")
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("LANSU_MIGRATION_TEST", old)
		} else {
			_ = os.Unsetenv("LANSU_MIGRATION_TEST")
		}
	})
	ApplyLegacyEnvironment()
	if os.Getenv("LANSU_MIGRATION_TEST") != "retained" {
		t.Fatal("existing deployment configuration lost")
	}
}
