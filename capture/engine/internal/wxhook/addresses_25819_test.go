package wxhook

import (
	"slices"
	"testing"
)

func TestBuild25819OffsetsLoaded(t *testing.T) {
	versions := SupportedVersions()
	if !slices.Contains(versions, 25819) {
		t.Fatalf("expected 25819 in SupportedVersions(), got %v", versions)
	}
	cfg, err := loadConfig(25819)
	if err != nil {
		t.Fatalf("loadConfig(25819): %v", err)
	}
	if cfg.LoadStartHookOffset != "0x2d5a200" {
		t.Errorf("LoadStartHookOffset = %q, want 0x2d5a200", cfg.LoadStartHookOffset)
	}
	if cfg.CDPFilterHookOffset != "0x3a359c0" {
		t.Errorf("CDPFilterHookOffset = %q, want 0x3a359c0", cfg.CDPFilterHookOffset)
	}
	want := []int{64, 1512, 16, 456}
	if !slices.Equal(cfg.SceneOffsets, want) {
		t.Errorf("SceneOffsets = %v, want %v", cfg.SceneOffsets, want)
	}
	if _, err := renderAgent(cfg); err != nil {
		t.Fatalf("renderAgent(25819): %v", err)
	}
}
