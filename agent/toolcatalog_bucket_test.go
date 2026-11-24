package agent

import (
	"slices"
	"testing"
)

func TestBucketAnalyzerSpecialistSeed(t *testing.T) {
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "analyze_storage_bucket" {
			if !slices.Equal(seed.Agents, []string{"auth_logic_tester"}) {
				t.Fatalf("unexpected default agents: %v", seed.Agents)
			}
			return
		}
	}
	t.Fatal("analyzer absent from tool seeds")
}
