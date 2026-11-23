package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBenchmarkCasesUpgradeAddsMissingSpecialistDefaults(t *testing.T) {
	st := &evolutionState{root: t.TempDir()}
	old, _ := json.Marshal([]EvolutionBenchmarkCase{{ID: "custom-worker", TargetAgent: "worker", Enabled: true}, {ID: "custom-injection", TargetAgent: "injection_tester", Enabled: true}})
	if err := os.WriteFile(filepath.Join(st.root, "benchmark_cases.json"), old, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		got, err := st.ensureBenchmarkCasesLocked()
		if err != nil {
			t.Fatal(err)
		}
		count := map[string]int{}
		for _, c := range got {
			count[c.TargetAgent]++
		}
		if len(got) != 4 || count["worker"] != 1 || count["injection_tester"] != 1 || count["auth_logic_tester"] != 1 || count["client_xss_tester"] != 1 {
			t.Fatalf("pass %d: unexpected cases %+v", i, count)
		}
	}
}
