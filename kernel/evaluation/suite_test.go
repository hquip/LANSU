package evaluation

import (
	"context"
	"testing"
)

func TestOfflineSuiteChecksActualArtifacts(t *testing.T) {
	for _, backend := range []string{"summary", "adaptive", "noa"} {
		report, err := Run(context.Background(), Options{Backend: backend})
		if err != nil || report.CompletionRate != 1 || report.ModelCalls != 9 || !report.EstimatedUsage {
			t.Fatalf("backend %s report %+v err %v", backend, report, err)
		}
	}
}

func TestSecurityRepairAndLongHistoryFixtures(t *testing.T) {
	for _, backend := range []string{"summary", "adaptive", "noa"} {
		r, e := Run(context.Background(), Options{Backend: backend, Suite: "all"})
		if e != nil || r.CompletionRate != 1 || len(r.Results) != 6 {
			t.Fatalf("backend %s report %+v err %v", backend, r, e)
		}
	}
}
