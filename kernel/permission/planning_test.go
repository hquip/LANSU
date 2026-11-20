package permission

import (
	"context"
	"path/filepath"
	"testing"
)

func TestPlanningRequiresExplicitApprovalAndPersistsPendingMode(t *testing.T) {
	root := filepath.Join(t.TempDir(), "plan")
	p, err := PersistentPlanning(root, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Enter(); err != nil {
		t.Fatal(err)
	}
	if err := p.Exit(context.Background(), "change a file"); err == nil {
		t.Fatal("missing approver allowed execution")
	}
	if p.Check(Effects{EffectWrite}, false) == nil || p.Check(Effects{EffectRead, EffectNetwork}, true) == nil {
		t.Fatal("planning admitted mutation or active tools")
	}
	restored, err := PersistentPlanning(root, false, func(context.Context, string) (bool, error) { return true, nil })
	if err != nil || !restored.InPlan() {
		t.Fatal("pending plan lost", err)
	}
	if err := restored.Exit(context.Background(), "concrete plan"); err != nil {
		t.Fatal(err)
	}
	again, err := PersistentPlanning(root, false, nil)
	if err != nil || again.InPlan() {
		t.Fatal("approved state not saved", err)
	}
}
