package db

import (
	"reflect"
	"testing"
)

func TestSkillOptOutSurvivesBuiltinReseeding(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, err := d.GetAgentByKey("worker")
	if err != nil || a == nil {
		t.Fatalf("Worker agent unavailable: %v", err)
	}
	for _, tc := range []struct {
		name string
		set  func() error
		want []string
	}{
		{"toggle_off", func() error { return d.ToggleSkillVisibility(a.ID, "api-recon", false) }, nil},
		{"replace_empty", func() error { return d.SetAgentSkillVisibility(a.ID, nil) }, nil},
		{"replace_with_custom", func() error { return d.SetAgentSkillVisibility(a.ID, []string{"t-maintenance"}) }, []string{"t-maintenance"}},
		{"enable_again", func() error { return d.SetAgentSkillVisibility(a.ID, []string{"api-recon"}) }, []string{"api-recon"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := d.SetAgentSkillVisibility(a.ID, []string{"api-recon"}); err != nil {
				t.Fatal(err)
			}
			if err := tc.set(); err != nil {
				t.Fatal(err)
			}
			// Opening the database repeats the real application startup seed.
			reopened, err := Open(dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got, err := reopened.AgentSkillNames(a.ID)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("skills after reopen=%v, want %v (err=%v)", got, tc.want, err)
			}
		})
	}
}
