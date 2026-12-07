package db

import "testing"

func TestLoadEmbeddedKBPacks(t *testing.T) {
	packs, errs := LoadEmbeddedKBPacks()
	if len(errs) > 0 {
		t.Fatalf("LoadEmbeddedKBPacks errors: %v", errs)
	}
	if len(packs) != 12 {
		t.Fatalf("expected 12 embedded packs, got %d", len(packs))
	}
	total, approved, draft := 0, 0, 0
	for _, p := range packs {
		for _, e := range p.Entries {
			total++
			if e.Status == KBStatusApproved {
				approved++
			} else if e.Status == KBStatusDraft {
				draft++
			}
		}
	}
	if total != 151 || approved != 145 || draft != 6 {
		t.Fatalf("expected 151 total (145 approved, 6 draft), got %d (%d approved, %d draft)", total, approved, draft)
	}
}
