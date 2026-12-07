package db

import (
	"encoding/json"
	"testing"
)

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func TestComputeBranchHealthAndResolveRoot(t *testing.T) {
	// Graph topology:
	// origin(1) -> rootIntentA(10) -> factA1(11) -> childA2(12, exhausted) -> factA2(13) -> childA3(14, done + waf reflection) -> childA4(15, open)
	// origin(1) -> rootIntentB(20, done) -> findingB1(21) -> childB2(22, open)
	// origin(1) -> rootIntentC(30, blocked) -> childC2(31, blocked) -> childC3(32, open) (2 stalls => cooling for limit=3)
	rootA := int64(10)
	i14 := int64(14)
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1:  {ID: 1, Kind: KindFact, State: StateOrigin},
			10: {ID: 10, Kind: KindIntent, State: "exhausted", Payload: mustJSON(map[string]any{"summary": "Branch A SQLi"})},
			11: {ID: 11, Kind: KindFact, State: "confirmed"},
			12: {ID: 12, Kind: KindIntent, State: "exhausted", Payload: mustJSON(map[string]any{"summary": "Branch A retry"})},
			13: {ID: 13, Kind: KindFact, State: "confirmed"},
			14: {ID: 14, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "Branch A WAF"})},
			15: {ID: 15, Kind: KindIntent, State: "open", Priority: 6, Payload: mustJSON(map[string]any{"summary": "Branch A queued"})},

			20: {ID: 20, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "Branch B Auth"})},
			21: {ID: 21, Kind: KindFinding, State: "candidate"},
			22: {ID: 22, Kind: KindIntent, State: "open", Priority: 5, Payload: mustJSON(map[string]any{"summary": "Branch B exploit"})},

			30: {ID: 30, Kind: KindIntent, State: "blocked", Payload: mustJSON(map[string]any{"summary": "Branch C SSRF"})},
			31: {ID: 31, Kind: KindIntent, State: "blocked", Payload: mustJSON(map[string]any{"summary": "Branch C retry"})},
			32: {ID: 32, Kind: KindIntent, State: "open", Priority: 5, Payload: mustJSON(map[string]any{"summary": "Branch C queued"})},
		},
		parents: map[int64][]int64{
			10: {1},
			11: {10},
			12: {11},
			13: {12},
			14: {13},
			15: {13},
			20: {1},
			21: {20},
			22: {21},
			30: {1},
			31: {30},
			32: {31},
		},
		yields: map[int64][]int64{
			10: {11},
			12: {13},
			14: {},
			20: {21},
		},
		reflections: []Reflection{
			{ID: 1, IntentID: &i14, BranchRootID: &rootA, Category: "waf_blocked", RootCause: "Cloudflare 403", Active: true},
		},
	}

	if got := g.resolveBranchRoot(15); got != 10 {
		t.Fatalf("expected branch root of 15 to be 10, got %d", got)
	}
	if got := g.resolveBranchRoot(22); got != 20 {
		t.Fatalf("expected branch root of 22 to be 20, got %d", got)
	}

	health := computeBranchHealth(g, 3)
	if len(health) != 3 {
		t.Fatalf("expected 3 branches, got %d", len(health))
	}
	byRoot := map[int64]BranchHealth{}
	for _, bh := range health {
		byRoot[bh.RootIntentID] = bh
	}

	if byRoot[10].Status != "pruned" || byRoot[10].ConsecutiveStalls != 3 {
		t.Fatalf("expected branch 10 pruned with 3 stalls, got %+v", byRoot[10])
	}
	if byRoot[30].Status != "cooling" || byRoot[30].ConsecutiveStalls != 2 {
		t.Fatalf("expected branch 30 cooling with 2 stalls, got %+v", byRoot[30])
	}
	if byRoot[20].Status != "productive" || byRoot[20].FindingsYielded != 1 {
		t.Fatalf("expected branch 20 productive with 1 finding, got %+v", byRoot[20])
	}
}

func TestResolveBranchRootPrefersNearestCausalAncestor(t *testing.T) {
	// Intent 300 derives directly from fact 201 (branch root 20, distance 2),
	// while also referencing a deep historical fact 12 from early root 4 (distance 4).
	// It must stay on branch 20 instead of collapsing onto branch 4.
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1:   {ID: 1, Kind: KindFact, State: StateOrigin},
			4:   {ID: 4, Kind: KindIntent, State: "exhausted"},
			10:  {ID: 10, Kind: KindFact, State: "confirmed"},
			11:  {ID: 11, Kind: KindIntent, State: "exhausted"},
			12:  {ID: 12, Kind: KindFact, State: "confirmed"},
			20:  {ID: 20, Kind: KindIntent, State: "done"},
			201: {ID: 201, Kind: KindFact, State: "confirmed"},
			300: {ID: 300, Kind: KindIntent, State: "open"},
		},
		parents: map[int64][]int64{
			4:   {1},
			10:  {4},
			11:  {10},
			12:  {11},
			20:  {1},
			201: {20},
			300: {12, 201},
		},
		yields: map[int64][]int64{
			4:  {10},
			11: {12},
			20: {201},
		},
	}
	if got := g.resolveBranchRoot(300); got != 20 {
		t.Fatalf("expected nearest branch root 20, got %d", got)
	}
}

func TestBranchWithFindingStillPrunesAfterDoubleStallLimit(t *testing.T) {
	// Branch 20 yielded a finding early, then stalled for 6 consecutive intents
	// (2 * stallLimit where stallLimit=3). It must transition to pruned instead
	// of remaining permanently immune to stop-loss.
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1:  {ID: 1, Kind: KindFact, State: StateOrigin},
			20: {ID: 20, Kind: KindIntent, State: "done"},
			21: {ID: 21, Kind: KindFinding, State: "candidate"},
			22: {ID: 22, Kind: KindIntent, State: "exhausted"},
			23: {ID: 23, Kind: KindIntent, State: "blocked"},
			24: {ID: 24, Kind: KindIntent, State: "exhausted"},
			25: {ID: 25, Kind: KindIntent, State: "blocked"},
			26: {ID: 26, Kind: KindIntent, State: "exhausted"},
			27: {ID: 27, Kind: KindIntent, State: "exhausted"},
		},
		parents: map[int64][]int64{
			20: {1},
			21: {20},
			22: {20},
			23: {22},
			24: {23},
			25: {24},
			26: {25},
			27: {26},
		},
		yields: map[int64][]int64{
			20: {21},
		},
	}
	health := computeBranchHealth(g, 3)
	if len(health) != 1 || health[0].Status != "pruned" || health[0].ConsecutiveStalls != 6 {
		t.Fatalf("expected finding branch to prune after 2x stall limit, got %+v", health)
	}
}
