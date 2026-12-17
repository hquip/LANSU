package agent

import (
	"context"
	"strings"
	"testing"

	actool "xbai/tool"
)

func TestDiscoverAssetsRegisteredInCatalogAndDisabledInAutoSettlement(t *testing.T) {
	seeds := BuiltinToolSeeds()
	var found *ToolSeed
	for i := range seeds {
		if seeds[i].Key == "discover_assets" {
			found = &seeds[i]
			break
		}
	}
	if found == nil {
		t.Fatal("discover_assets missing from BuiltinToolSeeds")
	}
	bound := map[string]bool{}
	for _, a := range found.Agents {
		bound[a] = true
	}
	for _, want := range []string{"worker", "pentest", "planner", "auto", "mainagent"} {
		if !bound[want] {
			t.Fatalf("discover_assets missing default agent binding %q (got %v)", want, found.Agents)
		}
	}

	st := chatWrapupSettlement("auto")
	disabled := map[string]bool{}
	for _, name := range st.DisabledTools {
		disabled[name] = true
	}
	if !disabled["discover_assets"] {
		t.Fatalf("expected discover_assets disabled in auto settlement, got %v", st.DisabledTools)
	}
}

func TestDiscoverAssetsParameterValidation(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tool := ts.discoverAssets()

	res, err := actool.CallResult(context.Background(), tool, []byte(`{"mode":"invalid"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Output, "vendor_src") {
		t.Fatalf("expected invalid mode error, got isError=%v out=%q", res.IsError, res.Output)
	}

	res, err = actool.CallResult(context.Background(), tool, []byte(`{"mode":"subdomains","domains":[]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected empty domains error, got %q", res.Output)
	}
}

func TestHostMatchesAllowedList(t *testing.T) {
	allowed := []string{"aistudio.google.com", "notebooklm.google.com"}
	if !hostMatchesAllowedList("aistudio.google.com", allowed) {
		t.Fatal("exact match should pass")
	}
	if !hostMatchesAllowedList("api.aistudio.google.com", allowed) {
		t.Fatal("child subdomain match should pass")
	}
	if hostMatchesAllowedList("cloud.google.com", allowed) {
		t.Fatal("sibling domain must not match")
	}
	if hostMatchesAllowedList("evil-aistudio.google.com", allowed) {
		t.Fatal("partial suffix without dot boundary must not match")
	}
}
