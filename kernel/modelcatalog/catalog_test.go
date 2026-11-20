package modelcatalog

import "testing"

func TestResolveExact(t *testing.T) {
	m, ok := Resolve("claude-sonnet-4-5")
	if !ok || m.ContextWindow != 200000 {
		t.Fatalf("resolve exact failed: %+v ok=%v", m, ok)
	}
}

func TestResolveDateSuffix(t *testing.T) {
	m, ok := Resolve("claude-sonnet-4-5-20250929")
	if !ok || m.ID != "claude-sonnet-4-5" {
		t.Fatalf("resolve date-suffixed failed: %+v ok=%v", m, ok)
	}
}

func TestResolveProviderPrefixAndTag(t *testing.T) {
	m, ok := Resolve("anthropic/claude-opus-4-1[1m]")
	if !ok || m.ID != "claude-opus-4-1" {
		t.Fatalf("resolve provider/tag failed: %+v ok=%v", m, ok)
	}
}

func TestLookupProviderScoped(t *testing.T) {
	if _, ok := Lookup("openai", "gpt-4o"); !ok {
		t.Fatalf("lookup gpt-4o failed")
	}
	if _, ok := Lookup("anthropic", "gpt-4o"); ok {
		t.Fatalf("lookup should be provider-scoped")
	}
}

func TestCostUSD(t *testing.T) {
	m := ModelInfo{InputPrice: 3, OutputPrice: 15, CacheReadPrice: 0.3}
	got := m.CostUSD(1_000_000, 1_000_000, 1_000_000, 0)
	want := 3.0 + 15.0 + 0.3
	if diff := got - want; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("cost want %v got %v", want, got)
	}
}

func TestMergeOverrides(t *testing.T) {
	c := New([]ModelInfo{{ID: "m", ContextWindow: 100}})
	c.Merge([]ModelInfo{{ID: "m", ContextWindow: 200}})
	m, ok := c.Lookup("", "m")
	if !ok || m.ContextWindow != 200 {
		t.Fatalf("merge override failed: %+v", m)
	}
	if len(c.All()) != 1 {
		t.Fatalf("merge should replace, not append")
	}
}

func TestParseModelsDev(t *testing.T) {
	data := []byte(`{"anthropic":{"id":"anthropic","models":{"claude-x":{"id":"claude-x","name":"Claude X","reasoning":true,"limit":{"context":200000,"output":64000},"cost":{"input":3,"output":15,"cache_read":0.3,"cache_write":3.75}}}}}`)
	got, err := ParseModelsDev(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got) != 1 || got[0].ID != "claude-x" || got[0].ContextWindow != 200000 || !got[0].Caching {
		t.Fatalf("unexpected parse: %+v", got)
	}
}
