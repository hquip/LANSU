package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	actool "xbai/tool"
)

func TestAdaptiveToolsRegisteredAcrossRoleToolsets(t *testing.T) {
	ts := NewToolSet(nil, "test")
	want := []string{"read_nodes", "orchestration_state", "publish_capability", "invalidate_capability", "record_assertion", "correct_fact"}

	for _, suite := range []struct {
		name  string
		tools func() map[string]bool
	}{
		{"planner", func() map[string]bool { return toolNameSet(ts.PlannerTools()) }},
		{"worker", func() map[string]bool { return toolNameSet(ts.WorkerTools()) }},
		{"mainagent", func() map[string]bool { return toolNameSet(ts.MainAgentTools()) }},
	} {
		have := suite.tools()
		for _, k := range want {
			if !have[k] {
				t.Errorf("%s toolset missing %q", suite.name, k)
			}
		}
	}
}

func TestFormatNodeDetailConditional(t *testing.T) {
	n := &db.Node{ID: 19, Kind: "fact", State: "confirmed", ContentVersion: 4}
	v4 := 4
	v3 := 3

	// Matching version without forceFull returns unchanged marker.
	res, hit, err := formatNodeDetailConditional(n, &v4, false)
	if err != nil || !hit {
		t.Fatalf("expected conditional hit on matching content_version: hit=%v err=%v", hit, err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Output), &payload); err != nil {
		t.Fatalf("unmarshal conditional result: %v", err)
	}
	if payload["unchanged"] != true || int(payload["content_version"].(float64)) != 4 {
		t.Fatalf("unexpected conditional payload: %#v", payload)
	}

	// forceFull bypasses conditional hit.
	if _, hit, _ := formatNodeDetailConditional(n, &v4, true); hit {
		t.Fatal("force_full=true must bypass conditional unchanged shortcut")
	}
	// Stale version returns full payload (no hit).
	if _, hit, _ := formatNodeDetailConditional(n, &v3, false); hit {
		t.Fatal("stale known_version must not hit unchanged shortcut")
	}
}

func TestValidateCapabilityInput(t *testing.T) {
	in, key1, err := db.ValidateCapabilityInput(db.PublishCapabilityInput{
		Kind:        "identity",
		ScopeURL:    "https://app.example.com/admin?foo=1#bar",
		Principal:   "admin",
		Description: "管理员登录会话",
		EvidenceID:  10,
		Roles:       []string{"b", "a", "a"},
		Tenants:     []string{"t1"},
	})
	if err != nil {
		t.Fatalf("valid input failed: %v", err)
	}
	if strings.Contains(in.ScopeURL, "?") || strings.Contains(in.ScopeURL, "#") {
		t.Fatalf("expected stripped query/fragment, got %q", in.ScopeURL)
	}
	_, key2, err := db.ValidateCapabilityInput(db.PublishCapabilityInput{
		Kind:        "identity",
		ScopeURL:    "https://app.example.com/admin",
		Principal:   "admin",
		Description: "管理员登录会话",
		EvidenceID:  11,
		Roles:       []string{"a", "b"},
		Tenants:     []string{"t1"},
	})
	if err != nil {
		t.Fatalf("second valid input failed: %v", err)
	}
	if key1 != key2 {
		t.Fatalf("canonical context keys should match regardless of role order: %s vs %s", key1, key2)
	}

	// Reject embedded credentials, path traversal session_ref, and unknown kind.
	if _, _, err := db.ValidateCapabilityInput(db.PublishCapabilityInput{
		Kind: "identity", ScopeURL: "https://user:pass@app.example.com", Description: "x", EvidenceID: 1,
	}); err == nil {
		t.Fatal("expected credentials in scope_url to be rejected")
	}
	if _, _, err := db.ValidateCapabilityInput(db.PublishCapabilityInput{
		Kind: "identity", ScopeURL: "https://app.example.com", SessionRef: "../secret", Description: "x", EvidenceID: 1,
	}); err == nil {
		t.Fatal("expected traversal session_ref to be rejected")
	}
	if _, _, err := db.ValidateCapabilityInput(db.PublishCapabilityInput{
		Kind: "intranet_pivot", ScopeURL: "10.10.0.0/24", Description: "打通内网网段", EvidenceID: 5,
	}); err != nil {
		t.Fatalf("intranet_pivot should accept CIDR scope: %v", err)
	}
}

func toolNameSet(tools []actool.Tool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, t := range tools {
		out[t.Spec().Name] = true
	}
	return out
}
