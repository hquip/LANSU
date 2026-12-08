package server

import (
	"reflect"
	"sort"
	"testing"
)

// fullCatalog mirrors a worker whose operator enabled essentially everything.
func fullCatalog() []string {
	return []string{
		"api-recon", "asset-intelligence", "api-testing", "website-analysis",
		"research-workflow", "vulnerability-report",
		"sql-injection", "ssrf-observation", "oast-callback",
		"auth-session-testing", "source-leak-audit",
		"client-security-testing", "browser-validation", "playwright-cli",
		"server-parser-testing", "business-logic-testing",
		"cloud-storage-probe", "cloud-credential-audit", "controlplane-exposure-audit",
		"js-analysis", "component-analysis",
	}
}

func hasSkill(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func TestRouteSkills_SmallSetUnchanged(t *testing.T) {
	visible := []string{"api-recon", "sql-injection", "ssrf-observation"}
	got := routeSkills(routeInputs{visible: visible, endpointTech: []string{"mysql"}})
	if !reflect.DeepEqual(got, visible) {
		t.Fatalf("small set must be unchanged, got %v", got)
	}
}

func TestRouteSkills_NoSignalKeepsAll(t *testing.T) {
	visible := fullCatalog()
	got := routeSkills(routeInputs{visible: visible})
	if !reflect.DeepEqual(got, visible) {
		t.Fatalf("no signal must keep full set, got %v", got)
	}
}

func TestRouteSkills_EndpointTechNarrows(t *testing.T) {
	visible := fullCatalog()
	got := routeSkills(routeInputs{visible: visible, endpointTech: []string{"nginx", "MySQL 8.0"}})
	// core always kept
	for _, c := range []string{"api-recon", "asset-intelligence", "api-testing", "vulnerability-report"} {
		if !hasSkill(got, c) {
			t.Fatalf("core skill %s must be kept, got %v", c, got)
		}
	}
	// sql domain surfaced
	if !hasSkill(got, "sql-injection") {
		t.Fatalf("sql-injection must be routed in for mysql endpoint, got %v", got)
	}
	// unrelated domains dropped
	for _, d := range []string{"ssrf-observation", "client-security-testing", "cloud-storage-probe", "component-analysis"} {
		if hasSkill(got, d) {
			t.Fatalf("unrelated skill %s must be dropped, got %v", d, got)
		}
	}
	if len(got) >= len(visible) {
		t.Fatalf("routing must narrow the set: got %d of %d", len(got), len(visible))
	}
}

func TestRouteSkills_KeywordRouting(t *testing.T) {
	visible := fullCatalog()
	got := routeSkills(routeInputs{visible: visible, taskText: "测试登录接口的越权与 SSRF 问题"})
	if !hasSkill(got, "auth-session-testing") {
		t.Fatalf("auth skill expected for 越权/登录 keywords, got %v", got)
	}
	if !hasSkill(got, "ssrf-observation") {
		t.Fatalf("ssrf skill expected for SSRF keyword, got %v", got)
	}
	if hasSkill(got, "cloud-storage-probe") {
		t.Fatalf("cloud skill should not be routed in, got %v", got)
	}
}

func TestRouteSkills_CoveredDomainExcludedWhenNotEndpointRelevant(t *testing.T) {
	// No endpoint signal → target is all uncovered domains. A domain already
	// covered by prior usage should drop out.
	visible := fullCatalog()
	got := routeSkills(routeInputs{
		visible:       visible,
		coveredSkills: []string{"sql-injection"},
	})
	if hasSkill(got, "sql-injection") {
		t.Fatalf("covered sql domain should be excluded when no endpoint signal, got %v", got)
	}
	// an uncovered domain remains
	if !hasSkill(got, "ssrf-observation") {
		t.Fatalf("uncovered ssrf domain should remain, got %v", got)
	}
}

func TestRouteSkills_EndpointRelevantCoveredFallsBackToEndpoint(t *testing.T) {
	// Endpoint implies sql, but sql already covered → endpoint∩uncovered empty →
	// fall back to endpoint domains so the relevant skill stays available.
	visible := fullCatalog()
	got := routeSkills(routeInputs{
		visible:       visible,
		endpointTech:  []string{"mysql"},
		coveredSkills: []string{"sql-injection"},
	})
	if !hasSkill(got, "sql-injection") {
		t.Fatalf("endpoint-relevant skill should remain even if covered, got %v", got)
	}
}

func TestRouteSkills_CustomSkillNeverDropped(t *testing.T) {
	visible := append(fullCatalog(), "operator-custom-skill")
	got := routeSkills(routeInputs{visible: visible, endpointTech: []string{"mysql"}})
	if !hasSkill(got, "operator-custom-skill") {
		t.Fatalf("unknown custom skill must never be routed out, got %v", got)
	}
}

func TestRouteSkills_ResultIsSubsetPreservingOrder(t *testing.T) {
	visible := fullCatalog()
	got := routeSkills(routeInputs{visible: visible, endpointTech: []string{"react"}})
	// subset
	for _, g := range got {
		if !hasSkill(visible, g) {
			t.Fatalf("result %q not in visible set", g)
		}
	}
	// order preserved relative to visible
	idx := -1
	for _, g := range got {
		pos := -1
		for i, v := range visible {
			if v == g {
				pos = i
				break
			}
		}
		if pos < idx {
			t.Fatalf("order not preserved: %v", got)
		}
		idx = pos
	}
}

func TestRoutedDomainsLabel(t *testing.T) {
	label := routedDomainsLabel([]string{"sql-injection", "ssrf-observation", "api-recon"})
	parts := []string{"sql", "ssrf"}
	sort.Strings(parts)
	if label != "sql, ssrf" {
		t.Fatalf("unexpected label %q", label)
	}
}
