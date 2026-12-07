package vulnintel

import "testing"

func TestOpt4CriteriaContainsRaw(t *testing.T) {
	raw := []byte(`["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*","cpe:2.3:a:nacos:nacos:2.2.3:*:*:*:*:*:*:*"]`)
	if !criteriaContainsRaw(raw, "2.4.49") {
		t.Fatalf("expected exact version slot 2.4.49 to match")
	}
	if !criteriaContainsRaw(raw, "2.2.3") {
		t.Fatalf("expected exact version slot 2.2.3 to match")
	}
	if criteriaContainsRaw(raw, "2.4.4") {
		t.Fatalf("partial prefix 2.4.4 must not match exact slot 2.4.49")
	}
	if criteriaContainsRaw(nil, "2.4.49") || criteriaContainsRaw(raw, "") {
		t.Fatalf("empty input must return false")
	}
}

func TestOpt4EvalVersionRanges(t *testing.T) {
	ptr := func(s string) *string { return &s }

	if in, comp := evalVersionRanges(nil, "2.2.3"); in || comp {
		t.Fatalf("empty ranges must return (false, false), got (%v, %v)", in, comp)
	}
	ranges := []storedVersionRange{
		{startIncl: ptr("2.0.0"), endExcl: ptr("2.2.4")},
	}
	if in, comp := evalVersionRanges(ranges, "2.2.3"); !in || !comp {
		t.Fatalf("2.2.3 should be in [2.0.0, 2.2.4), got (%v, %v)", in, comp)
	}
	if in, comp := evalVersionRanges(ranges, "2.2.4"); in || !comp {
		t.Fatalf("2.2.4 should be outside [2.0.0, 2.2.4), got (%v, %v)", in, comp)
	}
	if in, comp := evalVersionRanges(ranges, "1.9.9"); in || !comp {
		t.Fatalf("1.9.9 should be outside [2.0.0, 2.2.4), got (%v, %v)", in, comp)
	}
}
