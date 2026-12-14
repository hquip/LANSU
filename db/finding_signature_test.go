package db

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func findingSignatureFixture(t *testing.T, d *DB, task *Task) RecordFindingInput {
	t.Helper()
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"description": "record sample"}, 1, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	return RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID,
		VulnClass: "access_control", Worker: "reviewer", Name: "Order access", Summary: "Sample observation", Severity: "low", Evidence: "original sample",
		Signature: FindingSignatureInput{Endpoint: "https://alpha.example/orders/42?session=fixture-private", Method: "get", ParamLocation: "path", ParamName: "orderId", AuthBoundary: "cross-tenant"}}
}

func TestRecordFindingIdempotentSequentialAndConcurrent(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	ctx := t.Context()
	record := func(in RecordFindingInput) (*RecordedFinding, error) {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		out, err := RecordFindingTx(ctx, tx, in, nil)
		if err != nil {
			return nil, err
		}
		return out, tx.Commit()
	}
	type outcome struct {
		finding *RecordedFinding
		err     error
	}
	const count = 8
	results := make(chan outcome, count)
	start := make(chan struct{})
	for i := 0; i < count; i++ {
		go func() {
			<-start
			got, err := record(in)
			results <- outcome{got, err}
		}()
	}
	close(start)
	var first *RecordedFinding
	newRecords := 0
	for i := 0; i < count; i++ {
		o := <-results
		if o.err != nil {
			t.Fatal(o.err)
		}
		if first == nil {
			first = o.finding
		}
		if o.finding.FindingID != first.FindingID || o.finding.NodeID != first.NodeID {
			t.Fatalf("retry returned a new finding: %+v vs %+v", o.finding, first)
		}
		if !o.finding.IdempotentHit {
			newRecords++
		}
	}
	if newRecords != 1 {
		t.Fatalf("new records: %d", newRecords)
	}
	var nodes, edges int
	if err := d.QueryRow(`SELECT
(SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'),
(SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3)`, task.ExplorationID, in.IntentID, RelYields).Scan(&nodes, &edges); err != nil || nodes != 1 || edges != 1 {
		t.Fatalf("nodes=%d edges=%d err=%v", nodes, edges, err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_state='confirmed', report='manual report' WHERE id=$1`, first.FindingID); err != nil {
		t.Fatal(err)
	}
	retry := in
	retry.Signature.Endpoint = "https://ALPHA.example:443/orders/42?session=fixture-private"
	got, err := record(retry)
	if err != nil || !got.IdempotentHit || got.FindingID != first.FindingID || got.NodeID != first.NodeID || got.VerificationState != "confirmed" {
		t.Fatalf("sequential retry: %+v %v", got, err)
	}
	finding, err := d.GetFinding(first.FindingID)
	if err != nil || finding.Report != "manual report" || finding.Evidence != in.Evidence {
		t.Fatalf("retry mutated original: %+v %v", finding, err)
	}
	otherIntent := findingSignatureFixture(t, d, task).IntentID
	for name, change := range map[string]func(*RecordFindingInput){
		"intent":   func(v *RecordFindingInput) { v.IntentID = otherIntent },
		"agent":    func(v *RecordFindingInput) { v.Worker = "second reviewer" },
		"evidence": func(v *RecordFindingInput) { v.Evidence = "new observation" },
		"instance": func(v *RecordFindingInput) {
			v.Signature.Endpoint = strings.Replace(v.Signature.Endpoint, "42", "43", 1)
		},
		"payload": func(v *RecordFindingInput) { v.Signature.PayloadFingerprint = strings.Repeat("a", 64) },
	} {
		t.Run("correlated_"+name, func(t *testing.T) {
			v := in
			change(&v)
			got, err := record(v)
			if err != nil || got.IdempotentHit || !got.CorrelationHit || got.FindingID != first.FindingID || got.VerificationState != "confirmed" {
				t.Fatalf("same-signature report not folded into confirmed finding: %+v %v", got, err)
			}
		})
	}
	for name, change := range map[string]func(*RecordFindingInput){
		"host": func(v *RecordFindingInput) {
			v.Signature.Endpoint = strings.Replace(v.Signature.Endpoint, "alpha", "beta", 1)
		},
		"port": func(v *RecordFindingInput) {
			v.Signature.Endpoint = strings.Replace(v.Signature.Endpoint, "example", "example:8443", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := in
			change(&v)
			got, err := record(v)
			if err != nil || got.IdempotentHit || got.CorrelationHit || got.FindingID == first.FindingID {
				t.Fatalf("distinct observation collapsed: %+v %v", got, err)
			}
		})
	}
	literal := in
	literal.Signature.Endpoint = "https://alpha.example/orders/a:b"
	encoded := in
	encoded.Signature.Endpoint = "https://alpha.example/orders/a%3Ab"
	literalFinding, err := record(literal)
	if err != nil || literalFinding.IdempotentHit {
		t.Fatalf("literal path: %+v %v", literalFinding, err)
	}
	encodedFinding, err := record(encoded)
	if err != nil || encodedFinding.IdempotentHit || encodedFinding.FindingID == literalFinding.FindingID {
		t.Fatalf("distinct escaped path collapsed: %+v %v", encodedFinding, err)
	}
	in.IntentID = 0
	for i := 0; i < 2; i++ {
		got, err := record(in)
		if err != nil || got.IdempotentHit || !got.CorrelationHit || got.FindingID != first.FindingID {
			t.Fatalf("intent-less resubmission must not be a retry hit but folds by signature: %+v %v", got, err)
		}
	}
}

func TestFindingCaseCandidatesStructuredSignaturesAndVeto(t *testing.T) {
	d, task, legacy := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	assets := []int64{
		seedTreeAsset(t, d, "service", map[string]any{"url": fmt.Sprintf("https://alpha-%d.example", task.ID)}),
		seedTreeAsset(t, d, "service", map[string]any{"url": fmt.Sprintf("https://beta-%d.example", task.ID)}),
	}
	defer d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, assets[0], assets[1])
	record := func(in RecordFindingInput) int64 {
		t.Helper()
		out, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		return out.FindingID
	}
	in.AssetIDs = assets[:1]
	base := record(in)
	other := in
	other.AssetIDs = assets[1:]
	other.Name = "Different title"
	other.Signature.Endpoint = "https://beta.example/orders/550e8400-e29b-41d4-a716-446655440000"
	strong := record(other)
	weak := make(map[int64]bool)
	for _, change := range []func(*FindingSignatureInput){
		func(v *FindingSignatureInput) { v.Endpoint = "https://alpha.example/invoices/42" },
		func(v *FindingSignatureInput) { v.Method = "POST" },
		func(v *FindingSignatureInput) { v.ParamName = "differentId" },
		func(v *FindingSignatureInput) { v.ParamLocation = "query" },
		func(v *FindingSignatureInput) { v.AuthBoundary = "admin" },
		func(v *FindingSignatureInput) { v.AuthBoundary = "Bearer fixture-secret" },
	} {
		other := in
		change(&other.Signature)
		weak[record(other)] = true
	}
	if _, err := d.Exec(`UPDATE findings SET vulnclass=$2, name=$3, asset_ids=jsonb_build_array($4::bigint) WHERE id=$1`, legacy[0], in.VulnClass, in.Name, assets[0]); err != nil {
		t.Fatal(err)
	}
	weak[legacy[0]] = true
	items, _, total, err := d.FindingCaseCandidates(base, 1, 20)
	if err != nil || total != 1 || len(items) == 0 || items[0]["finding_id"] != fmt.Sprint(strong) || items[0]["tier"] != "strong" || items[0]["signature_match"] != true {
		t.Fatalf("strong cross-asset candidate missing: %+v total=%d err=%v", items, total, err)
	}
	reasons := items[0]["hit_reasons"].([]string)
	for _, want := range []string{"同接口方法及路径模板", "同参数位置及名称", "同权限边界"} {
		if !slices.Contains(reasons, want) {
			t.Fatalf("missing %q in %v", want, reasons)
		}
	}
	for id := range weak {
		i := slices.IndexFunc(items, func(x map[string]any) bool { return x["finding_id"] == fmt.Sprint(id) })
		if i < 0 || items[i]["tier"] != "weak" || items[i]["signature_match"] != false {
			t.Fatalf("conflict or legacy candidate promoted or missing: %d %+v", id, items)
		}
	}
	raw, err := json.Marshal(items)
	if err != nil || strings.Contains(string(raw), "original sample") || strings.Contains(string(raw), "fixture-private") || strings.Contains(string(raw), "fixture-secret") {
		t.Fatalf("candidate included raw evidence or secret metadata: %s (%v)", raw, err)
	}
	ctx := t.Context()
	suggestion, err := d.SuggestFindingCase(ctx, task.ID, []int64{base, strong}, "Order access", "Same route and boundary, check original evidence")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ResolveFindingCaseSuggestion(ctx, suggestion, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SuggestFindingCase(ctx, task.ID, []int64{base, strong}, "Order access", "Retry suggestion"); err == nil {
		t.Fatal("signature hint bypassed veto")
	}
	items, _, total, err = d.FindingCaseCandidates(base, 1, 20)
	if err != nil || total != 0 || slices.ContainsFunc(items, func(x map[string]any) bool { return x["finding_id"] == fmt.Sprint(strong) }) {
		t.Fatalf("vetoed finding reappeared: %+v total=%d err=%v", items, total, err)
	}

	in.Signature.ParamName = "includeArchivedTransactions"
	in.Signature.Endpoint = "https://alpha.example/api/getUserNotificationSettings"
	longRoute := record(in)
	in.Signature.Endpoint = "https://beta.example/api/getUserNotificationSettings"
	sameRoute := record(in)
	in.Signature.Endpoint = "https://beta.example/api/setUserNotificationSettings"
	differentRoute := record(in)
	items, _, total, err = d.FindingCaseCandidates(longRoute, 1, 20, []int64{sameRoute, differentRoute})
	if err != nil || total != 1 || len(items) != 2 ||
		items[0]["finding_id"] != fmt.Sprint(sameRoute) || items[0]["signature_match"] != true ||
		items[1]["finding_id"] != fmt.Sprint(differentRoute) || items[1]["signature_match"] != false {
		t.Fatalf("long static paths or parameter names were not preserved: %+v total=%d err=%v", items, total, err)
	}

	in.Signature.Endpoint = "https://alpha.example/api/~team"
	literal := record(in)
	in.Signature.Endpoint = "https://alpha.example/api/%7eteam"
	escaped, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, in)
	if err != nil || escaped.IdempotentHit || !escaped.CorrelationHit || escaped.FindingID != literal {
		t.Fatalf("unreserved escapes should match for correlation, not retries: %+v err=%v", escaped, err)
	}
}
