package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestTaskCaptureTotalExceedsPreviewAndMaterialIsOwned(t *testing.T) {
	tr := linkedTestStore(t)
	for i := 0; i < 251; i++ {
		id := fmt.Sprintf("owned-%d", i)
		if _, e := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'fixture.invalid','GET','/app.js','http://fixture.invalid/app.js',200,'text/javascript',0,3,'')`, id); e != nil {
			t.Fatal(e)
		}
		if _, e := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /app.js HTTP/1.1','HTTP/1.1 200 OK',X'',?)`, id, []byte("js!")); e != nil {
			t.Fatal(e)
		}
		if _, e := tr.db.Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES(?,'binding',101,'channel','','','','channel_observed')`, id); e != nil {
			t.Fatal(e)
		}
	}
	preview, e := tr.CaptureLinks("binding")
	if e != nil || len(preview) != 200 {
		t.Fatal("preview bounds changed", e)
	}
	count, e := tr.CountTaskCaptureExchanges(101)
	if e != nil || count != 251 {
		t.Fatal("total still capped by preview", count, e)
	}
	body, meta, e := tr.TaskResponseMaterial(context.Background(), 101, "owned-250")
	if e != nil || string(body) != "js!" || meta["traffic_id"] != "owned-250" {
		t.Fatal("saved response material lost", e)
	}
	if _, _, e = tr.TaskResponseMaterial(context.Background(), 202, "owned-250"); e == nil {
		t.Fatal("another task exported the response")
	}
}

func TestTaskMaterialIndexPagesSavedOwnedResponsesWithoutQuerySecrets(t *testing.T) {
	tr := linkedTestStore(t)
	add := func(id string, task int64, contentType string, size int64, saved bool) {
		t.Helper()
		if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'fixture.invalid','GET','/app.js','http://user:password@fixture.invalid/app.js?token=private-query#private-fragment',200,?,0,?,'')`, id, contentType, size); err != nil {
			t.Fatal(err)
		}
		if saved {
			if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,resp_body) VALUES(?,?)`, id, []byte("fixture only")); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tr.db.Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES(?,'fixture',?,'channel','','','','channel_observed')`, id, task); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 23; i++ {
		add(fmt.Sprintf("owned-%02d", i), 101, "application/javascript; charset=utf-8", 12, true)
	}
	add("foreign", 202, "text/javascript", 12, true)
	add("index-without-body", 101, "text/javascript", 12, false)
	first, cursor, err := tr.TaskResponseMaterials(context.Background(), 101, 0, 8)
	if err != nil || len(first) != 8 || cursor == 0 {
		t.Fatal("first owned material page unavailable", err)
	}
	encoded, _ := json.Marshal(first)
	for _, secret := range []string{"private-query", "private-fragment", "password", "user:", "fixture only"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("material index exposed a URL credential, query, fragment or body")
		}
	}
	for _, item := range first {
		if item.Kind != "javascript" || !item.HandoffEligible || item.Resource != "/app.js" || item.ContentType != "application/javascript" {
			t.Fatal("material classifier or safe resource is incorrect")
		}
	}
	// Appending captures must not shift the older pages or repeat the first page.
	add("arrived-later", 101, "text/javascript", 12, true)
	seen := map[string]bool{}
	for _, item := range first {
		seen[item.TrafficID] = true
	}
	for cursor != 0 {
		var page []TaskMaterialRef
		page, cursor, err = tr.TaskResponseMaterials(context.Background(), 101, cursor, 8)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page {
			if seen[item.TrafficID] || !strings.HasPrefix(item.TrafficID, "owned-") {
				t.Fatal("material page repeated or crossed its task/cursor boundary")
			}
			seen[item.TrafficID] = true
		}
	}
	if len(seen) != 23 {
		t.Fatal("paging lost original saved responses", len(seen))
	}
	add("oversize", 101, "text/javascript", 5<<20, true)
	last, _, err := tr.TaskResponseMaterials(context.Background(), 101, 0, 1)
	if err != nil || len(last) != 1 || last[0].HandoffEligible {
		t.Fatal("oversize response advertised as ready for handoff")
	}
	if !last[0].JSAnalysisEligible {
		t.Fatal("large saved JS not advertised for chunked analysis")
	}
	if _, _, err = tr.TaskResponseMaterials(context.Background(), 0, 0, 8); err == nil {
		t.Fatal("unscoped material listing accepted")
	}
	if _, err = tr.db.Exec(`UPDATE exchanges SET url='http://fixture.invalid/api',content_type='application/json' WHERE id='oversize'`); err != nil {
		t.Fatal(err)
	}
	js, _, err := tr.TaskResponseMaterials(context.Background(), 101, 0, 20, "javascript")
	if err != nil || len(js) != 20 {
		t.Fatal("older JS material cannot be found directly", err)
	}
	for _, item := range js {
		if item.Kind != "javascript" || item.TrafficID == "oversize" {
			t.Fatal("JS filter returned an unrelated structured response")
		}
	}
}

func TestTaskJSMaterialBoundedExportPreservesLegacyLimitAndOwnership(t *testing.T) {
	tr := linkedTestStore(t)
	body := []byte("/*" + strings.Repeat("x", 5<<20) + "*/\nfetch('/tail');")
	if _, e := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('large-js',1,'fixture.invalid','GET','/app.js','http://fixture.invalid/app.js',200,'text/javascript',0,?,'')`, len(body)); e != nil {
		t.Fatal(e)
	}
	if _, e := tr.db.Exec(`INSERT INTO exchange_bodies(id,resp_body) VALUES('large-js',?)`, body); e != nil {
		t.Fatal(e)
	}
	if _, e := tr.db.Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES('large-js','fixture',101,'channel','','','','channel_observed')`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := tr.TaskResponseMaterial(context.Background(), 101, "large-js"); e == nil {
		t.Fatal("legacy material limit changed")
	}
	actual, meta, e := tr.TaskResponseMaterialBounded(context.Background(), 101, "large-js", 16<<20)
	if e != nil || len(actual) != len(body) || meta["bytes"] != len(body) {
		t.Fatal("large saved response not fully exported", e)
	}
	if _, _, e = tr.TaskResponseMaterialBounded(context.Background(), 202, "large-js", 16<<20); e == nil {
		t.Fatal("large export crossed task ownership")
	}
	if _, _, e = tr.TaskResponseMaterialBounded(context.Background(), 101, "large-js", 32<<20); e == nil {
		t.Fatal("unbounded material export allowed")
	}
}
