package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"lansu/db"
	"lansu/vulnintel"
	actool "xbai/tool"
)

func TestComponentIntelSortAndSeverity(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	yes := true
	hits := []vulnintel.VulnHit{
		{CVEID: "CVE-2020-0002", Severity: "HIGH", Score: f(8)},
		{CVEID: "CVE-2020-0001", Severity: "HIGH", Score: f(8)},
		{CVEID: "CVE-2020-0003", Severity: "CRITICAL", Score: f(9.8)},
		{CVEID: "CVE-2020-0004", Severity: "LOW", Score: f(3), KEV: true},
		{CVEID: "CVE-2020-0005", Severity: "MEDIUM", Score: f(5), VersionInRange: &yes},
	}
	sortVulnHits(hits)
	var got []string
	for _, h := range hits {
		got = append(got, h.CVEID)
	}
	want := "CVE-2020-0005 CVE-2020-0004 CVE-2020-0003 CVE-2020-0001 CVE-2020-0002"
	if strings.Join(got, " ") != want {
		t.Fatalf("order = %v want %s", got, want)
	}
	if keepBySeverity(vulnintel.VulnHit{Severity: "MEDIUM"}, severityRank("high")) {
		t.Fatal("MEDIUM should be filtered by min HIGH")
	}
	if !keepBySeverity(vulnintel.VulnHit{Severity: "LOW", KEV: true}, severityRank("HIGH")) {
		t.Fatal("KEV must bypass severity filter")
	}
}

func TestComponentIntelAssetCandidates(t *testing.T) {
	c := assetCandidates(&db.Asset{ID: 7, Technologies: []string{"nginx/1.18.0", " "}, ServiceName: "ssh", AppName: "ThinkPHP 5.0"})
	if len(c) != 3 || c[0].field != "technology" || c[1].field != "service_name" || c[2].field != "app_name" || c[2].assetID != 7 {
		t.Fatalf("candidates = %+v", c)
	}
}

func TestComponentIntelScopeAndMatch(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	SetVulnIntelStore(vulnintel.New(d))
	defer SetVulnIntelStore(nil)

	task, err := d.CreateTask("component intel", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assets := d.Assets()

	cve := fmt.Sprintf("CVE-9001-%d", task.ID)
	product := "lansuzzwidget"
	if _, err := d.Exec(`INSERT INTO vuln_cves(cve_id, title, severity, cvss_score) VALUES ($1,'widget rce','CRITICAL',9.8)`, cve); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM vuln_cves WHERE cve_id=$1`, cve)
	if _, err := d.Exec(`INSERT INTO vuln_cpe_products(cve_id, vendor, product, version_start_incl, version_end_excl) VALUES ($1,'lansuzz',$2,'2.0','3.0')`, cve, product); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id=$1`, cve)

	host := fmt.Sprintf("ci-%d.component-intel.invalid", task.ID)
	own, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + host, Technologies: []string{"LansuzzWidget/2.4.1"}, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer assets.DeleteByIDs([]int64{own})

	company, _, err := d.Companies().UpsertCompany(fmt.Sprintf("ci-foreign-%d", task.ID), "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Companies().DeleteCompany(company)
	foreign, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("ci-foreign-%d.invalid", task.ID)})
	if err != nil {
		t.Fatal(err)
	}
	defer assets.DeleteByIDs([]int64{foreign})
	if _, err = d.Exec(`UPDATE assets SET company_id=$2 WHERE id=$1`, foreign, company); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(assets, d.Companies())
	tool := ts.componentIntel()

	// 版本落在受影响区间 → 命中，并带来源资产与版本来源。
	out := fmt.Sprint(callReadJSON(t, tool, fmt.Sprintf(`{"asset_ids":[%d]}`, own)))
	if !strings.Contains(out, cve) || !strings.Contains(out, "version_in_range:true") || !strings.Contains(out, "version_source:fingerprint") {
		t.Fatalf("in-scope asset should match %s in range: %s", cve, out)
	}

	// 直接组件串，版本不在区间 → 不报为区间内命中。
	out = fmt.Sprint(callReadJSON(t, tool, `{"components":["LansuzzWidget 3.1"]}`))
	if strings.Contains(out, "version_in_range:true") {
		t.Fatalf("3.1 must not be reported in range: %s", out)
	}

	// 无版本 → 标为待确认。
	out = fmt.Sprint(callReadJSON(t, tool, `{"components":["LansuzzWidget"]}`))
	if strings.Contains(out, cve) && !strings.Contains(out, "version_source:unknown") {
		t.Fatalf("version-less match must be marked unknown: %s", out)
	}

	// 范围外资产被拒绝。
	if res := callToolText(t, tool, fmt.Sprintf(`{"asset_ids":[%d]}`, foreign)); !strings.Contains(res, "不属于本任务") {
		t.Fatalf("foreign asset must be rejected: %s", res)
	}

	t.Run("task-triggered chat", func(t *testing.T) {
		chat := NewToolSet(d.Exploration(task.ExplorationID), "chat")
		chat.SetAssetStore(assets, d.Companies())
		chatTool := chat.componentIntel()
		ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, SessionID: "chat"})
		checkDenial := func(id int64, want string) {
			t.Helper()
			res, err := actool.CallResult(ctx, chatTool, json.RawMessage(fmt.Sprintf(`{"asset_ids":[%d]}`, id)), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Flatten(); !strings.Contains(got, want) {
				t.Fatalf("asset %d: wanted denial %q, got %s", id, want, got)
			}
		}
		checkDenial(foreign, "不属于本任务")
		rule, err := assets.CreateTaskInterceptRule(task.ID, "block", "exact_domain", host, "", true)
		if err != nil {
			t.Fatal(err)
		}
		defer assets.DeleteTaskInterceptRule(task.ID, rule.ID)
		checkDenial(own, "未通过测试范围校验")
	})

	t.Run("merged trigger batch", func(t *testing.T) {
		task2, err := d.CreateTask("component intel 2", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer d.DeleteTask(task2.ID)
		host2 := fmt.Sprintf("ci2-%d.component-intel.invalid", task2.ID)
		later, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + host2, Technologies: []string{"LansuzzWidget/2.4.1"}, TaskID: task2.ID})
		if err != nil {
			t.Fatal(err)
		}
		defer assets.DeleteByIDs([]int64{later})
		chat := NewToolSet(d.Exploration(task.ExplorationID), "chat")
		chat.SetAssetStore(assets, d.Companies())
		chatTool := chat.componentIntel()
		call := func(ctx context.Context, id int64) string {
			t.Helper()
			res, err := actool.CallResult(ctx, chatTool, json.RawMessage(fmt.Sprintf(`{"asset_ids":[%d]}`, id)), nil)
			if err != nil {
				t.Fatal(err)
			}
			return res.Flatten()
		}
		single := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, SessionID: "chat"})
		batch := WithBatchTaskIDs(single, []int64{task.ID, task2.ID})
		if got := call(single, later); !strings.Contains(got, "不属于本任务") {
			t.Fatalf("later task's asset must not be visible to the first task alone: %s", got)
		}
		if got := call(batch, later); !strings.Contains(got, cve) {
			t.Fatalf("later task's asset must resolve in a merged batch: %s", got)
		}
		if got := call(batch, foreign); !strings.Contains(got, "不属于本任务") {
			t.Fatalf("foreign asset must stay rejected in a merged batch: %s", got)
		}
		rule, err := assets.CreateTaskInterceptRule(task2.ID, "block", "exact_domain", host2, "", true)
		if err != nil {
			t.Fatal(err)
		}
		defer assets.DeleteTaskInterceptRule(task2.ID, rule.ID)
		if got := call(batch, later); !strings.Contains(got, "未通过测试范围校验") {
			t.Fatalf("later task's intercept rule must apply to its asset: %s", got)
		}
	})

	// 命中资产拦截规则被拒绝。
	rule, err := d.CreateAssetInterceptRule("exact_domain", host, "", true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteAssetInterceptRule(rule.ID)
	if res := callToolText(t, tool, fmt.Sprintf(`{"asset_ids":[%d]}`, own)); !strings.Contains(res, "未通过测试范围校验") {
		t.Fatalf("intercepted asset must be rejected: %s", res)
	}
}

func callToolText(t *testing.T, tool actool.Tool, input string) string {
	t.Helper()
	res, err := actool.CallResult(context.Background(), tool, json.RawMessage(input), nil)
	if err != nil {
		return err.Error()
	}
	return res.Flatten()
}

type fakeKB struct {
	queries []db.KBSearchQuery
	entries []*db.KBEntry
}

func (f *fakeKB) Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error) {
	f.queries = append(f.queries, q)
	out := make([]*db.KBSearchHit, 0, len(f.entries))
	for _, e := range f.entries {
		out = append(out, &db.KBSearchHit{KBEntry: e})
	}
	return out, nil
}
func (f *fakeKB) Get(int64) (*db.KBEntry, error) { return nil, nil }
func (f *fakeKB) MarkUsed(int64) error           { return nil }

func TestComponentKBFiltersUnrelatedAndQueriesNarrowly(t *testing.T) {
	kb := &fakeKB{entries: []*db.KBEntry{
		{ID: 1, Title: "popular unrelated", Products: []string{"wordpress"}},
		{ID: 2, Title: "widget writeup", Products: []string{"lansuzzwidget"}},
		{ID: 3, Title: "cve note", CVEIDs: []string{"CVE-9001-1"}},
	}}
	SetKBStore(kb)
	defer SetKBStore(nil)
	got := componentKB([]string{"lansuzzwidget", "widget_alias"}, []string{"cve-9001-1", "CVE-9001-2"})
	var ids []int64
	for _, e := range got {
		ids = append(ids, e.ID)
	}
	if fmt.Sprint(ids) != "[2 3]" {
		t.Fatalf("kb ids = %v, want [2 3]", ids)
	}
	for _, q := range kb.queries {
		if len(q.Products)+len(q.CVEIDs) != 1 {
			t.Fatalf("each KB query must carry exactly one facet: %+v", q)
		}
	}
}

func TestComponentIntelVendorTokenAndTruncation(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	SetVulnIntelStore(vulnintel.New(d))
	defer SetVulnIntelStore(nil)
	sfx := fmt.Sprint(time.Now().UnixNano())
	vendor := "lzv" + sfx
	httpCVE, tomcatCVE := "CVE-9101-H"+sfx, "CVE-9101-T"+sfx
	defer d.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id LIKE $1`, "CVE-910%"+sfx)
	defer d.Exec(`DELETE FROM vuln_cves WHERE cve_id LIKE $1`, "CVE-910%"+sfx)
	mustExec := func(q string, args ...any) {
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// 两个共享厂商词的产品，区间都覆盖 2.4.49；只有 httpd 产品可被判在区间内。
	mustExec(`INSERT INTO vuln_cves(cve_id,severity,cvss_score) VALUES ($1,'HIGH',8),($2,'CRITICAL',9.8)`, httpCVE, tomcatCVE)
	mustExec(`INSERT INTO vuln_cpe_products(cve_id,vendor,product,version_start_incl,version_end_excl) VALUES ($1,$3,$4,'2.0','3.0'),($2,$3,$5,'2.0','3.0')`,
		httpCVE, tomcatCVE, vendor, vendor+"httpd", vendor+"tomcat")
	ts := NewToolSet(nil, "")
	out := callReadJSON(t, ts.componentIntel(), fmt.Sprintf(`{"components":["%s %shttpd 2.4.49"]}`, vendor, vendor))
	comps := out.(map[string]any)["components"].([]any)
	if len(comps) != 1 {
		t.Fatalf("components = %v", out)
	}
	seenHTTP := false
	for _, c := range comps[0].(map[string]any)["cves"].([]any) {
		m := c.(map[string]any)
		switch m["cve_id"] {
		case tomcatCVE:
			if m["version_in_range"] == true || m["version_checked"] == true {
				t.Fatalf("vendor-token hit must not claim version range: %v", m)
			}
		case httpCVE:
			seenHTTP = true
			if m["version_in_range"] != true {
				t.Fatalf("httpd CVE should be in range: %v", m)
			}
		}
	}
	if !seenHTTP {
		t.Fatalf("httpd CVE missing: %v", out)
	}

	// 截断：合格的 HIGH 行在 SearchVulns 自身排序里排在 MEDIUM(高 EPSS) 之后。
	trunc := "lzt" + sfx
	medCVE, highCVE := "CVE-9102-M"+sfx, "CVE-9102-H"+sfx
	defer d.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id IN ($1,$2)`, medCVE, highCVE)
	defer d.Exec(`DELETE FROM vuln_cves WHERE cve_id IN ($1,$2)`, medCVE, highCVE)
	mustExec(`INSERT INTO vuln_cves(cve_id,severity,cvss_score,epss) VALUES ($1,'MEDIUM',5,0.9),($2,'HIGH',7.5,0.01)`, medCVE, highCVE)
	mustExec(`INSERT INTO vuln_cpe_products(cve_id,vendor,product) VALUES ($1,'x',$3),($2,'x',$3)`, medCVE, highCVE, trunc)
	got := fmt.Sprint(callReadJSON(t, ts.componentIntel(), fmt.Sprintf(`{"components":["%s"],"max_cves":1,"min_severity":"HIGH"}`, trunc)))
	if !strings.Contains(got, highCVE) {
		t.Fatalf("eligible HIGH CVE dropped by pre-filter limit: %s", got)
	}
}

func TestComponentIntelVersionCheckedNeedsRange(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	SetVulnIntelStore(vulnintel.New(d))
	defer SetVulnIntelStore(nil)
	sfx := fmt.Sprint(time.Now().UnixNano())
	product := "lznorange" + sfx
	cve := "CVE-9102-N" + sfx
	defer d.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id=$1`, cve)
	defer d.Exec(`DELETE FROM vuln_cves WHERE cve_id=$1`, cve)
	if _, err := d.Exec(`INSERT INTO vuln_cves(cve_id,severity,cvss_score) VALUES ($1,'HIGH',8)`, cve); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO vuln_cpe_products(cve_id,vendor,product) VALUES ($1,'x',$2)`, cve, product); err != nil {
		t.Fatal(err)
	}
	out := callReadJSON(t, NewToolSet(nil, "").componentIntel(), fmt.Sprintf(`{"components":["%s/2.4.1"]}`, product))
	comps := out.(map[string]any)["components"].([]any)
	if len(comps) != 1 {
		t.Fatalf("components = %v", out)
	}
	cves := comps[0].(map[string]any)["cves"].([]any)
	if len(cves) != 1 {
		t.Fatalf("cves = %v", cves)
	}
	m := cves[0].(map[string]any)
	if m["cve_id"] != cve || m["version_checked"] != false || m["version_in_range"] != nil {
		t.Fatalf("CVE without a stored range must not be version-checked: %v", m)
	}
	if note := fmt.Sprint(out.(map[string]any)["note"]); !strings.Contains(note, "结构化影响区间") {
		t.Fatalf("note must explain missing ranges: %s", note)
	}
}

// limitKB 按 facet 过滤并遵守 Limit，模拟真实 KB 每次查询独立截断。
type limitKB struct{ entries []*db.KBEntry }

func (f *limitKB) Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error) {
	var out []*db.KBSearchHit
	for _, e := range f.entries {
		match := false
		for _, p := range q.Products {
			match = match || slices.Contains(e.Products, p)
		}
		for _, c := range q.CVEIDs {
			match = match || slices.Contains(e.CVEIDs, c)
		}
		if match && len(out) < q.Limit {
			out = append(out, &db.KBSearchHit{KBEntry: e})
		}
	}
	return out, nil
}
func (f *limitKB) Get(int64) (*db.KBEntry, error) { return nil, nil }
func (f *limitKB) MarkUsed(int64) error           { return nil }

func TestComponentKBOverlappingFacetsFillOutput(t *testing.T) {
	kb := &limitKB{}
	for i := int64(1); i <= 6; i++ {
		kb.entries = append(kb.entries, &db.KBEntry{ID: i, Products: []string{"lansuzzwidget"}, CVEIDs: []string{"CVE-9001-1"}})
	}
	SetKBStore(kb)
	defer SetKBStore(nil)
	if got := componentKB([]string{"lansuzzwidget"}, []string{"CVE-9001-1"}); len(got) != 5 {
		t.Fatalf("overlapping facets must still fill 5 entries, got %d", len(got))
	}
}
