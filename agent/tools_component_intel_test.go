package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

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
