package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestCoverageFrontierDimensionsAndCompleteness(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	task, err := d.CreateTask("coverage frontier", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	root := fmt.Sprintf("cf-%d.example.test", time.Now().UnixNano())
	assets := d.Assets()
	host := "www." + root
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: host}); err != nil {
		t.Fatal(err)
	}
	// 两个 in-scope 端点：/a 带参数位置 query:id（留作未覆盖），/b 无参数（标记已覆盖）。
	epA, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: "http://www." + root + ":8080/a", Method: "GET", TaskID: task.ID,
		Params: []map[string]any{{"location": "query", "name": "id"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	epB, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: "http://www." + root + ":8080/b", Method: "POST", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{epA, epB}) })

	// 身份维度：配置一个身份 user，叠加 anonymous 基线 → IdentityCount=2。
	authID := fmt.Sprintf("cfid-%d", time.Now().UnixNano())
	if _, err := d.Exec(`INSERT INTO task_auth_profiles(id,task_id,metadata,sealed) VALUES($1,$2,$3::jsonb,$4)`, authID, task.ID, `{"label":"user"}`, []byte{0}); err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	// 格 = {/a GET, /b POST} × {anonymous,user} × 参数位置 → /a 2 格(query:id) + /b 2 格(<none>) = 4 格。
	// /b：未声明身份/参数的 observed fact → 只覆盖 anonymous×<none>。
	if _, err := es.AddNode(KindFact, map[string]any{"text": "tested b"}, 1, "confirmed", "worker", []int64{epB}); err != nil {
		t.Fatal(err)
	}
	// /a：未声明参数位置的 fact 不覆盖 query:id；inferred 的 fact 不计入。
	if _, err := es.AddNode(KindFact, map[string]any{"text": "touched a", "identity": "user"}, 1, "confirmed", "worker", []int64{epA}); err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddNode(KindFact, map[string]any{"text": "guess a", "identity": "user", "param_pos": "query:id", "confidence": "inferred"}, 1, "confirmed", "worker", []int64{epA}); err != nil {
		t.Fatal(err)
	}

	fr, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if fr.TotalCells != 4 || fr.CoveredCells != 1 {
		t.Fatalf("格总数/已覆盖应为 4/1，得 %d/%d（cells=%+v）", fr.TotalCells, fr.CoveredCells, fr.UncoveredCells)
	}
	if fr.TotalRouteMethods != 2 || fr.TouchedRouteMethods != 2 {
		t.Fatalf("端点触达应为 2/2，得 %d/%d", fr.TotalRouteMethods, fr.TouchedRouteMethods)
	}
	if fr.Pct == nil || *fr.Pct != 0.25 {
		t.Fatalf("格覆盖率应为 0.25，得 %v", fr.Pct)
	}
	if fr.IdentityCount != 2 {
		t.Fatalf("身份基数应为 2（anonymous+user），得 %d", fr.IdentityCount)
	}
	if fr.FrontierExhausted {
		t.Fatalf("前沿不应已耗尽")
	}
	if fr.UncoveredCellsTotal != 3 {
		t.Fatalf("未覆盖格总数应为 3，得 %d（cells=%+v）", fr.UncoveredCellsTotal, fr.UncoveredCells)
	}
	var sawUserA, sawUserB bool
	for _, c := range fr.UncoveredCells {
		if c.Method == "GET" && c.ParamPos == "query:id" && c.Identity == "user" {
			sawUserA = true
		}
		if c.Method == "POST" && c.ParamPos == "<none>" && c.Identity == "user" {
			sawUserB = true
		}
		if c.Method == "POST" && c.Identity == "anonymous" {
			t.Fatalf("/b anonymous 格应已覆盖：%+v", c)
		}
	}
	if !sawUserA || !sawUserB {
		t.Fatalf("已触达端点仍应展开剩余身份×参数格：%+v", fr.UncoveredCells)
	}
	if !CoverageHoldsCompletion(ExplorationModeCover, fr, DefaultCoverageTarget) {
		t.Fatalf("0.25 覆盖率、前沿未耗尽时，覆盖型任务应判定『尚不可收尾』")
	}

	// 补齐剩余三格（身份大小写不敏感）→ 前沿耗尽、覆盖率 1.0、不再 hold。
	for _, p := range []struct {
		asset    int64
		identity string
		paramPos string
	}{{epA, "anonymous", "query:id"}, {epA, "User", "query:id"}, {epB, "user", ""}} {
		payload := map[string]any{"text": "cell", "identity": p.identity, "confidence": "observed"}
		if p.paramPos != "" {
			payload["param_pos"] = p.paramPos
		}
		if _, err := es.AddNode(KindFact, payload, 1, "confirmed", "worker", []int64{p.asset}); err != nil {
			t.Fatal(err)
		}
	}
	fr2, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if !fr2.FrontierExhausted || fr2.Pct == nil || *fr2.Pct != 1.0 || fr2.UncoveredCellsTotal != 0 || fr2.CoveredCells != 4 {
		t.Fatalf("全部覆盖后应 exhausted、pct=1、无未覆盖格，得 %+v", fr2)
	}
	if CoverageHoldsCompletion(ExplorationModeCover, fr2, DefaultCoverageTarget) {
		t.Fatalf("前沿耗尽后不应再 hold")
	}
}

func TestCoverageIntentTextFollowsGoalEdits(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("coverage intent", "原始目标 覆盖率 90%", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='abandoned' WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	gid, err := es.AddGoal(map[string]any{"text": "全站测试 覆盖率 90%"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	goal, _ := es.CoverageIntentText()
	if CoverageTargetFor(goal, "") != 0.90 {
		t.Fatalf("初始阈值应为 0.90，goal=%q", goal)
	}
	if err := es.UpdateGoalPayload(gid, "全站测试 覆盖率 60%", ""); err != nil {
		t.Fatal(err)
	}
	goal, _ = es.CoverageIntentText()
	if CoverageTargetFor(goal, "") != 0.60 {
		t.Fatalf("编辑目标后阈值应跟随为 0.60，goal=%q", goal)
	}
}

func TestCoverageIdentitiesResolveAndOrigin(t *testing.T) {
	profs := []AuthProfileRecord{
		{ID: "identity-1", Metadata: []byte(`{"label":"Member","origin":"https://a.example"}`)},
		{ID: "identity-2", Metadata: []byte(`{"label":"member","origin":"https://a.example"}`)},
		{ID: "identity-3", Metadata: []byte(`{"label":"anonymous","origin":"https://b.example"}`)},
		{ID: "identity-4", Metadata: []byte(`{"label":"admin"}`)},
	}
	ci := newCoverageIdentities(profs)
	cases := map[string]string{
		"":           coverageAnonymousKey,
		"Anonymous":  coverageAnonymousKey, // 保留键，不会落到 label=anonymous 的 profile
		"identity-2": "identity-2",
		"member":     "", // 两个 profile 共用 label → 歧义，不计
		"ADMIN":      "identity-4",
		"nobody":     "",
	}
	for in, want := range cases {
		if got := ci.resolve(in); got != want {
			t.Errorf("resolve(%q)=%q want %q", in, got, want)
		}
	}
	keys := func(u string) []string {
		var out []string
		for _, idn := range ci.applicable(u) {
			out = append(out, idn.key)
		}
		return out
	}
	if got := fmt.Sprint(keys("https://A.example/x?q=1")); got != "[anonymous identity-1 identity-2 identity-4]" {
		t.Errorf("a.example 适用身份错误: %s", got)
	}
	if got := fmt.Sprint(keys("https://b.example/y")); got != "[anonymous identity-3 identity-4]" {
		t.Errorf("b.example 适用身份错误: %s", got)
	}
	if got := fmt.Sprint(keys("http://a.example/x")); got != "[anonymous identity-4]" {
		t.Errorf("不同 scheme 不应同源: %s", got)
	}
}

func TestParamPositionsSkipsIncomplete(t *testing.T) {
	got := paramPositions(`[{"name":"id"},{"location":"query"},{"location":"Query","name":"q"}]`)
	if len(got) != 1 || got[0] != "query:q" {
		t.Fatalf("缺 location/name 的参数不应成格，且与 CoverageParamPos 同格式: %v", got)
	}
	if only := paramPositions(`[{"name":"id"}]`); len(only) != 1 || only[0] != "<none>" {
		t.Fatalf("全部参数不完整时应回退 <none>: %v", only)
	}
}

func TestCoverageFrontierMultiOriginAndDuplicateLabels(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	task, err := d.CreateTask("coverage multi origin", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	root := fmt.Sprintf("cfo-%d.example.test", time.Now().UnixNano())
	assets := d.Assets()
	hostA, hostB := "a."+root, "b."+root
	for _, h := range []string{hostA, hostB} {
		if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: h}); err != nil {
			t.Fatal(err)
		}
	}
	epA, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://" + hostA + "/a", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	epB, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://" + hostB + "/b", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{epA, epB}) })
	// 两个只属于 hostA 的身份，label 大小写碰撞。
	id1 := fmt.Sprintf("identity-%d-1", time.Now().UnixNano())
	id2 := fmt.Sprintf("identity-%d-2", time.Now().UnixNano())
	for _, p := range [][2]string{{id1, "Member"}, {id2, "member"}} {
		meta := fmt.Sprintf(`{"label":%q,"origin":"http://%s"}`, p[1], hostA)
		if _, err := d.Exec(`INSERT INTO task_auth_profiles(id,task_id,metadata,sealed) VALUES($1,$2,$3::jsonb,$4)`, p[0], task.ID, meta, []byte{0}); err != nil {
			t.Fatal(err)
		}
	}
	es := d.Exploration(task.ExplorationID)
	add := func(asset int64, identity string) {
		t.Helper()
		payload := map[string]any{"text": "cell"}
		if identity != "" {
			payload["identity"] = identity
		}
		if _, err := es.AddNode(KindFact, payload, 1, "confirmed", "worker", []int64{asset}); err != nil {
			t.Fatal(err)
		}
	}
	add(epA, "")       // anonymous @A
	add(epB, "")       // anonymous @B
	add(epA, "member") // 歧义 label → 不计
	fr, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	// A: anonymous+id1+id2 = 3 格；B: 仅 anonymous = 1 格（跨源身份不成格）。
	if fr.TotalCells != 4 || fr.CoveredCells != 2 {
		t.Fatalf("格总数/已覆盖应为 4/2，得 %d/%d（%+v）", fr.TotalCells, fr.CoveredCells, fr.UncoveredCells)
	}
	add(epA, id1)
	add(epA, id2)
	fr2, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if !fr2.FrontierExhausted || fr2.CoveredCells != 4 {
		t.Fatalf("按 profile id 补齐后应耗尽，得 %+v", fr2)
	}
}

func TestCoverageHoldsCompletionVulnDomainDimension(t *testing.T) {
	target := DefaultCoverageTarget
	full := 1.0
	// 格已耗尽但仍有未验证漏洞域 → hold。
	fr := &CoverageFrontier{TotalCells: 4, CoveredCells: 4, Pct: &full, FrontierExhausted: true, UntestedVulnDomainsTotal: 1}
	if !CoverageHoldsCompletion(ExplorationModeCover, fr, target) {
		t.Fatalf("格耗尽但有未验证漏洞域时应 hold")
	}
	// 无漏洞域、格耗尽 → 不 hold。
	fr.UntestedVulnDomainsTotal = 0
	if CoverageHoldsCompletion(ExplorationModeCover, fr, target) {
		t.Fatalf("格耗尽且无漏洞域时不应 hold")
	}
	// 达成型永不 hold。
	fr.UntestedVulnDomainsTotal = 3
	if CoverageHoldsCompletion(ExplorationModeAchieve, fr, target) {
		t.Fatalf("达成型任务不应 hold")
	}
	// nil 前沿 / 空前沿 → 不 hold。
	if CoverageHoldsCompletion(ExplorationModeCover, nil, target) {
		t.Fatalf("nil 前沿不应 hold")
	}
	if CoverageHoldsCompletion(ExplorationModeCover, &CoverageFrontier{}, target) {
		t.Fatalf("空前沿不应 hold")
	}
}

func TestCoverageFrontierUntestedVulnDomainsGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	prev := d.GetBool(SettingTaskIntelligence, false)
	if err := d.SetBool(SettingTaskIntelligence, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.SetBool(SettingTaskIntelligence, prev) })

	task, err := d.CreateTask("vuln domain gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	assets := d.Assets()

	// 授权 web 资产（task_ids 含本任务）→ 作为 sink 的证真目标。
	var webID int64
	if err := d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`,
		fmt.Sprintf("http://vd-%d.example/", time.Now().UnixNano()), task.ID).Scan(&webID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, webID) })

	// 无端点无 sink → 无格无漏洞域，不 hold。
	frEmpty, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if frEmpty.UntestedVulnDomainsTotal != 0 {
		t.Fatalf("尚无 sink 时漏洞域应为 0，得 %d", frEmpty.UntestedVulnDomainsTotal)
	}
	if CoverageHoldsCompletion(ExplorationModeCover, frEmpty, DefaultCoverageTarget) {
		t.Fatalf("无格无漏洞域时不应 hold")
	}

	// 记录一个未验证源码 sink（无显式目标 → 配对授权 web 资产）。
	sink, err := d.RecordSourceSink(ctx, task.ID, 0, "qa", SourceSinkInput{
		SinkType: "sql_injection", RoutePath: "/api/orders", SourceRef: "src/order.go:10",
		Basis: "tainted id -> query", Confidence: "observed", AuthGap: "missing",
	})
	if err != nil {
		t.Fatal(err)
	}

	fr, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if fr.UntestedVulnDomainsTotal != 1 || len(fr.UntestedVulnDomains) != 1 {
		t.Fatalf("应有 1 个未验证漏洞域，得 total=%d list=%d", fr.UntestedVulnDomainsTotal, len(fr.UntestedVulnDomains))
	}
	if g := fr.UntestedVulnDomains[0]; g.SinkType != "sql_injection" || g.Route != "/api/orders" || g.SourceSinkID != sink.ID {
		t.Fatalf("漏洞域明细不符：%+v", g)
	}
	// 虽无格（格维度不 hold），漏洞域维度仍应 hold。
	if !CoverageHoldsCompletion(ExplorationModeCover, fr, DefaultCoverageTarget) {
		t.Fatalf("存在未验证漏洞域时应 hold（即使无格/前沿耗尽）")
	}
	if CoverageHoldsCompletion(ExplorationModeAchieve, fr, DefaultCoverageTarget) {
		t.Fatalf("达成型任务不应 hold")
	}

	// 回写结论（refuted）后不再 hold。
	if err := d.UpdateSourceSinkStatus(ctx, task.ID, sink.ID, "refuted"); err != nil {
		t.Fatal(err)
	}
	fr2, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if fr2.UntestedVulnDomainsTotal != 0 {
		t.Fatalf("sink 置 refuted 后漏洞域应为 0，得 %d", fr2.UntestedVulnDomainsTotal)
	}
	if CoverageHoldsCompletion(ExplorationModeCover, fr2, DefaultCoverageTarget) {
		t.Fatalf("漏洞域清空后不应再 hold")
	}

	// 情报台账关闭 → 不读取漏洞域。
	if err := d.SetBool(SettingTaskIntelligence, false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordSourceSink(ctx, task.ID, 0, "qa", SourceSinkInput{
		SinkType: "ssrf", RoutePath: "/api/fetch", SourceRef: "src/fetch.go:30",
		Basis: "url param", Confidence: "observed", AuthGap: "unknown",
	}); err != nil {
		t.Fatal(err)
	}
	frOff, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if frOff.UntestedVulnDomainsTotal != 0 {
		t.Fatalf("情报台账关闭时不应读取漏洞域，得 %d", frOff.UntestedVulnDomainsTotal)
	}
}

func TestCoverageFrontierVulnDomainNeedsTestableTarget(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	prev := d.GetBool(SettingTaskIntelligence, false)
	if err := d.SetBool(SettingTaskIntelligence, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.SetBool(SettingTaskIntelligence, prev) })

	task, err := d.CreateTask("vuln domain no target", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	assets := d.Assets()

	// 未验证 sink，但本任务没有任何授权 web 资产可证真 → 不成格、不阻塞收尾。
	if _, err := d.RecordSourceSink(ctx, task.ID, 0, "qa", SourceSinkInput{
		SinkType: "sql_injection", RoutePath: "/api/orders", SourceRef: "src/order.go:10",
		Basis: "tainted id -> query", Confidence: "observed", AuthGap: "missing",
	}); err != nil {
		t.Fatal(err)
	}
	fr, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if fr.UntestedVulnDomainsTotal != 0 {
		t.Fatalf("无可证真目标的 sink 不应成格，得 %d", fr.UntestedVulnDomainsTotal)
	}
	if CoverageHoldsCompletion(ExplorationModeCover, fr, DefaultCoverageTarget) {
		t.Fatalf("无可测漏洞域时不应 hold（避免死锁）")
	}
}
