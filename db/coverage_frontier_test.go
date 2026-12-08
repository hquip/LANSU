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
